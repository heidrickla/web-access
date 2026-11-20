//! Send-buffer limits for the proxy's sockets, before they carry application data.

use socket2::{SockRef, TcpKeepalive};
#[cfg(target_os = "linux")]
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::OwnedSemaphorePermit;

/// The largest send buffer the kernel may report for a proxy socket.
pub const SOCKET_SEND_BUFFER_BYTES: usize = 256 * 1024;

/// The largest write passed to the kernel, including all slices of a vectored write.
pub const WRITE_CHUNK_BYTES: usize = 16 * 1024;

/// The charge for every socket opened by one accepted connection.
#[derive(Clone, Debug, Default)]
pub struct Slot {
    _permit: Option<Arc<OwnedSemaphorePermit>>,
}

impl Slot {
    pub fn new(permit: OwnedSemaphorePermit) -> Self {
        Self {
            _permit: Some(Arc::new(permit)),
        }
    }

    pub async fn connect(&self, addr: impl ToSocketAddrs) -> io::Result<Socket> {
        let stream = connect(addr).await?;
        abortive_close(&stream)?;
        Ok(Socket::new(stream, self.clone()))
    }
}

/// The raw transport below all application protocols and TLS.
#[derive(Debug)]
pub struct Socket {
    stream: TcpStream,
    // Fields drop in order so the kernel handle closes before the charge returns.
    _slot: Slot,
    #[cfg(target_os = "linux")]
    queue_retry: Option<(Pin<Box<tokio::time::Sleep>>, Duration)>,
    #[cfg(all(test, any(target_os = "linux", windows)))]
    write_counts: Option<Arc<WriteCounts>>,
}

impl Socket {
    pub fn new(stream: TcpStream, slot: Slot) -> Self {
        Self {
            stream,
            _slot: slot,
            #[cfg(target_os = "linux")]
            queue_retry: None,
            #[cfg(all(test, any(target_os = "linux", windows)))]
            write_counts: None,
        }
    }

    pub fn raw(&self) -> &TcpStream {
        &self.stream
    }

    #[cfg(target_os = "linux")]
    fn write_room(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if let Some((timer, _)) = &mut self.queue_retry {
            std::task::ready!(timer.as_mut().poll(cx));
        }
        std::task::ready!(self.stream.poll_write_ready(cx))?;
        let room = SOCKET_SEND_BUFFER_BYTES.saturating_sub(queued_bytes(&self.stream)?);
        if room > 0 {
            self.queue_retry = None;
            return Poll::Ready(Ok(room.min(WRITE_CHUNK_BYTES)));
        }

        // This cap can hold back a write while the kernel still reports readiness. Recheck
        // without clearing that readiness. Back off while a full queue makes no progress.
        let now = tokio::time::Instant::now();
        let (timer, delay) = self.queue_retry.get_or_insert_with(|| {
            (
                Box::pin(tokio::time::sleep_until(now)),
                Duration::from_millis(1),
            )
        });
        timer.as_mut().reset(now + *delay);
        *delay = (*delay * 2).min(crate::monitor::MONITOR_STEP);
        let _ = timer.as_mut().poll(cx);
        Poll::Pending
    }

    #[cfg(not(target_os = "linux"))]
    fn write_room(&mut self, _: &mut Context<'_>) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(WRITE_CHUNK_BYTES))
    }

    #[cfg(all(test, any(target_os = "linux", windows)))]
    pub fn observe_writes(&mut self) -> Arc<WriteCounts> {
        self.write_counts.insert(Arc::default()).clone()
    }

    #[cfg(all(test, any(target_os = "linux", windows)))]
    fn observe_write(&self, bytes: usize, result: &Poll<io::Result<usize>>) {
        use std::sync::atomic::Ordering::SeqCst;
        if let (Some(counts), Poll::Ready(Ok(accepted))) = (&self.write_counts, result) {
            counts.largest.fetch_max(bytes, SeqCst);
            counts.written.fetch_add(*accepted, SeqCst);
        }
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
#[derive(Debug, Default)]
pub struct WriteCounts {
    pub largest: std::sync::atomic::AtomicUsize,
    pub written: std::sync::atomic::AtomicUsize,
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let bytes = buf.len().min(std::task::ready!(self.write_room(cx))?);
        let result = Pin::new(&mut self.stream).poll_write(cx, &buf[..bytes]);
        #[cfg(all(test, any(target_os = "linux", windows)))]
        self.observe_write(bytes, &result);
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut chunk = [io::IoSlice::new(&[]); 64];
        let available = std::task::ready!(self.write_room(cx))?;
        let (mut used, mut room) = (0, available);
        for buf in bufs.iter().filter(|buf| !buf.is_empty()).take(chunk.len()) {
            let take = buf.len().min(room);
            chunk[used] = io::IoSlice::new(&buf[..take]);
            used += 1;
            room -= take;
            if room == 0 {
                break;
            }
        }
        if used == 0 {
            return Poll::Ready(Ok(0));
        }
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, &chunk[..used]);
        #[cfg(all(test, any(target_os = "linux", windows)))]
        self.observe_write(available - room, &result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // An accepted socket's monitor handles the FIN. An outbound socket closes with zero linger.
        Poll::Ready(Ok(()))
    }
}

/// The outstanding TCP payload on Linux, including bytes transmitted and awaiting an ACK.
#[cfg(target_os = "linux")]
pub fn queued_bytes(socket: &impl std::os::fd::AsRawFd) -> io::Result<usize> {
    let mut queued: libc::c_int = 0;
    // SAFETY: TIOCOUTQ writes one int through the pointer while the borrowed socket is open.
    let result = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::TIOCOUTQ,
            std::ptr::from_mut(&mut queued),
        )
    };
    if result == 0 {
        Ok(usize::try_from(queued).unwrap_or(0))
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn limit_send_buffer(socket: &socket2::Socket, limit: usize) -> io::Result<()> {
    // Linux reserves and reports twice what is set. Its host limit may lower the result.
    let requested = if cfg!(target_os = "linux") {
        limit / 2
    } else {
        limit
    };
    socket.set_send_buffer_size(requested)?;
    let actual = socket.send_buffer_size()?;
    let valid = if cfg!(target_os = "linux") {
        (1..=limit).contains(&actual)
    } else {
        actual == limit
    };
    if !valid {
        return Err(io::Error::other(format!(
            "kernel send buffer is {actual} bytes after setting a {limit}-byte limit"
        )));
    }
    Ok(())
}

pub async fn listen(addr: impl ToSocketAddrs) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(addr).await?;
    limit_send_buffer(&SockRef::from(&listener), SOCKET_SEND_BUFFER_BYTES)?;
    Ok(listener)
}

pub async fn connect(addr: impl ToSocketAddrs) -> io::Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    limit_send_buffer(&SockRef::from(&stream), SOCKET_SEND_BUFFER_BYTES)?;
    Ok(stream)
}

/// Ending an outbound session drops any payload the peer has yet to take.
pub fn abortive_close(stream: &TcpStream) -> io::Result<()> {
    SockRef::from(stream).set_linger(Some(Duration::ZERO))
}

/// Both ends of a relay and accepted HTTP connections send promptly and probe absent peers.
pub fn tune_tcp(stream: &TcpStream) {
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));
    if let Err(error) = stream
        .set_nodelay(true)
        .and_then(|()| SockRef::from(stream).set_tcp_keepalive(&keepalive))
    {
        tracing::debug!(%error, "could not set TCP options");
    }
}
