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
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The largest send buffer the kernel may report for a proxy socket.
pub const SOCKET_SEND_BUFFER_BYTES: usize = 256 * 1024;

/// The largest write passed to the kernel, including all slices of a vectored write.
pub const WRITE_CHUNK_BYTES: usize = 16 * 1024;

/// The charge for every socket opened by one accepted connection.
#[derive(Clone, Debug)]
pub struct Slot {
    _permit: Arc<OwnedSemaphorePermit>,
}

impl Slot {
    pub(crate) fn new(permit: OwnedSemaphorePermit, _: crate::server::SlotAuthority) -> Self {
        Self {
            _permit: Arc::new(permit),
        }
    }

    pub async fn connect(&self, addr: impl ToSocketAddrs) -> io::Result<Socket> {
        Socket::connect(self.clone(), addr).await
    }
}

/// A detached wake owns one pool place until its UDP socket and TCP probe have closed.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct FlightPermit(Arc<OwnedSemaphorePermit>);

impl FlightPermit {
    pub(crate) fn new(permit: OwnedSemaphorePermit, _: crate::wake::FlightAuthority) -> Self {
        Self(Arc::new(permit))
    }
}

/// Named allowance for sockets whose lifetime belongs to the service rather than a connection.
pub const FIXED_SOCKET_ALLOWANCE: usize = 3;
static FIXED_SOCKETS: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(FIXED_SOCKET_ALLOWANCE)));

#[derive(Debug)]
pub struct FixedPermit {
    _permit: OwnedSemaphorePermit,
}

impl FixedPermit {
    pub fn acquire() -> io::Result<Self> {
        let permit = Arc::clone(&FIXED_SOCKETS)
            .try_acquire_owned()
            .map_err(|_| {
                io::Error::other(format!(
                    "fixed socket allowance ({FIXED_SOCKET_ALLOWANCE}) exhausted"
                ))
            })?;
        Ok(Self { _permit: permit })
    }
}

/// Source of a new socket charge. A connection reuses its slot; fixed sockets take a new place.
pub trait SocketAllowance {
    fn socket_permit(&self) -> io::Result<SocketPermit>;
}

impl SocketAllowance for Slot {
    fn socket_permit(&self) -> io::Result<SocketPermit> {
        Ok(self.clone().into())
    }
}

pub struct FixedAllowance;

impl SocketAllowance for FixedAllowance {
    fn socket_permit(&self) -> io::Result<SocketPermit> {
        Ok(FixedPermit::acquire()?.into())
    }
}

#[cfg(test)]
mod fixed_allowance_tests {
    use super::FixedPermit;

    #[test]
    fn fixed_allowance_refuses_a_fourth_socket() {
        let held: Vec<_> = (0..3).map(|_| FixedPermit::acquire().unwrap()).collect();
        let error = FixedPermit::acquire().unwrap_err();
        assert!(error.to_string().contains("fixed socket allowance"));
        drop(held);
        FixedPermit::acquire().unwrap();
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub enum SocketPermit {
    Connection(Slot),
    Flight(FlightPermit),
    Fixed(FixedPermit),
}

impl From<Slot> for SocketPermit {
    fn from(slot: Slot) -> Self {
        Self::Connection(slot)
    }
}

impl From<FlightPermit> for SocketPermit {
    fn from(permit: FlightPermit) -> Self {
        Self::Flight(permit)
    }
}

impl From<FixedPermit> for SocketPermit {
    fn from(permit: FixedPermit) -> Self {
        Self::Fixed(permit)
    }
}

#[cfg(test)]
impl Slot {
    pub(crate) fn test_new(permit: OwnedSemaphorePermit) -> Self {
        Self {
            _permit: Arc::new(permit),
        }
    }
}

#[cfg(test)]
impl Default for Slot {
    fn default() -> Self {
        Self::test_new(
            Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .unwrap(),
        )
    }
}

/// The raw transport below all application protocols and TLS.
#[derive(Debug)]
pub struct Socket {
    stream: TcpStream,
    // Fields drop in order so the kernel handle closes before the charge returns.
    _permit: SocketPermit,
    #[cfg(target_os = "linux")]
    queue_retry: Option<(Pin<Box<tokio::time::Sleep>>, Duration)>,
    #[cfg(all(test, any(target_os = "linux", windows)))]
    write_counts: Option<Arc<WriteCounts>>,
}

impl Socket {
    pub fn new(stream: TcpStream, permit: impl Into<SocketPermit>) -> Self {
        Self {
            stream,
            _permit: permit.into(),
            #[cfg(target_os = "linux")]
            queue_retry: None,
            #[cfg(all(test, any(target_os = "linux", windows)))]
            write_counts: None,
        }
    }

    pub async fn connect(
        permit: impl Into<SocketPermit>,
        addr: impl ToSocketAddrs,
    ) -> io::Result<Self> {
        let permit = permit.into();
        let stream = TcpStream::connect(addr).await?;
        limit_send_buffer(&SockRef::from(&stream), SOCKET_SEND_BUFFER_BYTES)?;
        abortive_close(&stream)?;
        Ok(Self::new(stream, permit))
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

pub struct Listener {
    listener: TcpListener,
    _permit: FixedPermit,
}

impl std::ops::Deref for Listener {
    type Target = TcpListener;
    fn deref(&self) -> &Self::Target {
        &self.listener
    }
}

pub trait AcceptListener {
    fn socket(&self) -> &TcpListener;
}

impl AcceptListener for Listener {
    fn socket(&self) -> &TcpListener {
        &self.listener
    }
}

#[cfg(test)]
impl AcceptListener for TcpListener {
    fn socket(&self) -> &TcpListener {
        self
    }
}

pub async fn listen(permit: FixedPermit, addr: impl ToSocketAddrs) -> io::Result<Listener> {
    let listener = TcpListener::bind(addr).await?;
    limit_send_buffer(&SockRef::from(&listener), SOCKET_SEND_BUFFER_BYTES)?;
    Ok(Listener {
        listener,
        _permit: permit,
    })
}

/// Startup's loopback setup runs synchronously on its one deadline-bound blocking worker.
/// The listener and both endpoints carry fixed-overhead permits before they are returned.
struct StartupListener {
    listener: std::net::TcpListener,
    _permit: FixedPermit,
}

impl StartupListener {
    fn bind(permit: FixedPermit) -> io::Result<Self> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        limit_send_buffer(&SockRef::from(&listener), SOCKET_SEND_BUFFER_BYTES)?;
        Ok(Self {
            listener,
            _permit: permit,
        })
    }

    fn accept(&self, permit: FixedPermit) -> io::Result<StartupTcp> {
        let (stream, _) = self.listener.accept()?;
        Ok(StartupTcp::new(stream, permit))
    }
}

pub struct StartupTcp {
    stream: std::net::TcpStream,
    _permit: FixedPermit,
}

impl StartupTcp {
    fn new(stream: std::net::TcpStream, permit: FixedPermit) -> Self {
        Self {
            stream,
            _permit: permit,
        }
    }

    pub fn connect(permit: FixedPermit, addr: std::net::SocketAddr) -> io::Result<Self> {
        Ok(Self::new(std::net::TcpStream::connect(addr)?, permit))
    }

    fn tune(&self, abortive: bool) -> io::Result<()> {
        let socket = SockRef::from(&self.stream);
        limit_send_buffer(&socket, SOCKET_SEND_BUFFER_BYTES)?;
        if abortive {
            socket.set_linger(Some(Duration::ZERO))?;
        }
        Ok(())
    }

    fn into_async(self) -> io::Result<Socket> {
        let Self { stream, _permit } = self;
        stream.set_nonblocking(true)?;
        Ok(Socket::new(TcpStream::from_std(stream)?, _permit))
    }
}

/// Called on a blocking worker with its Tokio runtime handle entered.
pub fn startup_loopback_pair(
    connect: impl FnOnce(std::net::SocketAddr) -> io::Result<StartupTcp>,
) -> io::Result<(Socket, Socket)> {
    let listener = StartupListener::bind(FixedPermit::acquire()?)?;
    let addr = listener.listener.local_addr()?;
    let client = connect(addr)?;
    let server = listener.accept(FixedPermit::acquire()?)?;
    client.tune(true)?;
    server.tune(false)?;
    Ok((server.into_async()?, client.into_async()?))
}

pub struct WakeSocket {
    socket: UdpSocket,
    _permit: FlightPermit,
}

impl std::ops::Deref for WakeSocket {
    type Target = UdpSocket;
    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

impl WakeSocket {
    pub async fn bind(permit: FlightPermit) -> io::Result<Self> {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).await?;
        limit_send_buffer(&SockRef::from(&socket), SOCKET_SEND_BUFFER_BYTES)?;
        Ok(Self {
            socket,
            _permit: permit,
        })
    }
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
