//! Write backpressure: a connection whose client stops taking bytes is cut.
//!
//! `Paced` wraps the accepted TCP stream below TLS and hyper, so every response, the TLS
//! close_notify and an upgraded WebSocket's relay all write through it, and the relay's connection
//! to the RDP server is wrapped the same way. While a write waits on a full socket, a timer wakes
//! the task that owns it; when the client has taken fewer than `floor_bytes` in `window` of such
//! waiting, the write fails with `ErrorKind::TimedOut` carrying a `Cut`, the connection ends and
//! everything it holds goes with it. A connection with nothing waiting to be written is not
//! measured, so an idle keep-alive connection or a quiet desktop is never cut by it.
//!
//! What the client took is the kernel's count of bytes it acknowledged, where the platform gives
//! one (Linux, Windows), and otherwise the bytes the socket accepted. The kernel wakes a blocked
//! writer only once a good part of its buffer is free, so accepted bytes arrive in steps far
//! larger than the floor; acknowledged bytes follow the client's reading as it happens.
//!
//! Shutdown has a terminal deadline: from the first `poll_shutdown`, the close has `teardown` to
//! finish whatever the client does. Above TLS the same type, built with `Paced::closing`, holds the
//! close_notify to that deadline.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// The least a client must take while bytes wait for it, 16 KiB in every `WRITE_WINDOW` (10 s) of
/// waiting: about 13 kbit/s, under which neither a page nor a desktop is usable.
pub const WRITE_FLOOR_BYTES: usize = 16 * 1024;
pub const WRITE_WINDOW: Duration = Duration::from_secs(10);
/// How long a close may take once it has begun: a TLS close_notify and the FIN.
pub const TEARDOWN_DEADLINE: Duration = Duration::from_secs(10);
/// The most handed to the socket in one write. Windows takes a whole send into the kernel whenever
/// its buffer has any room, so a 4.6 MB answer written at once would sit there unmeasured.
pub const WRITE_CHUNK_BYTES: usize = 16 * 1024;

/// The floor, its window and the close's deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    pub floor_bytes: usize,
    pub window: Duration,
    pub teardown: Duration,
}

impl Pace {
    pub const STANDARD: Pace = Pace {
        floor_bytes: WRITE_FLOOR_BYTES,
        window: WRITE_WINDOW,
        teardown: TEARDOWN_DEADLINE,
    };
}

/// The pace a connection was accepted with and its watch, handed to the relay's leg to the RDP
/// server so both legs are held to the same floor.
#[derive(Debug, Clone)]
pub struct Pacing {
    pub pace: Pace,
    pub watch: Option<Arc<Watch>>,
}

impl Default for Pacing {
    fn default() -> Self {
        Self {
            pace: Pace::STANDARD,
            watch: None,
        }
    }
}

/// Why a connection's writes were cut. Carried inside the `io::Error` (kind `TimedOut`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Cut {
    #[error(
        "the client took {taken} bytes in {window:?} of backpressure, under the floor of {floor}"
    )]
    Floor {
        taken: u64,
        floor: usize,
        window: Duration,
    },
    #[error("the close did not finish within {0:?}")]
    Teardown(Duration),
}

impl Cut {
    fn into_io(self) -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, self)
    }

    /// The cut inside an error from a paced stream, if that is what ended it.
    #[cfg(test)]
    pub fn of(e: &io::Error) -> Option<&Cut> {
        e.get_ref().and_then(|inner| inner.downcast_ref::<Cut>())
    }
}

/// The bytes the peer has acknowledged, by the kernel's count; None where it cannot be read.
pub trait Delivered {
    fn delivered(&self) -> Option<u64> {
        None
    }
}

impl Delivered for tokio::net::TcpStream {
    fn delivered(&self) -> Option<u64> {
        acknowledged(self)
    }
}

/// Above TLS nothing is measured, only the close's deadline.
impl<S> Delivered for tokio_rustls::server::TlsStream<S> {}

#[cfg(target_os = "linux")]
fn acknowledged(stream: &tokio::net::TcpStream) -> Option<u64> {
    use std::os::fd::AsRawFd;
    // SAFETY: tcp_info is plain data, for which all zeroes is a valid value.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `info`, which is that large.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            std::ptr::from_mut(&mut info).cast(),
            &mut len,
        )
    };
    // A kernel older than the field (4.1) returns a shorter struct.
    let needed = std::mem::offset_of!(libc::tcp_info, tcpi_bytes_acked) + 8;
    (rc == 0 && len as usize >= needed).then_some(info.tcpi_bytes_acked)
}

#[cfg(windows)]
fn acknowledged(stream: &tokio::net::TcpStream) -> Option<u64> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{TCP_INFO_v0, WSAIoctl, SIO_TCP_INFO};
    let version: u32 = 0;
    let mut info = TCP_INFO_v0::default();
    let mut returned = 0u32;
    // SAFETY: the input is the 4-byte version and the output a TCP_INFO_v0 of the size given; the
    // call is synchronous, with no overlapped structure.
    let rc = unsafe {
        WSAIoctl(
            stream.as_raw_socket() as usize,
            SIO_TCP_INFO,
            std::ptr::from_ref(&version).cast(),
            4,
            std::ptr::from_mut(&mut info).cast(),
            std::mem::size_of::<TCP_INFO_v0>() as u32,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    // Sent, less what was sent again and what is still unacknowledged. Counting a resend as
    // progress would let a client that never acknowledges look as if it were reading.
    (rc == 0).then(|| {
        info.BytesOut
            .saturating_sub(u64::from(info.BytesRetrans) + u64::from(info.BytesInFlight))
    })
}

#[cfg(not(any(target_os = "linux", windows)))]
fn acknowledged(_: &tokio::net::TcpStream) -> Option<u64> {
    None
}

/// What tests watch: streams waiting on a full socket now, streams cut, connections ended, and the
/// accept loop's connection slots.
#[derive(Debug, Default)]
pub struct Watch {
    stalled: AtomicUsize,
    cut: AtomicUsize,
    ended: AtomicUsize,
    slots: OnceLock<(Arc<tokio::sync::Semaphore>, usize)>,
    changed: tokio::sync::Notify,
}

impl Watch {
    pub fn set_slots(&self, permits: Arc<tokio::sync::Semaphore>, limit: usize) {
        let _ = self.slots.set((permits, limit));
    }

    pub fn connection_ended(&self) {
        self.ended.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn add(&self, counter: &AtomicUsize, up: bool) {
        if up {
            counter.fetch_add(1, Ordering::SeqCst);
        } else {
            counter.fetch_sub(1, Ordering::SeqCst);
        }
        self.changed.notify_waiters();
    }
}

#[cfg(test)]
impl Watch {
    pub fn stalled(&self) -> usize {
        self.stalled.load(Ordering::SeqCst)
    }

    pub fn cut(&self) -> usize {
        self.cut.load(Ordering::SeqCst)
    }

    /// Connections whose task has ended, its slot given back.
    pub fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }

    /// Connection slots free now, and the limit; none before the accept loop has started.
    pub fn slots(&self) -> Option<(usize, usize)> {
        self.slots
            .get()
            .map(|(permits, limit)| (permits.available_permits(), *limit))
    }

    /// Wait until `ready` holds, or `limit` passes; whether it holds.
    pub async fn until(&self, limit: Duration, ready: impl Fn(&Watch) -> bool) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if ready(self) {
                return true;
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return ready(self);
            }
        }
    }
}

/// A stream whose writes are held to a floor while they wait, and whose close has a deadline.
pub struct Paced<S> {
    io: S,
    pace: Pace,
    /// False for the layer above TLS, which keeps only the close's deadline.
    measured: bool,
    watch: Option<Arc<Watch>>,
    /// Waiting banked in this window, the current wait not included.
    banked: Duration,
    /// When the write waiting now began to wait.
    since: Option<Instant>,
    /// When the last wait ended: a wait after a whole window without one starts a fresh window.
    last_wait: Option<Instant>,
    /// Bytes the socket accepted in this window while it was in backpressure.
    accepted: u64,
    /// The kernel's acknowledged count when this window began.
    delivered_at_start: Option<u64>,
    close_by: Option<Instant>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<S: Delivered> Paced<S> {
    /// The guard on a TCP stream: the floor and the close's deadline.
    pub fn new(io: S, pace: Pace, watch: Option<Arc<Watch>>) -> Self {
        Self::build(io, pace, true, watch)
    }

    /// The layer above TLS: the close's deadline only, since the floor is measured below it.
    pub fn closing(io: S, pace: Pace) -> Self {
        Self::build(io, pace, false, None)
    }

    fn build(io: S, pace: Pace, measured: bool, watch: Option<Arc<Watch>>) -> Self {
        Self {
            io,
            pace,
            measured,
            watch,
            banked: Duration::ZERO,
            since: None,
            last_wait: None,
            accepted: 0,
            delivered_at_start: None,
            close_by: None,
            timer: None,
        }
    }

    /// The socket accepted `n` bytes: a wait, if one was open, has ended.
    fn took(&mut self, n: usize, now: Instant) {
        if let Some(since) = self.since.take() {
            self.banked += now - since;
            self.last_wait = Some(now);
            if let Some(w) = &self.watch {
                w.add(&w.stalled, false);
            }
        }
        if !self.banked.is_zero() {
            self.accepted += n as u64;
        }
    }

    /// A window begins: what was taken is counted from here.
    fn start_window(&mut self) {
        self.banked = Duration::ZERO;
        self.accepted = 0;
        self.delivered_at_start = self.io.delivered();
    }

    /// What the client took in this window: the kernel's acknowledged bytes where it counts them,
    /// and never less than what the socket accepted.
    fn taken(&self) -> u64 {
        let acknowledged = match (self.delivered_at_start, self.io.delivered()) {
            (Some(start), Some(now)) => now.saturating_sub(start),
            _ => 0,
        };
        acknowledged.max(self.accepted)
    }

    /// A write, flush or shutdown is waiting on the socket. Pending, with the timer set to wake the
    /// owner when the window or the close's deadline ends, or the cut once either has.
    fn waiting(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let now = Instant::now();
            if self.close_by.is_some_and(|by| now >= by) {
                return self.cut(Cut::Teardown(self.pace.teardown));
            }
            let mut wake = self.close_by;
            if self.measured {
                let since = match self.since {
                    Some(since) => since,
                    None => self.begin_wait(now),
                };
                let mut waited = self.banked + (now - since);
                if waited >= self.pace.window {
                    let taken = self.taken();
                    if taken < self.pace.floor_bytes as u64 {
                        return self.cut(Cut::Floor {
                            taken,
                            floor: self.pace.floor_bytes,
                            window: self.pace.window,
                        });
                    }
                    // The window met its floor: the next one starts now.
                    self.start_window();
                    self.since = Some(now);
                    waited = Duration::ZERO;
                }
                let window_ends = now + (self.pace.window - waited);
                wake = Some(wake.map_or(window_ends, |w| w.min(window_ends)));
            }
            let Some(at) = wake else {
                return Poll::Pending;
            };
            let timer = match &mut self.timer {
                Some(t) => {
                    t.as_mut().reset(at);
                    t
                }
                None => self.timer.insert(Box::pin(tokio::time::sleep_until(at))),
            };
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
    }

    /// A wait begins now: in a fresh window if none is open, or if a whole window has passed
    /// without one.
    fn begin_wait(&mut self, now: Instant) -> Instant {
        let quiet = self
            .last_wait
            .is_some_and(|last| now - last >= self.pace.window);
        if self.banked.is_zero() || quiet {
            self.start_window();
        }
        if let Some(w) = &self.watch {
            w.add(&w.stalled, true);
        }
        self.since = Some(now);
        now
    }

    fn cut(&mut self, why: Cut) -> Poll<io::Result<()>> {
        if let Some(w) = &self.watch {
            if self.since.take().is_some() {
                w.add(&w.stalled, false);
            }
            w.add(&w.cut, true);
        }
        Poll::Ready(Err(why.into_io()))
    }

    /// The close's deadline, once it has passed.
    fn past_close(&mut self) -> Option<io::Error> {
        if !self.close_by.is_some_and(|by| Instant::now() >= by) {
            return None;
        }
        match self.cut(Cut::Teardown(self.pace.teardown)) {
            Poll::Ready(Err(e)) => Some(e),
            _ => None,
        }
    }

    /// The outcome of a write-side call: progress is counted, a wait is timed.
    fn paced<T>(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<T>>,
        bytes: impl FnOnce(&T) -> usize,
    ) -> Poll<io::Result<T>> {
        match polled {
            Poll::Ready(Ok(v)) => {
                self.took(bytes(&v), Instant::now());
                Poll::Ready(Ok(v))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => match self.waiting(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Pending,
            },
        }
    }
}

impl<S> Drop for Paced<S> {
    fn drop(&mut self) {
        if let (Some(w), Some(_)) = (&self.watch, self.since) {
            w.add(&w.stalled, false);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Paced<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Delivered + Unpin> AsyncWrite for Paced<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.past_close() {
            return Poll::Ready(Err(e));
        }
        let buf = match this.measured {
            true => &buf[..buf.len().min(WRITE_CHUNK_BYTES)],
            false => buf,
        };
        let polled = Pin::new(&mut this.io).poll_write(cx, buf);
        this.paced(cx, polled, |n| *n)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.past_close() {
            return Poll::Ready(Err(e));
        }
        if !this.measured {
            let polled = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
            return this.paced(cx, polled, |n| *n);
        }
        // The leading slices, the last one cut, up to one chunk.
        let mut chunk = [io::IoSlice::new(&[]); 64];
        let (mut used, mut room) = (0, WRITE_CHUNK_BYTES);
        for b in bufs.iter().take(chunk.len()) {
            if room == 0 {
                break;
            }
            let take = b.len().min(room);
            chunk[used] = io::IoSlice::new(&b[..take]);
            used += 1;
            room -= take;
        }
        let polled = Pin::new(&mut this.io).poll_write_vectored(cx, &chunk[..used]);
        this.paced(cx, polled, |n| *n)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.past_close() {
            return Poll::Ready(Err(e));
        }
        let polled = Pin::new(&mut this.io).poll_flush(cx);
        this.paced(cx, polled, |()| 0)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let teardown = this.pace.teardown;
        this.close_by
            .get_or_insert_with(|| Instant::now() + teardown);
        if let Some(e) = this.past_close() {
            return Poll::Ready(Err(e));
        }
        let polled = Pin::new(&mut this.io).poll_shutdown(cx);
        this.paced(cx, polled, |()| 0)
    }
}
