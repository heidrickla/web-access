//! Write backpressure: a connection whose client stops taking bytes is cut.
//!
//! On an accepted connection the judge is its monitor (`crate::monitor`), which reads the kernel's
//! figures for the socket every `MONITOR_STEP` for the connection's whole life. `Paced`, built with
//! `Paced::monitored`, sits on the accepted stream below TLS and hyper as the in-path part: it
//! hands the socket at most `WRITE_CHUNK_BYTES` at a time, counts what the kernel accepted, leaves
//! the close to the monitor, and lets the monitor know when the stream is let go, whatever ends
//! the task holding it.
//!
//! On the relay's connection to the RDP server, which has no monitor, `Paced::new` holds writes to
//! the floor itself: while a write waits on a full socket, a timer wakes the task that owns it, and
//! when the server has acknowledged fewer than `floor_bytes` in `window` of such waiting, the
//! write fails with `ErrorKind::TimedOut` carrying a `Cut` and the socket's close is made
//! abortive. What the peer took is the kernel's count of bytes it acknowledged, on Linux and
//! Windows; only on a platform whose kernel gives no such count is it the bytes the socket
//! accepted, which run ahead of the peer by up to a send buffer.
//!
//! Shutdown has a terminal deadline: from the first `poll_shutdown`, the close has `teardown` to
//! finish whatever the client does. Above TLS the same type, built with `Paced::closing`, holds the
//! close_notify to that deadline, and a close cut there is recorded for the monitor, which then
//! closes the socket abortively.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// The floor rate, 16 KiB per `WRITE_WINDOW` (10 s): about 13 kbit/s, under which neither a page
/// nor a desktop is usable. While bytes are queued for a client, it is cut within one
/// `MONITOR_STEP` of falling 16 KiB behind the floor rate. The count runs from when its bytes began
/// to queue, with at most `FLOOR_CREDIT_WINDOWS` windows' floors (128 KiB) acknowledged ahead
/// carried, so a client whose acknowledgements keep up with the floor rate, counted the same way, is
/// never cut, and one that stops taking bytes is released within (what it acknowledged ahead, at
/// most 128 KiB, + 16 KiB) / the floor rate, about 90 s at most. The relay's leg to the RDP server,
/// which has no monitor, asks 16 KiB in every window of waiting.
pub const WRITE_FLOOR_BYTES: usize = 16 * 1024;
pub const WRITE_WINDOW: Duration = Duration::from_secs(10);
/// The most of what a client acknowledged ahead of the floor rate that its monitor carries, in
/// windows' floors: 128 KiB at the standard floor.
pub const FLOOR_CREDIT_WINDOWS: usize = 8;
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

    /// The most credit a monitor carries at this pace: `FLOOR_CREDIT_WINDOWS` windows' floors.
    pub const fn credit_cap(&self) -> usize {
        FLOOR_CREDIT_WINDOWS.saturating_mul(self.floor_bytes)
    }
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

/// The bytes the peer has acknowledged, by the kernel's count; None where it cannot be read. And
/// the socket's close made abortive, so the kernel drops what it still holds for the peer.
pub trait Delivered {
    fn delivered(&self) -> Option<u64> {
        None
    }

    fn abort(&self) {}
}

impl Delivered for tokio::net::TcpStream {
    fn delivered(&self) -> Option<u64> {
        figures(&socket2::SockRef::from(self)).map(|f| f.acknowledged)
    }

    fn abort(&self) {
        abort(self);
    }
}

/// SO_LINGER of zero: the close sends a reset and frees the socket's queue.
fn abort(stream: &tokio::net::TcpStream) {
    if let Err(e) = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO)) {
        tracing::debug!(error = %e, "could not make the close abortive");
    }
}

/// The kernel's view of a connection.
#[derive(Debug, Clone, Copy)]
pub struct Figures {
    /// Bytes the peer acknowledged since the connection opened.
    pub acknowledged: u64,
    /// Bytes the kernel holds for the peer, sent and unacknowledged or not yet sent, a FIN counting
    /// one; None where the kernel does not report it and the writer's own count must give it.
    pub queued: Option<u64>,
    /// The peer's receive window, where the kernel reports it.
    pub window: Option<u64>,
    /// Closed: a reset received, or both FINs exchanged and acknowledged.
    pub closed: bool,
    /// The connection's own FIN has been acknowledged, or it is closed.
    pub fin_acked: bool,
}

/// Above TLS nothing is measured, only the close's deadline.
impl<S> Delivered for tokio_rustls::server::TlsStream<S> {}

#[cfg(target_os = "linux")]
pub fn figures(socket: &socket2::Socket) -> Option<Figures> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    // SAFETY: tcp_info is plain data, for which all zeroes is a valid value.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `info`, which is that large.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            std::ptr::from_mut(&mut info).cast(),
            &mut len,
        )
    };
    // A kernel older than the field (4.1) returns a shorter struct.
    let needed = std::mem::offset_of!(libc::tcp_info, tcpi_bytes_acked) + 8;
    if rc != 0 || (len as usize) < needed {
        return None;
    }
    // SIOCOUTQ: what was written and is not yet acknowledged, sent or not.
    let mut queued: libc::c_int = 0;
    // SAFETY: the ioctl writes one int through the pointer it is given.
    let q = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, std::ptr::from_mut(&mut queued)) };
    let has_window = len as usize >= std::mem::offset_of!(libc::tcp_info, tcpi_snd_wnd) + 4;
    // The kernel's states: 5 FIN_WAIT2, 6 TIME_WAIT, 7 CLOSE.
    Some(Figures {
        acknowledged: info.tcpi_bytes_acked,
        queued: (q == 0).then(|| u64::try_from(queued).unwrap_or(0)),
        window: has_window.then_some(u64::from(info.tcpi_snd_wnd)),
        closed: info.tcpi_state == 7,
        fin_acked: matches!(info.tcpi_state, 5..=7),
    })
}

#[cfg(windows)]
pub fn figures(socket: &socket2::Socket) -> Option<Figures> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        TCP_INFO_v0, WSAIoctl, SIO_TCP_INFO, TCPSTATE_CLOSED, TCPSTATE_FIN_WAIT_2,
        TCPSTATE_TIME_WAIT,
    };
    let version: u32 = 0;
    let mut info = TCP_INFO_v0::default();
    let mut returned = 0u32;
    // SAFETY: the input is the 4-byte version and the output a TCP_INFO_v0 of the size given; the
    // call is synchronous, with no overlapped structure.
    let rc = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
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
    // BytesOut counts every transmission, a resend included, so what the peer acknowledged is it
    // less what was sent again and what is still in flight.
    (rc == 0).then(|| Figures {
        acknowledged: info
            .BytesOut
            .saturating_sub(u64::from(info.BytesRetrans) + u64::from(info.BytesInFlight)),
        queued: None,
        window: Some(u64::from(info.SndWnd)),
        closed: info.State == TCPSTATE_CLOSED,
        fin_acked: [TCPSTATE_CLOSED, TCPSTATE_FIN_WAIT_2, TCPSTATE_TIME_WAIT].contains(&info.State),
    })
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn figures(_: &socket2::Socket) -> Option<Figures> {
    None
}

/// What one connection's stream has handed to the kernel, and whether its close was cut above
/// TLS, shared with the connection's monitor.
#[derive(Debug, Default)]
pub struct Ledger {
    written: AtomicU64,
    cut: AtomicBool,
}

impl Ledger {
    pub fn written(&self) -> u64 {
        self.written.load(Ordering::SeqCst)
    }

    pub fn was_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }
}

/// Held by an accepted connection's stream. Dropped with it, however the task holding the stream
/// ended, so the monitor learns the stream was let go.
#[derive(Debug)]
pub struct Hold(Option<tokio::sync::oneshot::Sender<()>>);

impl Hold {
    pub fn new(let_go: tokio::sync::oneshot::Sender<()>) -> Self {
        Self(Some(let_go))
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some(let_go) = self.0.take() {
            let _ = let_go.send(());
        }
    }
}

/// What tests watch: streams waiting on a full socket now, connections cut by the floor or a
/// close's deadline, connections ended, and the accept loop's connection slots.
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
        self.add(&self.ended, true);
    }

    pub fn connection_cut(&self) {
        self.add(&self.cut, true);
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

    /// Connections whose monitor has ended, their slot given back.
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

/// A stream whose writes are chunked and timed while they wait, held to a floor where no monitor
/// is, and whose close has a deadline.
pub struct Paced<S> {
    io: S,
    ledger: Arc<Ledger>,
    /// Dropped after `io`, so the monitor hears of it once the stream is let go.
    _hold: Option<Hold>,
    pace: Pace,
    /// Below TLS: writes are chunked and a wait is counted.
    below_tls: bool,
    /// Held to the floor here, where no monitor judges the connection.
    floor: bool,
    /// The close is the monitor's: shutdown sends nothing.
    monitored: bool,
    watch: Option<Arc<Watch>>,
    /// Waiting banked in this window, the current wait not included.
    banked: Duration,
    /// When the write waiting now began to wait.
    since: Option<Instant>,
    /// When the last wait ended: a wait after a whole window without one starts a fresh window.
    last_wait: Option<Instant>,
    /// Bytes the socket accepted in this window while it was in backpressure: what the peer took
    /// only where the kernel gives no acknowledged count.
    accepted: u64,
    /// The kernel's acknowledged count when this window began.
    delivered_at_start: Option<u64>,
    close_by: Option<Instant>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<S: Delivered> Paced<S> {
    /// The guard on a TCP stream no monitor watches: the floor and the close's deadline.
    pub fn new(io: S, pace: Pace, watch: Option<Arc<Watch>>) -> Self {
        let mut p = Self::build(io, pace, Arc::default());
        (p.below_tls, p.floor, p.watch) = (true, true, watch);
        p
    }

    /// An accepted TCP stream, which its monitor judges and closes: writes chunked and counted in
    /// `ledger`, a wait counted for tests, and `hold` dropped with the stream.
    pub fn monitored(
        io: S,
        pace: Pace,
        watch: Option<Arc<Watch>>,
        ledger: Arc<Ledger>,
        hold: Hold,
    ) -> Self {
        let mut p = Self::build(io, pace, ledger);
        (p.below_tls, p.monitored, p.watch, p._hold) = (true, true, watch, Some(hold));
        p
    }

    /// The layer above TLS: the close's deadline only. A cut here is recorded in `ledger`, the
    /// monitor's, which then closes the socket abortively.
    pub fn closing(io: S, pace: Pace, ledger: Arc<Ledger>) -> Self {
        Self::build(io, pace, ledger)
    }

    fn build(io: S, pace: Pace, ledger: Arc<Ledger>) -> Self {
        Self {
            io,
            ledger,
            _hold: None,
            pace,
            below_tls: false,
            floor: false,
            monitored: false,
            watch: None,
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
        if self.below_tls {
            self.ledger.written.fetch_add(n as u64, Ordering::SeqCst);
        }
    }

    /// A window begins: what was taken is counted from here.
    fn start_window(&mut self) {
        self.banked = Duration::ZERO;
        self.accepted = 0;
        self.delivered_at_start = self.io.delivered();
    }

    /// What the peer took in this window: the kernel's acknowledged bytes, or, only where the
    /// kernel gives no such count, what the socket accepted.
    fn taken(&self) -> u64 {
        match (self.delivered_at_start, self.io.delivered()) {
            (Some(start), Some(now)) => now.saturating_sub(start),
            _ => self.accepted,
        }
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
            if self.below_tls {
                let since = match self.since {
                    Some(since) => since,
                    None => self.begin_wait(now),
                };
                if self.floor {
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
        self.ledger.cut.store(true, Ordering::SeqCst);
        self.io.abort();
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
        let buf = match this.below_tls {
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
        if !this.below_tls {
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
        // The monitor closes the socket once its queue has drained, or abortively: a FIN sent now
        // could no longer be turned into a reset on Windows.
        if this.monitored {
            return Poll::Ready(Ok(()));
        }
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
