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

/// The relay's leg to the RDP server, whose count was enabled when it connected (`Acks::enable`).
impl Delivered for tokio::net::TcpStream {
    fn delivered(&self) -> Option<u64> {
        let acks = Acks::of(self).ok()?;
        figures(&socket2::SockRef::from(self), &acks).map(|f| f.acknowledged)
    }

    fn abort(&self) {
        abort(self);
    }
}

/// SO_LINGER of zero: the close sends a reset and frees the socket's queue.
fn abort(stream: &tokio::net::TcpStream) {
    if let Err(e) = crate::socket::abortive_close(stream) {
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

/// How a connection's acknowledged bytes are read, set up before its first byte is written. On
/// Windows it is the connection's RFC 4898 extended statistics (EStats): collection is enabled for
/// the connection, and ThruBytesAcked, which counts from then, is read. Windows refuses to enable
/// it to a normal user's process; the service's account, `NT AUTHORITY\LocalService`, and an
/// elevated process may. On Linux it is TCP_INFO's `tcpi_bytes_acked`, which needs nothing.
pub struct Acks {
    #[cfg(windows)]
    row: estats::Row,
    /// The highest count read: once a connection is closing or closed, Windows may no longer give
    /// its statistics, and the monitor then judges the FIN, not the count.
    #[cfg(windows)]
    seen: AtomicU64,
    /// Test builds only: added to every reading, so a check that reads back wrong can be shown.
    #[cfg(test)]
    skew: u64,
}

impl std::fmt::Debug for Acks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Acks").finish_non_exhaustive()
    }
}

/// What turns a connection's count on at accept: `Acks::enable`, or in a test one that refuses.
pub type EnableAcks = fn(&tokio::net::TcpStream) -> io::Result<Acks>;

impl Acks {
    /// The count for `stream`, enabled now, before the first byte is written to it.
    pub fn enable(stream: &tokio::net::TcpStream) -> io::Result<Self> {
        let acks = Self::of(stream)?;
        #[cfg(windows)]
        match acks.row.enable() {
            0 => {}
            #[cfg(test)]
            estats::ACCESS_DENIED if estats::test_fallback() => estats::refused_in_tests(),
            rc => {
                let e = io::Error::from_raw_os_error(rc as i32);
                return Err(io::Error::new(
                    e.kind(),
                    format!("SetPerTcpConnectionEStats: {e}"),
                ));
            }
        }
        Ok(acks)
    }

    /// The count for `stream`, whose collection was enabled when it was accepted or connected.
    pub fn of(stream: &tokio::net::TcpStream) -> io::Result<Self> {
        #[cfg(not(windows))]
        let _ = stream;
        Ok(Self {
            #[cfg(windows)]
            row: estats::Row::of(stream.local_addr()?, stream.peer_addr()?)?,
            #[cfg(windows)]
            seen: AtomicU64::new(0),
            #[cfg(test)]
            skew: 0,
        })
    }

    /// The count read, as a test may have skewed it.
    fn reading(&self, acknowledged: u64) -> u64 {
        #[cfg(test)]
        let skew = self.skew;
        #[cfg(not(test))]
        let skew = 0;
        acknowledged.saturating_add(skew)
    }
}

#[cfg(test)]
impl Acks {
    /// An enabler that refuses, as Windows does a normal user's process.
    pub fn refuse(_: &tokio::net::TcpStream) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SetPerTcpConnectionEStats: refused by the test",
        ))
    }

    /// An enabler whose count reads one byte more than was acknowledged.
    pub fn enable_skewed(stream: &tokio::net::TcpStream) -> io::Result<Self> {
        let mut acks = Self::enable(stream)?;
        acks.skew = 1;
        Ok(acks)
    }
}

/// What Windows reports for a connection, from which its acknowledged count is chosen: SIO_TCP_INFO
/// version 0's byte counts, which only the test suite's own path reads, and one read of the
/// connection's EStats Data.
#[derive(Debug, Clone, Copy)]
#[cfg(any(windows, test))]
#[cfg_attr(not(all(windows, test)), allow(dead_code))]
pub struct WindowsReading {
    pub bytes_out: u64,
    pub bytes_retrans: u64,
    pub bytes_in_flight: u64,
    /// GetPerTcpConnectionEStats' result, 0 for success.
    pub estats_rc: u32,
    /// The read's EnableCollection.
    pub estats_on: bool,
    pub thru_bytes_acked: u64,
}

/// The acknowledged count Windows gives exactly: ThruBytesAcked, read with collection on. A read
/// with collection off still succeeds, with undefined values, so that is no count. BytesOut less
/// BytesRetrans and BytesInFlight is not one either: when a zero window reopens to a size that is
/// not a whole number of segments, Windows adds the whole window to BytesOut but sends only the
/// whole segments, and counts the held-back tail again when it goes, so that figure runs ahead of
/// what the client received by up to a segment at each reopening.
#[cfg(any(windows, test))]
pub fn windows_acknowledged(r: &WindowsReading) -> Option<u64> {
    (r.estats_rc == 0 && r.estats_on).then_some(r.thru_bytes_acked)
}

#[cfg(target_os = "linux")]
pub fn figures(socket: &socket2::Socket, acks: &Acks) -> Option<Figures> {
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
        acknowledged: acks.reading(info.tcpi_bytes_acked),
        queued: (q == 0).then(|| u64::try_from(queued).unwrap_or(0)),
        window: has_window.then_some(u64::from(info.tcpi_snd_wnd)),
        closed: info.tcpi_state == 7,
        fin_acked: matches!(info.tcpi_state, 5..=7),
    })
}

#[cfg(windows)]
pub fn figures(socket: &socket2::Socket, acks: &Acks) -> Option<Figures> {
    use windows_sys::Win32::Networking::WinSock::{
        TCPSTATE_CLOSED, TCPSTATE_CLOSE_WAIT, TCPSTATE_ESTABLISHED, TCPSTATE_FIN_WAIT_2,
        TCPSTATE_TIME_WAIT,
    };
    let info = estats::tcp_info(socket)?;
    let closed = info.State == TCPSTATE_CLOSED;
    // Bytes wait for the client only while the connection is established or the client alone has
    // closed; after the proxy's FIN the monitor judges the FIN, not the count.
    let open = [TCPSTATE_ESTABLISHED, TCPSTATE_CLOSE_WAIT].contains(&info.State);
    let reading = acks.row.read(&info);
    let acknowledged = match windows_acknowledged(&reading) {
        Some(n) => {
            acks.seen.fetch_max(n, Ordering::SeqCst);
            estats::read_in_tests();
            n
        }
        None if !open => acks.seen.load(Ordering::SeqCst),
        #[cfg(test)]
        None if estats::test_fallback() => estats::fallback_in_tests(&reading),
        None => return None,
    };
    Some(Figures {
        acknowledged: acks.reading(acknowledged),
        queued: None,
        window: Some(u64::from(info.SndWnd)),
        closed,
        fin_acked: [TCPSTATE_CLOSED, TCPSTATE_FIN_WAIT_2, TCPSTATE_TIME_WAIT].contains(&info.State),
    })
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn figures(_: &socket2::Socket, _: &Acks) -> Option<Figures> {
    None
}

/// RFC 4898 extended statistics for one connection, through the IP Helper API.
#[cfg(windows)]
mod estats {
    use super::WindowsReading;
    use std::io;
    use std::net::SocketAddr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats, SetPerTcp6ConnectionEStats,
        SetPerTcpConnectionEStats, TCP_ESTATS_DATA_ROD_v0, TcpConnectionEstatsData, MIB_TCP6ROW,
        MIB_TCPROW_LH, MIB_TCP_STATE_ESTAB,
    };
    use windows_sys::Win32::Networking::WinSock::{TCP_INFO_v0, WSAIoctl, SIO_TCP_INFO};

    /// ERROR_ACCESS_DENIED: what SetPerTcpConnectionEStats returns to a normal user's process.
    #[cfg(test)]
    pub const ACCESS_DENIED: u32 = 5;

    /// The connection as the IP Helper API names it, by its family's table.
    #[derive(Clone, Copy)]
    pub enum Row {
        V4(MIB_TCPROW_LH),
        V6(MIB_TCP6ROW),
    }

    impl Row {
        pub fn of(local: SocketAddr, peer: SocketAddr) -> io::Result<Self> {
            match (local, peer) {
                (SocketAddr::V4(l), SocketAddr::V4(r)) => {
                    let mut row = MIB_TCPROW_LH::default();
                    row.Anonymous.State = MIB_TCP_STATE_ESTAB;
                    row.dwLocalAddr = u32::from_ne_bytes(l.ip().octets());
                    row.dwLocalPort = u32::from(l.port().to_be());
                    row.dwRemoteAddr = u32::from_ne_bytes(r.ip().octets());
                    row.dwRemotePort = u32::from(r.port().to_be());
                    Ok(Self::V4(row))
                }
                (SocketAddr::V6(l), SocketAddr::V6(r)) => {
                    let mut row = MIB_TCP6ROW {
                        State: MIB_TCP_STATE_ESTAB,
                        dwLocalScopeId: l.scope_id(),
                        dwLocalPort: u32::from(l.port().to_be()),
                        dwRemoteScopeId: r.scope_id(),
                        dwRemotePort: u32::from(r.port().to_be()),
                        ..MIB_TCP6ROW::default()
                    };
                    row.LocalAddr.u.Byte = l.ip().octets();
                    row.RemoteAddr.u.Byte = r.ip().octets();
                    Ok(Self::V6(row))
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the connection's two addresses are of different families",
                )),
            }
        }

        /// SetPerTcp(6)ConnectionEStats turning collection of the Data statistics on: 0, or the
        /// error.
        pub fn enable(&self) -> u32 {
            // TCP_ESTATS_DATA_RW_v0 is one BOOLEAN, EnableCollection.
            let on: u8 = 1;
            // SAFETY: the row is a whole MIB_TCP(6)ROW and the RW one byte, of the size given;
            // the call reads both and keeps neither.
            unsafe {
                match self {
                    Self::V4(r) => {
                        SetPerTcpConnectionEStats(r, TcpConnectionEstatsData, &on, 0, 1, 0)
                    }
                    Self::V6(r) => {
                        SetPerTcp6ConnectionEStats(r, TcpConnectionEstatsData, &on, 0, 1, 0)
                    }
                }
            }
        }

        /// One read of the Data statistics, with SIO_TCP_INFO's counts beside it.
        pub fn read(&self, info: &TCP_INFO_v0) -> WindowsReading {
            let mut on: u8 = 0;
            let mut rod = TCP_ESTATS_DATA_ROD_v0::default();
            let size = std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32;
            let out: *mut u8 = std::ptr::from_mut(&mut rod).cast();
            // SAFETY: the RW out is one byte and the ROD a TCP_ESTATS_DATA_ROD_v0 of the size
            // given, with no ROS; the call writes at most those sizes and is synchronous.
            let rc = unsafe {
                match self {
                    Self::V4(r) => GetPerTcpConnectionEStats(
                        r,
                        TcpConnectionEstatsData,
                        &mut on,
                        0,
                        1,
                        std::ptr::null_mut(),
                        0,
                        0,
                        out,
                        0,
                        size,
                    ),
                    Self::V6(r) => GetPerTcp6ConnectionEStats(
                        r,
                        TcpConnectionEstatsData,
                        &mut on,
                        0,
                        1,
                        std::ptr::null_mut(),
                        0,
                        0,
                        out,
                        0,
                        size,
                    ),
                }
            };
            WindowsReading {
                bytes_out: info.BytesOut,
                bytes_retrans: u64::from(info.BytesRetrans),
                bytes_in_flight: u64::from(info.BytesInFlight),
                estats_rc: rc,
                estats_on: on != 0,
                thru_bytes_acked: rod.ThruBytesAcked,
            }
        }
    }

    /// SIO_TCP_INFO version 0: the connection's state and the peer's window.
    pub fn tcp_info(socket: &socket2::Socket) -> Option<TCP_INFO_v0> {
        use std::os::windows::io::AsRawSocket;
        let version: u32 = 0;
        let mut info = TCP_INFO_v0::default();
        let mut returned = 0u32;
        // SAFETY: the input is the 4-byte version and the output a TCP_INFO_v0 of the size given;
        // the call is synchronous, with no overlapped structure.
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
        (rc == 0).then_some(info)
    }

    #[cfg(test)]
    pub use tests_only::*;
    #[cfg(not(test))]
    pub fn read_in_tests() {}

    /// The test suite's own path, for a test process Windows will not let enable EStats (a normal
    /// user's): the count is then SIO_TCP_INFO's BytesOut less BytesRetrans and BytesInFlight,
    /// which matches over loopback, where segments are 64 KiB, and runs ahead on a real link. Every
    /// read is counted by its source, and `ack_source` says which a test ran on.
    /// WEB_ACCESS_TEST_REQUIRE_ESTATS turns it off, so the test process runs as the service does.
    #[cfg(test)]
    mod tests_only {
        use super::WindowsReading;
        use std::sync::atomic::{AtomicUsize, Ordering};

        pub static REFUSED: AtomicUsize = AtomicUsize::new(0);
        pub static ESTATS_READS: AtomicUsize = AtomicUsize::new(0);
        pub static FALLBACK_READS: AtomicUsize = AtomicUsize::new(0);

        pub fn test_fallback() -> bool {
            std::env::var_os("WEB_ACCESS_TEST_REQUIRE_ESTATS").is_none()
        }

        pub fn refused_in_tests() {
            REFUSED.fetch_add(1, Ordering::SeqCst);
        }

        pub fn read_in_tests() {
            ESTATS_READS.fetch_add(1, Ordering::SeqCst);
        }

        pub fn fallback_in_tests(r: &WindowsReading) -> u64 {
            FALLBACK_READS.fetch_add(1, Ordering::SeqCst);
            r.bytes_out
                .saturating_sub(r.bytes_retrans + r.bytes_in_flight)
        }
    }
}

/// Which source this test process read acknowledged bytes from, for a test's output.
#[cfg(test)]
pub fn ack_source() -> String {
    #[cfg(windows)]
    {
        use estats::{ESTATS_READS, FALLBACK_READS, REFUSED};
        format!(
            "acknowledged bytes: EStats reads {}, SIO_TCP_INFO fallback reads {} (EStats refused to \
             this process on {} connections)",
            ESTATS_READS.load(Ordering::SeqCst),
            FALLBACK_READS.load(Ordering::SeqCst),
            REFUSED.load(Ordering::SeqCst)
        )
    }
    #[cfg(not(windows))]
    String::from("acknowledged bytes: TCP_INFO tcpi_bytes_acked")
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

#[cfg(all(test, any(target_os = "linux", windows)))]
impl Paced<tokio::net::TcpStream> {
    pub fn send_buffer_and_queue(&self) -> (usize, u64) {
        let socket = socket2::SockRef::from(&self.io);
        let acks = Acks::of(&self.io).unwrap();
        let sample = figures(&socket, &acks).expect("the server's acknowledgement count");
        let queued = sample
            .queued
            .unwrap_or_else(|| self.ledger.written().saturating_sub(sample.acknowledged));
        (socket.send_buffer_size().unwrap(), queued)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Review 4's LAN case, recorded on a Windows server with Linux clients reading at 0.75 and 0.9
    /// of the standard floor: each line is SIO_TCP_INFO version 0's BytesOut, BytesRetrans and
    /// BytesInFlight, the EStats Data read's result, EnableCollection and ThruBytesAcked, and the
    /// client's own count of bytes received (tcpi_bytes_received) at the same moment.
    const RECORDED: [(u64, u64, u64, u32, bool, u64, u64); 5] = [
        // Plain, 0.75x, default receive buffer, at 242.0 s and 279.6 s.
        (399_755, 1_510, 1, 0, true, 386_292, 386_292),
        (447_935, 1_522, 1, 0, true, 432_884, 432_884),
        // Plain, 0.9x, at 279.4 s.
        (500_717, 1_532, 1, 0, true, 485_732, 485_732),
        // TLS, 0.75x and 0.9x, at 279.3 s and 279.1 s.
        (451_148, 70, 0, 0, true, 433_670, 433_670),
        (520_377, 85, 0, 0, true, 503_816, 503_816),
    ];

    /// On Windows the count is the client's own: on every recorded line the figure chosen equals
    /// what the client received, where BytesOut less BytesRetrans and BytesInFlight, the figure
    /// before this one, ran 11,952 to 17,408 bytes ahead of it.
    #[test]
    fn windows_counts_exactly_what_a_slow_linux_client_received() {
        for (out, retrans, in_flight, rc, on, thru, received) in RECORDED {
            let reading = WindowsReading {
                bytes_out: out,
                bytes_retrans: retrans,
                bytes_in_flight: in_flight,
                estats_rc: rc,
                estats_on: on,
                thru_bytes_acked: thru,
            };
            let before = out - retrans - in_flight;
            println!(
                "received {received}: counted {:?}, the figure before {before} ({} ahead)",
                windows_acknowledged(&reading),
                before - received
            );
            assert!(before - received >= 11_952);
            assert_eq!(windows_acknowledged(&reading), Some(received));
        }
    }

    /// A read with collection off succeeds with undefined values (recorded: 25,896,178,900,598,896
    /// after 100,000 bytes), and a failed read gives nothing: neither is a count.
    #[test]
    fn a_windows_read_with_collection_off_or_failed_is_no_count() {
        let off = WindowsReading {
            bytes_out: 100_000,
            bytes_retrans: 0,
            bytes_in_flight: 0,
            estats_rc: 0,
            estats_on: false,
            thru_bytes_acked: 25_896_178_900_598_896,
        };
        assert_eq!(windows_acknowledged(&off), None);
        let failed = WindowsReading {
            estats_rc: 1168,
            estats_on: true,
            thru_bytes_acked: 100_000,
            ..off
        };
        assert_eq!(windows_acknowledged(&failed), None);
    }
}
