//! Each accepted connection's monitor: a task of its own, apart from the task serving the
//! connection, that owns a share of the slot, a duplicate of the socket and its lease.
//!
//! The resource it guards is the kernel's send queue for the socket, which lives from the first
//! byte written until the socket is gone, whatever hyper, the lease or the serving task are doing.
//! So the monitor reads the kernel's figures for the socket through its own handle every
//! `MONITOR_STEP`, on a fixed clock that nothing the connection does moves, for the connection's
//! whole life. What the client acknowledged is the kernel's exact count (`pace::Acks`); a
//! connection whose count cannot be read is aborted, never judged on another figure:
//!
//! - While bytes are queued for the client, the client must keep up with the floor rate,
//!   `floor_bytes` per `window`, as a running count: its credit is what it acknowledged less the
//!   floor rate times the time bytes are queued, and never more than `FLOOR_CREDIT_WINDOWS`
//!   windows' floors (128 KiB at the standard floor). An empty queue forgives any deficit and
//!   leaves positive credit intact. When the credit falls below `-floor_bytes`, the client
//!   is a floor behind and the socket is aborted within a `MONITOR_STEP`. If no further writes
//!   add to Q, then from when Q bytes begin to queue, the drain-or-cut bound is
//!   (Q + 128 KiB + 16 KiB) / the floor rate plus two
//!   `MONITOR_STEP` intervals, 250.5 s on Linux and 260.5 s on Windows for a full queue.
//!   Acknowledgements are credited on every sample, including the one where the queue drains;
//!   only intervals that began queued incur floor debt.
//! - At the lease, while no request with a live sign-in has lifted it, the socket is aborted,
//!   whatever remains to send.
//! - Once every holder of the stream has let it go, by returning, a hyper error, a panic or an
//!   abort, the monitor drains the queue under the same floor and lease, then closes the socket
//!   gracefully: the FIN goes out once the client's window is open, and it must be acknowledged
//!   within a window.
//!
//! An abort sets SO_LINGER to zero; on Linux it also disconnects the socket through the monitor's
//! handle, which sends a reset and frees the queue at once; then it aborts the tasks holding the
//! stream, waits for them to let it go, and closes the last handle, which on Windows sends the
//! reset. The monitor releases its share after this or the graceful close. The last socket to
//! close releases the slot.

use crate::pace::{figures, Acks, Figures, Hold, Ledger, Pace, Watch};
use crate::socket::Slot;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;
use tracing::debug;

/// The tasks holding a connection's stream: the task serving it, and the WebSocket session that
/// takes it over on an upgrade. An abort ends each, which drops the stream.
#[derive(Debug, Clone, Default)]
pub struct Holders(Arc<Mutex<Vec<AbortHandle>>>);

impl Holders {
    pub fn add(&self, task: AbortHandle) {
        let mut tasks = self.0.lock().unwrap_or_else(|p| p.into_inner());
        tasks.retain(|t| !t.is_finished());
        tasks.push(task);
    }

    fn abort(&self) {
        for t in self.0.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            t.abort();
        }
    }
}

/// The lease as the connection keeps it: when the connection is closed, or none while its latest
/// request has shown a live sign-in.
pub type Lease = watch::Sender<Option<Instant>>;

/// How the monitor ended a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The queue drained and the FIN was acknowledged.
    Closed,
    /// The client reset or closed the connection itself.
    ByClient,
    /// Aborted: the client acknowledged under the floor while bytes waited for it.
    Floor,
    /// Aborted at the lease.
    Lease,
    /// Aborted: the close was cut above TLS.
    CloseCut,
    /// No figures to judge by on this platform: closed as the holders let it go.
    Unmeasured,
    /// Aborted: the socket's figures could not be read.
    Unreadable,
}

pub struct Monitor {
    socket: socket2::Socket,
    acks: Acks,
    /// The slot remains charged while this duplicate can retain the accepted socket's queue.
    slot: Slot,
    lease: watch::Receiver<Option<Instant>>,
    let_go: oneshot::Receiver<()>,
    ledger: Arc<Ledger>,
    holders: Holders,
    pace: Pace,
    watch: Option<Arc<Watch>>,
    peer: SocketAddr,
}

/// What the connection's other holders keep of its monitor: the lease to move or lift, the list
/// of tasks to register, the ledger and the `Hold` for the stream.
pub struct Watched {
    pub lease: Arc<Lease>,
    pub holders: Holders,
    pub ledger: Arc<Ledger>,
    pub hold: Hold,
}

/// What a sample says about the queue: bytes waiting for the client, its acknowledged count.
struct Sample {
    figures: Figures,
    queued: u64,
}

impl Monitor {
    /// A monitor for `stream`, through a duplicate of its handle and its count of acknowledged
    /// bytes, leased until `lease` (none: not leased), and what the stream's other holders keep of
    /// it.
    pub fn new(
        stream: &tokio::net::TcpStream,
        acks: Acks,
        slot: Slot,
        lease: Option<Instant>,
        pace: Pace,
        watch: Option<Arc<Watch>>,
        peer: SocketAddr,
    ) -> std::io::Result<(Self, Watched)> {
        let socket = socket2::SockRef::from(stream).try_clone()?;
        let lease = Arc::new(Lease::new(lease));
        let (hold, let_go) = oneshot::channel();
        let watched = Watched {
            lease: Arc::clone(&lease),
            holders: Holders::default(),
            ledger: Arc::new(Ledger::default()),
            hold: Hold::new(hold),
        };
        let monitor = Self {
            socket,
            acks,
            slot,
            lease: lease.subscribe(),
            let_go,
            ledger: Arc::clone(&watched.ledger),
            holders: watched.holders.clone(),
            pace,
            watch,
            peer,
        };
        Ok((monitor, watched))
    }

    fn sample(&self) -> Option<Sample> {
        let figures = figures(&self.socket, &self.acks)?;
        // Where the kernel does not report its queue, it is what was written less what was
        // acknowledged.
        let queued = figures
            .queued
            .unwrap_or_else(|| self.ledger.written().saturating_sub(figures.acknowledged));
        Some(Sample { figures, queued })
    }

    /// Runs until the accepted socket is closed, then releases its share of the slot.
    pub async fn run(mut self) {
        let ended = self.watch_over().await;
        debug!(peer = %self.peer, ?ended, "connection closed");
        drop(self.socket);
        drop(self.slot);
        if let Some(w) = &self.watch {
            if matches!(ended, Ended::Floor | Ended::CloseCut) {
                w.connection_cut();
            }
            w.connection_ended();
        }
    }

    async fn watch_over(&mut self) -> Ended {
        let step = MONITOR_STEP.min(self.pace.window / 10);
        let mut gone = false;
        let mut lease_open = true;
        let mut until = *self.lease.borrow_and_update();
        let mut credit = Credit::new(self.pace, Instant::now());
        // When the FIN went out.
        let mut fin_at: Option<Instant> = None;
        let mut fin_wait_by = None;
        // Samples on a fixed clock: a lease moved by every request, faster than a step, must not
        // put them off. With no further writes to Q, queue onset may precede its first queued
        // sample by one step; drain or cut follows within (Q + 128 KiB + 16 KiB) / floor rate
        // plus two steps from that onset.
        let mut clock = tokio::time::interval_at(Instant::now() + step, step);
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let expiry = async move {
                match until {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = &mut self.let_go, if !gone => gone = true,
                () = expiry => return self.abort(Ended::Lease, gone).await,
                r = self.lease.changed(), if lease_open => {
                    match r {
                        Ok(()) => until = *self.lease.borrow_and_update(),
                        Err(_) => lease_open = false,
                    }
                    continue;
                }
                _ = clock.tick() => {}
            }
            if gone && self.ledger.was_cut() {
                return self.abort(Ended::CloseCut, gone).await;
            }
            let Some(s) = self.sample() else {
                // On Linux and Windows a socket whose figures cannot be read is aborted, so no
                // floor runs blind and nothing it holds outlives the slot; a platform with no
                // figures closes as the holders let go.
                if cfg!(any(target_os = "linux", windows)) {
                    debug!(peer = %self.peer, "the connection's figures cannot be read");
                    return self.abort(Ended::Unreadable, gone).await;
                }
                if !gone {
                    continue;
                }
                return Ended::Unmeasured;
            };
            #[cfg(test)]
            if let Some(watch) = &self.watch {
                watch.sampled(s.figures.acknowledged, s.queued);
            }
            let now = Instant::now();
            let standing = credit.observe(s.figures.acknowledged, s.queued, now);
            if s.figures.closed {
                if gone {
                    return match fin_at {
                        Some(_) => Ended::Closed,
                        None => Ended::ByClient,
                    };
                }
                continue;
            }
            if let Some(at) = fin_at {
                if s.figures.fin_acked {
                    return Ended::Closed;
                }
                if now >= at + self.pace.window {
                    return self.abort(Ended::Floor, gone).await;
                }
                continue;
            }
            if s.queued > 0 {
                fin_wait_by = None;
                if standing == Standing::Behind {
                    debug!(
                        peer = %self.peer,
                        credit = credit.bytes(),
                        queued = s.queued,
                        "a floor behind the floor rate"
                    );
                    return self.abort(Ended::Floor, gone).await;
                }
                continue;
            }
            if gone {
                // With no data queued, the FIN has its own deadline to wait for an open window.
                if s.figures.window == Some(0) {
                    let by = *fin_wait_by.get_or_insert_with(|| now + credit.wait_remaining());
                    if now >= by {
                        return self.abort(Ended::Floor, gone).await;
                    }
                    continue;
                }
                // Drained: the FIN, which the client must acknowledge within a window.
                let _ = self.socket.shutdown(std::net::Shutdown::Write);
                fin_at = Some(now);
            }
        }
    }

    /// The socket closed with a reset, its queue dropped, once every holder has let it go.
    async fn abort(&mut self, why: Ended, gone: bool) -> Ended {
        debug!(peer = %self.peer, ?why, "aborting the connection");
        let _ = self.socket.set_linger(Some(Duration::ZERO));
        #[cfg(target_os = "linux")]
        disconnect(&self.socket);
        self.holders.abort();
        if !gone {
            let _ = (&mut self.let_go).await;
        }
        why
    }
}

/// How often the monitor reads the kernel's figures. Graceful release needs a sample to send
/// the FIN and a later sample to see its acknowledgement.
pub const MONITOR_STEP: Duration = Duration::from_millis(250);

/// The floor as a running count while bytes wait for the client, in bytes times the window's
/// nanoseconds, so the floor rate is never divided out and the count is exact: acknowledged bytes
/// count `window` each, and each nanosecond of waiting owes `floor_bytes`.
#[derive(Debug)]
struct Credit {
    highest_acknowledged: u64,
    sampled_at: Instant,
    was_queued: bool,
    scaled: i128,
    /// `FLOOR_CREDIT_WINDOWS` windows' floors.
    cap: i128,
    /// One floor: the client is cut once it is further behind than this.
    floor: i128,
    window_ns: i128,
    floor_bytes: i128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    Within,
    Behind,
}

impl Credit {
    fn new(pace: Pace, now: Instant) -> Self {
        let window_ns = i128::try_from(pace.window.as_nanos()).unwrap_or(i128::MAX);
        let floor_bytes = i128::try_from(pace.floor_bytes).unwrap_or(i128::MAX);
        let cap = i128::try_from(pace.credit_cap()).unwrap_or(i128::MAX);
        Self {
            highest_acknowledged: 0,
            sampled_at: now,
            was_queued: false,
            scaled: 0,
            cap: cap.saturating_mul(window_ns),
            floor: floor_bytes.saturating_mul(window_ns),
            window_ns,
            floor_bytes,
        }
    }

    /// Every readable sample credits its new acknowledgements, including a draining sample.
    /// Only time following a queued sample incurs the floor rate.
    fn observe(&mut self, acknowledged: u64, queued: u64, now: Instant) -> Standing {
        let gained = i128::from(acknowledged.saturating_sub(self.highest_acknowledged))
            .saturating_mul(self.window_ns);
        let nanos = if self.was_queued {
            i128::try_from(now.saturating_duration_since(self.sampled_at).as_nanos())
                .unwrap_or(i128::MAX)
        } else {
            0
        };
        let owed = self.floor_bytes.saturating_mul(nanos);
        self.scaled = self
            .scaled
            .saturating_add(gained)
            .saturating_sub(owed)
            .min(self.cap);
        self.highest_acknowledged = self.highest_acknowledged.max(acknowledged);
        self.sampled_at = now;
        self.was_queued = queued > 0;
        if queued == 0 {
            self.scaled = self.scaled.max(0);
            Standing::Within
        } else if self.scaled < -self.floor {
            Standing::Behind
        } else {
            Standing::Within
        }
    }

    /// With no more acknowledgements, how long the carried credit and one floor last.
    fn wait_remaining(&self) -> Duration {
        let ns = self
            .scaled
            .saturating_add(self.floor)
            .checked_div(self.floor_bytes);
        Duration::from_nanos(ns.and_then(|n| u64::try_from(n).ok()).unwrap_or(u64::MAX))
    }

    /// The credit in whole bytes, for the log.
    fn bytes(&self) -> i128 {
        self.scaled.checked_div(self.window_ns).unwrap_or(0)
    }
}

/// connect() with AF_UNSPEC disconnects a TCP socket: the kernel sends a reset and frees its queues
/// at once, whoever else holds the socket.
#[cfg(target_os = "linux")]
fn disconnect(socket: &socket2::Socket) {
    use std::os::fd::AsRawFd;
    // SAFETY: an all-zero sockaddr is AF_UNSPEC, and connect reads only the length given.
    let unspec: libc::sockaddr = unsafe { std::mem::zeroed() };
    // SAFETY: the fd is the monitor's own, open for as long as `socket` is.
    let rc = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            &unspec,
            std::mem::size_of::<libc::sockaddr>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        debug!(error = %std::io::Error::last_os_error(), "disconnecting the socket");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_accounts_every_queue_transition_once() {
        let start = Instant::now();
        let mut credit = Credit::new(Pace::STANDARD, start);
        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(credit.observe(0, 1, at(5)), Standing::Within);
        assert_eq!(credit.bytes(), 0, "the interval before queueing is free");
        assert_eq!(credit.observe(16 * 1024, 1, at(15)), Standing::Within);
        assert_eq!(credit.bytes(), 0);
        assert_eq!(credit.observe(32 * 1024, 0, at(25)), Standing::Within);
        assert_eq!(
            credit.bytes(),
            0,
            "the draining ACK pays for its queued interval"
        );
        assert_eq!(credit.observe(32 * 1024, 1, at(26)), Standing::Within);
        assert_eq!(credit.observe(32 * 1024, 1, at(35)), Standing::Within);
        assert!(credit.bytes() < 0);
        assert_eq!(credit.observe(32 * 1024, 0, at(36)), Standing::Within);
        assert_eq!(credit.bytes(), 0, "an empty queue forgives a deficit");
        assert_eq!(
            credit.observe(10 * 1024 * 1024, 0, at(37)),
            Standing::Within
        );
        assert_eq!(credit.bytes(), 128 * 1024, "carry is capped");
        assert_eq!(credit.observe(1, 1, at(38)), Standing::Within);
        assert_eq!(
            credit.bytes(),
            128 * 1024,
            "a count regression adds nothing"
        );
        assert_eq!(credit.observe(1, 1, at(128)), Standing::Within);
        assert_eq!(credit.bytes(), -16 * 1024);
        assert_eq!(
            credit.observe(1, 1, at(128) + Duration::from_nanos(1)),
            Standing::Behind
        );
        assert_eq!(credit.observe(1, 0, at(129)), Standing::Within);
        assert_eq!(credit.bytes(), 0);
        assert_eq!(
            credit.observe(10 * 1024 * 1024, 1, at(130)),
            Standing::Within
        );
        assert_eq!(
            credit.bytes(),
            0,
            "an old high count is never credited twice"
        );
    }

    /// At the standard pace a client that takes nothing for one window, in forty samples a
    /// `MONITOR_STEP` apart, owes exactly one floor and is kept; a nanosecond more and it is cut.
    #[test]
    fn a_client_exactly_a_floor_behind_is_kept_and_a_nanosecond_more_is_cut() {
        let start = Instant::now();
        let mut credit = Credit::new(Pace::STANDARD, start);
        assert_eq!(credit.observe(0, 1, start), Standing::Within);
        for sample in 1..=40 {
            assert_eq!(
                credit.observe(0, 1, start + MONITOR_STEP * sample),
                Standing::Within
            );
        }
        assert_eq!(credit.bytes(), -16 * 1024);
        assert_eq!(
            credit.observe(
                0,
                1,
                start + Pace::STANDARD.window + Duration::from_nanos(1)
            ),
            Standing::Behind
        );
    }

    /// What a client takes ahead is carried up to the cap and no further: after 10 MiB at once, a
    /// client that stops is a floor behind 90 s later, (128 KiB + 16 KiB) / 1,638.4 B/s. A sample
    /// with the queue empty keeps that credit and forgives any deficit.
    #[test]
    fn the_credit_carries_at_most_the_cap_and_an_empty_queue_forgives_a_deficit() {
        let start = Instant::now();
        let mut credit = Credit::new(Pace::STANDARD, start);
        assert_eq!(credit.observe(10 * 1024 * 1024, 0, start), Standing::Within);
        assert_eq!(credit.bytes(), 128 * 1024);
        assert_eq!(credit.observe(10 * 1024 * 1024, 1, start), Standing::Within);
        assert_eq!(
            credit.observe(10 * 1024 * 1024, 1, start + Duration::from_secs(90)),
            Standing::Within
        );
        assert_eq!(credit.bytes(), -16 * 1024);
        assert_eq!(
            credit.observe(
                10 * 1024 * 1024,
                1,
                start + Duration::from_secs(90) + Duration::from_nanos(1)
            ),
            Standing::Behind
        );
        assert_eq!(
            credit.observe(10 * 1024 * 1024, 0, start + Duration::from_secs(91)),
            Standing::Within
        );
        assert_eq!(credit.bytes(), 0);
        assert_eq!(
            credit.observe(10 * 1024 * 1024, 1, start + Duration::from_secs(101)),
            Standing::Within
        );
    }

    #[test]
    fn a_window_acknowledged_before_an_empty_sample_covers_the_next_gap() {
        let start = Instant::now();
        let mut credit = Credit::new(Pace::STANDARD, start);
        assert_eq!(credit.observe(72 * 1024, 0, start), Standing::Within);
        assert_eq!(credit.observe(72 * 1024, 1, start), Standing::Within);
        for sample in 1..=41 {
            assert_eq!(
                credit.observe(72 * 1024, 1, start + MONITOR_STEP * sample),
                Standing::Within,
                "cut at sample {sample}"
            );
        }
        assert_eq!(credit.bytes(), 56_934);
    }
}
