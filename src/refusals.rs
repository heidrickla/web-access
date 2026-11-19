//! Refused sign-ins on their way to the activity log. A password sign-in's refusal and a single
//! sign-on refusal are both made by a sender nobody has authenticated, so neither is written on the
//! request's path: each row is queued without waiting and written by one task, within a budget of
//! bytes an hour, and what the budget or a full queue turns away is counted and written as one row.

use crate::app::App;
use crate::saml::{QUOTED_MAX_BYTES, REFUSAL_MAX_BYTES};
use crate::web::{ApiError, Shared};
use axum::http::StatusCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

/// Refusal rows waiting for the activity log, each at most `REFUSAL_ROW_MAX_BYTES`, so the queue
/// holds at most `REFUSALS_HELD_MAX_BYTES`. The queue fills only while its writer waits for the
/// gate (an import holds it) and refusals keep coming; a refusal past it is answered all the same
/// and counted.
pub const REFUSALS_WAITING: usize = 1024;

/// The most a queued refusal row holds, 4,728 bytes: the actor, quoted, at most
/// `QUOTED_MAX_BYTES`; `single sign-on: ` and the refusal, at most `REFUSAL_MAX_BYTES`; and
/// `ROW_FIXED_BYTES`. A longer row is cut to it as it is queued.
pub const REFUSAL_ROW_MAX_BYTES: usize =
    QUOTED_MAX_BYTES + "single sign-on: ".len() + REFUSAL_MAX_BYTES + ROW_FIXED_BYTES;

/// The most the refusal queue holds, 4,841,472 bytes: `REFUSALS_WAITING` rows of
/// `REFUSAL_ROW_MAX_BYTES`.
pub const REFUSALS_HELD_MAX_BYTES: usize = REFUSALS_WAITING * REFUSAL_ROW_MAX_BYTES;

/// A row's own bytes besides its text: its slot in the queue, two boxed strings, 32, and its
/// share of the header of the queue's block of 32 slots, at most 32 more.
const ROW_FIXED_BYTES: usize = 64;

/// What a row costs the hour's budget besides its text, 64: as the activity log stores it, its
/// action (`signin.refused`, 14 bytes), its time and id (16), SQLite's record header and cell
/// pointer (under 16), and its entry in the `audit_at` index (under 18).
pub const ROW_STORED_BYTES: usize = 64;

/// Refusal bytes the activity log takes an hour, 128 KiB, rows costing their text and
/// `ROW_STORED_BYTES`: about 1,000 refused password sign-ins an hour, 28 refusals of the largest
/// kind. Past it a refusal is answered all the same, and counted rather than written.
pub const REFUSAL_BYTES_PER_HOUR: usize = 128 * 1024;
pub const REFUSAL_HOUR: Duration = Duration::from_secs(60 * 60);

/// The count of refusals not written goes in at most one row a minute.
pub const LOST_ROW_EVERY: Duration = Duration::from_secs(60);

/// The longest row of that count, 280 bytes: its text below with the two times, a count of 20
/// digits and the two figures, and its actor.
#[cfg(test)]
pub const LOST_ROW_MAX_BYTES: usize = 280;

/// What the activity log's refusal rows take a day at most, 3,641,088 bytes of row: the hour's
/// budget 24 times and a count row a minute. SQLite keeps them in at most twice that on disk
/// (`AUDIT_STORED_FACTOR`; measured 1.03 for the largest rows), and `audit_days` days of them
/// are kept.
#[cfg(test)]
pub const REFUSAL_BYTES_PER_DAY: usize =
    24 * REFUSAL_BYTES_PER_HOUR + 24 * 60 * (LOST_ROW_MAX_BYTES + ROW_STORED_BYTES);

/// How much larger the database grows than the row bytes it took, at most: pages are 4 KiB and a
/// row spills what does not fit into pages of its own. Measured by
/// `the_activity_log_stores_a_refusal_in_at_most_twice_its_bytes`.
#[cfg(test)]
pub const AUDIT_STORED_FACTOR: usize = 2;

/// The actor of the row that counts refusals not written.
const COUNTER: &str = "(refusals)";

/// What is appended to a row cut to `REFUSAL_ROW_MAX_BYTES`.
const CUT: &str = " ... (cut)";

/// A refusal on its way to the activity log, each text exactly sized.
struct Row {
    who: Box<str>,
    detail: Box<str>,
}

/// `s` cut to at most `max` bytes, at a character boundary.
fn floor(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl Row {
    /// The row as it is queued: `who` at most `QUOTED_MAX_BYTES`, and the whole at most
    /// `REFUSAL_ROW_MAX_BYTES`, the detail cut and marked when it would pass it.
    fn new(who: &str, detail: String) -> Self {
        let who = floor(who, QUOTED_MAX_BYTES);
        let room = REFUSAL_ROW_MAX_BYTES - ROW_FIXED_BYTES - who.len();
        let detail = if detail.len() <= room {
            detail.into_boxed_str()
        } else {
            format!("{}{CUT}", floor(&detail, room - CUT.len())).into_boxed_str()
        };
        Self {
            who: who.into(),
            detail,
        }
    }

    /// What the row costs the hour's budget.
    fn cost(&self) -> usize {
        self.who.len() + self.detail.len() + ROW_STORED_BYTES
    }
}

/// Refusals the budget or a full queue turned away, written as one row.
#[derive(Default)]
struct Lost {
    count: u64,
    first: i64,
    last: i64,
}

/// The hour's budget: when the hour began and what it has taken.
#[derive(Default)]
struct Budget {
    began: Option<Instant>,
    used: usize,
}

/// What the writer shares with the log, so the app being dropped ends the writer.
#[derive(Default)]
struct Progress {
    lost: Mutex<Lost>,
    /// Woken when a refusal is counted, so its row does not wait for another refusal.
    counted: Notify,
    /// Rows queued and not yet written.
    pending: AtomicUsize,
    /// Woken after each write, for the tests' wait.
    written: Notify,
}

impl Progress {
    fn lost_pending(&self) -> bool {
        lock(&self.lost).count > 0
    }

    fn take_lost(&self) -> Option<Lost> {
        let mut lost = lock(&self.lost);
        (lost.count > 0).then(|| std::mem::take(&mut *lost))
    }
}

/// Every `signin.refused` row goes through here, written by one task under a shared hold of the
/// gate, so a refusal is answered at once whatever holds the gate. The writer starts with the
/// first sign-in request and ends when the app is dropped.
pub struct RefusalLog {
    queue: mpsc::Sender<Row>,
    unstarted: Mutex<Option<mpsc::Receiver<Row>>>,
    budget: Mutex<Budget>,
    shared: Arc<Progress>,
}

impl RefusalLog {
    pub fn new() -> Self {
        let (queue, rows) = mpsc::channel(REFUSALS_WAITING);
        Self {
            queue,
            unstarted: Mutex::new(Some(rows)),
            budget: Mutex::default(),
            shared: Arc::default(),
        }
    }

    /// Starts the writer, once. It holds the app weakly, so the app's queue ending ends it.
    pub fn start(&self, app: &Shared) {
        if let Some(rows) = lock(&self.unstarted).take() {
            tokio::spawn(write_refusals(
                Arc::downgrade(app),
                rows,
                Arc::clone(&self.shared),
            ));
        }
    }

    /// Whether the hour's budget has room for `cost` at `at`, taking it if so.
    fn admit(&self, cost: usize, at: Instant) -> bool {
        let mut b = lock(&self.budget);
        if b.began
            .is_none_or(|t| at.saturating_duration_since(t) >= REFUSAL_HOUR)
        {
            *b = Budget {
                began: Some(at),
                used: 0,
            };
        }
        if b.used + cost > REFUSAL_BYTES_PER_HOUR {
            return false;
        }
        b.used += cost;
        true
    }

    /// Queues a row without waiting. Past the hour's budget or with the queue full, the row is
    /// counted instead.
    pub fn record(&self, who: &str, detail: String) {
        let row = Row::new(who, detail);
        if !self.admit(row.cost(), Instant::now()) {
            self.count("the hour's budget is spent");
            return;
        }
        self.shared.pending.fetch_add(1, Ordering::SeqCst);
        if self.queue.try_send(row).is_err() {
            self.shared.pending.fetch_sub(1, Ordering::SeqCst);
            self.count("the queue is full");
        }
    }

    /// Counts a refusal not written and wakes the writer, which writes the count.
    fn count(&self, why: &str) {
        {
            let mut lost = lock(&self.shared.lost);
            let at = crate::store::now();
            if lost.count == 0 {
                lost.first = at;
                tracing::error!(
                    why,
                    "sign-in refusals are not being written to the activity log; they are counted \
                     and the count is written"
                );
            }
            lost.count += 1;
            lost.last = at;
        }
        self.shared.counted.notify_one();
    }

    /// The refusal's error, its row queued: `single sign-on: ` and why.
    pub fn refuse(&self, who: &str, status: StatusCode, why: String) -> ApiError {
        self.record(who, format!("single sign-on: {why}"));
        ApiError::new(status, why)
    }

    /// Fills the queue, as a writer held at the gate would find it, with rows of `who` and
    /// `detail` bytes, outside the hour's budget.
    #[cfg(test)]
    pub fn fill(&self, who: usize, detail: usize) {
        while self.queue.capacity() > 0 {
            let row = Row::new(&"w".repeat(who), "d".repeat(detail));
            self.shared.pending.fetch_add(1, Ordering::SeqCst);
            if self.queue.try_send(row).is_err() {
                self.shared.pending.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// Refusals turned away and not yet written.
    #[cfg(test)]
    pub fn lost(&self) -> u64 {
        lock(&self.shared.lost).count
    }

    /// Spends the hour's budget, as a flood of refusals would.
    #[cfg(test)]
    pub fn spend_budget(&self) {
        let mut b = lock(&self.budget);
        b.began = Some(Instant::now());
        b.used = REFUSAL_BYTES_PER_HOUR;
    }
}

impl Default for RefusalLog {
    fn default() -> Self {
        Self::new()
    }
}

/// The writer: each row under a shared hold of the gate, as any request writes, and the count of
/// refusals not written as soon as there is one, at most once a minute.
async fn write_refusals(app: Weak<App>, mut rows: mpsc::Receiver<Row>, shared: Arc<Progress>) {
    let mut next_count = Instant::now();
    loop {
        let counting = shared.lost_pending();
        tokio::select! {
            biased;
            row = rows.recv() => {
                let Some(row) = row else { return };
                let Some(app) = app.upgrade() else { return };
                {
                    let _shared = app.gate.read().await;
                    app.store.audit(&row.who, "signin.refused", &row.detail);
                }
                shared.pending.fetch_sub(1, Ordering::SeqCst);
                shared.written.notify_waiters();
            }
            () = tokio::time::sleep_until(next_count), if counting => {
                let Some(app) = app.upgrade() else { return };
                if let Some(lost) = shared.take_lost() {
                    tracing::error!(
                        lost = lost.count,
                        "sign-in refusals were not written to the activity log"
                    );
                    let _shared = app.gate.read().await;
                    app.store.audit(COUNTER, "signin.refused", &lost_row(&lost));
                }
                next_count = Instant::now() + LOST_ROW_EVERY;
                shared.written.notify_waiters();
            }
            () = shared.counted.notified(), if !counting => {}
        }
    }
}

/// The row that counts refusals not written.
fn lost_row(lost: &Lost) -> String {
    format!(
        "{} refusals not recorded between {} and {}: past the activity log's {} bytes of \
         refusals an hour, or with its queue of {} full",
        lost.count,
        utc(lost.first),
        utc(lost.last),
        REFUSAL_BYTES_PER_HOUR,
        REFUSALS_WAITING
    )
}

/// `2026-11-18 12:00:00 UTC` from unix seconds.
fn utc(secs: i64) -> String {
    let (y, m, d, h, mi, s) = crate::migrate::utc_parts(secs);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Waits until every refusal queued so far, and the count of any turned away, is in the activity
/// log. The one wait for a test that reads the log after a refusal.
#[cfg(test)]
pub async fn written(app: &Shared) {
    app.refusals.start(app);
    let shared = &app.refusals.shared;
    let wait = async {
        loop {
            let notified = shared.written.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if shared.pending.load(Ordering::SeqCst) == 0 && !shared.lost_pending() {
                return;
            }
            notified.await;
        }
    };
    tokio::time::timeout(Duration::from_secs(120), wait)
        .await
        .expect("the refusal writer did not drain in two minutes");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_queue_holds_at_most_its_derived_bytes() {
        // Filled with rows of the longest actor and refusal: what it holds, by the allocator.
        let log = RefusalLog::new();
        let base = crate::heap::live();
        log.fill(
            QUOTED_MAX_BYTES,
            "single sign-on: ".len() + REFUSAL_MAX_BYTES,
        );
        let held = (crate::heap::live() - base) as usize;
        eprintln!("{held} bytes held by a full queue of the longest rows");
        assert!(held <= REFUSALS_HELD_MAX_BYTES, "{held}");
        assert!(
            held > REFUSALS_HELD_MAX_BYTES * 9 / 10,
            "{held}: not the rows"
        );
        assert_eq!(REFUSAL_ROW_MAX_BYTES, 4_728);
        assert_eq!(REFUSALS_HELD_MAX_BYTES, 4_841_472);
    }

    #[test]
    fn a_row_longer_than_its_limit_is_cut_to_it() {
        // In a release build as in a debug one: the actor to a quote's length, and the detail to
        // what is left, marked as cut, at a character boundary.
        let row = Row::new(&"w".repeat(5000), format!("a{}", "\u{e9}".repeat(5000)));
        let bytes = row.who.len() + row.detail.len() + ROW_FIXED_BYTES;
        eprintln!("cut to {bytes} bytes");
        assert_eq!(row.who.len(), QUOTED_MAX_BYTES);
        assert!(bytes <= REFUSAL_ROW_MAX_BYTES, "{bytes}");
        assert!(bytes > REFUSAL_ROW_MAX_BYTES - 2, "{bytes}");
        assert!(row.detail.ends_with(CUT));
        let short = Row::new("jdoe", "local password did not match".into());
        assert_eq!(&*short.detail, "local password did not match");
    }

    #[test]
    fn the_hours_budget_admits_its_bytes_and_then_nothing_until_the_hour_ends() {
        let log = RefusalLog::new();
        let start = Instant::now();
        let row = Row::new("jdoe", "x".repeat(1000));
        let cost = row.cost();
        let fit = REFUSAL_BYTES_PER_HOUR / cost;
        for i in 0..fit {
            assert!(log.admit(cost, start), "row {i} of {fit} refused");
        }
        assert!(!log.admit(cost, start));
        assert!(!log.admit(cost, start + REFUSAL_HOUR - Duration::from_secs(1)));
        assert!(log.admit(cost, start + REFUSAL_HOUR));
    }

    #[test]
    fn the_activity_log_stores_a_refusal_in_at_most_twice_its_bytes() {
        // Rows of the largest size and of a password sign-in's, into a fresh database: what its
        // files grew by, over what the rows cost the budget.
        for (what, who, detail) in [
            (
                "largest",
                QUOTED_MAX_BYTES,
                REFUSAL_ROW_MAX_BYTES - ROW_FIXED_BYTES - QUOTED_MAX_BYTES,
            ),
            ("password", 8, 28),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "web-access-refusals-{}",
                &crate::auth::random_token()[..12]
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("web-access.db");
            // Measured closed, when SQLite has moved the write-ahead log into the database: the
            // log itself is bounded by its checkpoint, 1,000 pages, whatever the rows.
            let size = || std::fs::metadata(&path).unwrap().len() as usize;
            drop(crate::store::Store::open(&path).unwrap());
            let before = size();
            let store = crate::store::Store::open(&path).unwrap();
            let row = Row::new(&"w".repeat(who), "d".repeat(detail));
            let n = 2000;
            for _ in 0..n {
                store.audit(&row.who, "signin.refused", &row.detail);
            }
            drop(store);
            let grew = size() - before;
            let cost = n * row.cost();
            eprintln!("{what}: {n} rows costing {cost} grew the files by {grew}");
            assert!(
                grew <= AUDIT_STORED_FACTOR * cost,
                "{what}: {grew} for {cost}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_counted_is_written_without_another_refusal_after_it() {
        // The hour's budget spent and the writer idle: one refusal is counted, and its count
        // reaches the activity log with nothing queued after it.
        let app = crate::web::tests::test_app();
        app.refusals.start(&app);
        // The writer parks first, with nothing queued or counted, so only the count's wake can
        // reach it.
        tokio::time::sleep(Duration::from_millis(1)).await;
        app.refusals.spend_budget();
        app.refusals
            .record("jdoe", "local password did not match".into());
        assert_eq!(app.refusals.lost(), 1);
        written(&app).await;
        assert_eq!(app.refusals.lost(), 0);
        let rows = app.store.audit_list(10, None).unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].actor, COUNTER);
        assert!(rows[0]
            .detail
            .starts_with("1 refusals not recorded between "));
    }

    #[test]
    fn the_stated_daily_bytes_are_their_constants() {
        assert_eq!(REFUSAL_BYTES_PER_HOUR, 131_072);
        assert_eq!(REFUSAL_BYTES_PER_DAY, 3_641_088);
        // The longest count row fits the figure given for it.
        let lost = Lost {
            count: u64::MAX,
            first: 253_402_300_799,
            last: 253_402_300_799,
        };
        let longest = lost_row(&lost).len() + COUNTER.len();
        assert!(longest <= LOST_ROW_MAX_BYTES, "{longest}");
    }
}
