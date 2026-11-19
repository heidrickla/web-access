//! Sign-in sessions and connect tickets.
//!
//! | Credential   | Carried by          | Lifetime | Stored                          |
//! |--------------|---------------------|----------|---------------------------------|
//! | session      | `wa_session` cookie | 24 h, set on the Settings tab | SHA-256 of the token, database |
//! | connect ticket | the RDP client's `authToken` | 60 s, one use | memory          |
//!
//! Sessions last a full shift by default and survive a browser restart and a service restart.
//! A connect ticket is minted when a user clicks a server, is bound to that user and that server,
//! and is spent by the WebSocket that carries the session.

use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a connect ticket may wait for its WebSocket.
pub const TICKET_TTL: Duration = Duration::from_secs(60);
pub const COOKIE: &str = "wa_session";

/// 256 bits from the OS, hex encoded.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("the OS random source failed");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the database keeps instead of the token.
pub fn token_hash(token: &str) -> Vec<u8> {
    digest(&SHA256, token.as_bytes()).as_ref().to_vec()
}

/// A persistent cookie, so closing the browser does not sign the user out. It lives as long as
/// the sign-in it carries.
pub fn session_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    format!(
        "{COOKIE}={token}; Path=/; Max-Age={max_age_secs}; HttpOnly; SameSite=Strict{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_cookie(secure: bool) -> String {
    format!(
        "{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{}",
        if secure { "; Secure" } else { "" }
    )
}

/// The value of one cookie from a `Cookie` header.
pub fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').find_map(|pair| {
        let (k, v) = pair.trim().split_once('=')?;
        (k == name && !v.is_empty()).then_some(v)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    pub user_id: i64,
    pub server_id: i64,
}

struct Issued {
    ticket: Ticket,
    minted: Instant,
}

#[derive(Default)]
pub struct Tickets {
    issued: Mutex<HashMap<String, Issued>>,
}

impl Tickets {
    pub fn issue(&self, user_id: i64, server_id: i64) -> String {
        let token = random_token();
        let mut issued = self.issued.lock().unwrap_or_else(|p| p.into_inner());
        issued.retain(|_, v| v.minted.elapsed() < TICKET_TTL);
        issued.insert(
            token.clone(),
            Issued {
                ticket: Ticket { user_id, server_id },
                minted: Instant::now(),
            },
        );
        token
    }

    /// Spend a ticket. It is removed whether or not it is still valid, so it can never be tried twice.
    pub fn redeem(&self, token: &str) -> Option<Ticket> {
        self.redeem_at(token, Instant::now())
    }

    fn redeem_at(&self, token: &str, at: Instant) -> Option<Ticket> {
        let entry = self
            .issued
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(token)?;
        (at.saturating_duration_since(entry.minted) < TICKET_TTL).then_some(entry.ticket)
    }

    pub fn clear(&self) {
        self.issued
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }
}

/// Failed local-account sign-ins allowed per username within the window before further attempts are
/// refused without checking the password.
pub const THROTTLE_FAILURES: usize = 5;
pub const THROTTLE_WINDOW: Duration = Duration::from_secs(5 * 60);

/// The most a throttle holds, the refusal queue's own figure,
/// `refusals::REFUSALS_HELD_MAX_BYTES`: a throttle's keys are the senders whose refusals that queue
/// carries, so the two are sized alike.
pub const THROTTLE_HELD_MAX_BYTES: usize = crate::refusals::REFUSALS_HELD_MAX_BYTES;

/// A key's bytes besides its times, 448: its share of the table and of the touch queue, both
/// reserved at start. The table is reserved for twice the capacity: removals leave tombstones that
/// use up hashbrown's room, and with at most half its room in use it then rehashes in place
/// rather than doubling. At a load of 7/8 in a power of two that is at most 4.57 slots of 81
/// bytes a key, 371. The queue is two places of 32 bytes a key, 64.
pub const THROTTLE_KEY_BYTES: usize = 448;

/// The keys a throttle of `limit` holds: `THROTTLE_HELD_MAX_BYTES` over a key's bytes and its
/// `limit` times. At `MAX_FAILED_SIGNINS_PER_ADDRESS` that is still more keys than the refusal
/// queue has rows.
pub const fn throttle_capacity(limit: usize) -> usize {
    THROTTLE_HELD_MAX_BYTES / (THROTTLE_KEY_BYTES + limit * std::mem::size_of::<Instant>())
}

/// The largest `failed_signins_per_address` the table's sizing admits; config refuses more.
pub const MAX_FAILED_SIGNINS_PER_ADDRESS: usize = 100;

/// A key's attempts in the window, and when it was last touched.
struct Entry {
    /// At most `limit`, oldest first, reserved at `limit` when the key is first seen.
    times: Vec<Instant>,
    /// When the key was last reported as over its budget.
    reported: Option<Instant>,
    /// The newest of `times` and `reported`: the key is forgotten a window after it.
    last: Instant,
    /// Its place in `Table::order`.
    stamp: u64,
}

/// Keys by digest, so a key of any length costs the same, and the order they were last touched in,
/// so the oldest is found without a scan. Each touch queues the key again; the places a later
/// touch left behind are skipped as they come to the front, and swept out when the queue fills.
struct Table {
    entries: HashMap<u128, Entry>,
    order: std::collections::VecDeque<(u128, u64)>,
    next: u64,
    capacity: usize,
    /// Keys forgotten to make room before their window passed.
    evicted: u64,
    /// Evictions not yet logged, and when the last line went out.
    unlogged: u64,
    logged: Option<Instant>,
    /// Places in the order queue examined, for the cost test.
    #[cfg(test)]
    steps: u64,
    /// Eviction lines logged, for the test that they are few.
    #[cfg(test)]
    lines: u64,
}

impl Table {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::with_capacity(2 * capacity + 2),
            order: std::collections::VecDeque::with_capacity(2 * capacity),
            next: 0,
            capacity,
            evicted: 0,
            unlogged: 0,
            logged: None,
            #[cfg(test)]
            steps: 0,
            #[cfg(test)]
            lines: 0,
        }
    }

    fn step(&mut self) {
        #[cfg(test)]
        {
            self.steps += 1;
        }
    }

    /// Keys whose window has passed go, oldest first, stopping at the first that has not.
    fn expire(&mut self, at: Instant) {
        while let Some(&(key, stamp)) = self.order.front() {
            self.step();
            match self.entries.get(&key) {
                Some(e) if e.stamp == stamp => {
                    if at.saturating_duration_since(e.last) < THROTTLE_WINDOW {
                        return;
                    }
                    self.entries.remove(&key);
                }
                _ => {}
            }
            self.order.pop_front();
        }
    }

    /// Moves `key` to the back of the order. The queue is swept when full, which happens at most
    /// once for every `capacity` touches, so a touch is constant work on average.
    fn touch(&mut self, key: u128, at: Instant) {
        if self.order.len() == self.order.capacity() {
            #[cfg(test)]
            {
                self.steps += self.order.len() as u64;
            }
            let entries = &self.entries;
            self.order
                .retain(|(k, s)| entries.get(k).is_some_and(|e| e.stamp == *s));
        }
        let stamp = self.next;
        self.next += 1;
        if let Some(e) = self.entries.get_mut(&key) {
            e.stamp = stamp;
            e.last = e.last.max(at);
            self.order.push_back((key, stamp));
        }
    }

    /// The entry for `key`, made when absent; when the table is full, the key touched longest ago
    /// is forgotten first, and counted. Returns the count to log when a line is due.
    fn entry(&mut self, key: u128, limit: usize, at: Instant) -> (&mut Entry, Option<u64>) {
        let mut report = None;
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.capacity {
                while let Some((old, stamp)) = self.order.pop_front() {
                    self.step();
                    if self.entries.get(&old).is_some_and(|e| e.stamp == stamp) {
                        self.entries.remove(&old);
                        self.evicted += 1;
                        self.unlogged += 1;
                        break;
                    }
                }
                if self
                    .logged
                    .is_none_or(|t| at.saturating_duration_since(t) >= THROTTLE_WINDOW)
                {
                    report = Some(std::mem::take(&mut self.unlogged));
                    self.logged = Some(at);
                    #[cfg(test)]
                    {
                        self.lines += 1;
                    }
                }
            }
            self.entries.insert(
                key,
                Entry {
                    times: Vec::with_capacity(limit),
                    reported: None,
                    last: at,
                    stamp: u64::MAX,
                },
            );
        }
        (self.entries.get_mut(&key).expect("just made"), report)
    }
}

/// Local accounts have no directory lockout policy behind them, so the proxy keeps its own, per
/// username. Directory sign-ins and single sign-on refusals are counted per client address.
///
/// The table holds at most `throttle_capacity(limit)` keys. Past that the key touched longest ago
/// is forgotten to make room, and counted: a new address is never refused for want of room, since
/// that would let a flood of addresses lock everyone out of signing in. Forgetting only lifts the
/// limit for a sender who already holds that many addresses; what any sender can make the proxy
/// do at once is bounded elsewhere (`CHECKS_WAITING`, `HASH_PERMITS`, the connection limit).
/// Every call is constant work on average, whatever the table holds.
pub struct Throttle {
    /// For the log line that counts evictions.
    name: &'static str,
    /// Failures allowed within the window; 0 for no limit.
    limit: usize,
    table: Mutex<Table>,
}

impl Default for Throttle {
    fn default() -> Self {
        Self::new("local accounts", THROTTLE_FAILURES)
    }
}

/// What the table files `key` under.
fn digest_of(key: &str) -> u128 {
    let d = digest(&SHA256, key.as_bytes());
    u128::from_le_bytes(d.as_ref()[..16].try_into().expect("32 bytes"))
}

impl Throttle {
    pub fn new(name: &'static str, limit: usize) -> Self {
        Self {
            name,
            limit,
            table: Mutex::new(Table::new(throttle_capacity(limit).max(1))),
        }
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Failures allowed within the window; 0 for no limit.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Keys the table holds at most.
    pub fn capacity(&self) -> usize {
        self.table().capacity
    }

    /// Keys forgotten to make room since start.
    #[cfg(test)]
    pub fn evicted(&self) -> u64 {
        self.table().evicted
    }

    /// Logs a count of evictions, outside the table's lock.
    fn log_evictions(&self, report: Option<u64>) {
        if let Some(n) = report {
            tracing::warn!(
                throttle = self.name,
                keys = self.capacity(),
                evicted = n,
                "the sign-in throttle is full; the keys touched longest ago are forgotten to make \
                 room, so a sender holding that many addresses is limited less; logged once in \
                 five minutes"
            );
        }
    }

    /// True the first time in a window that `key` is turned away for its budget: an attempt over
    /// the budget is answered without a record, and the budget being spent is recorded once.
    pub fn first_report(&self, key: &str) -> bool {
        self.first_report_at(key, Instant::now())
    }

    fn first_report_at(&self, key: &str, at: Instant) -> bool {
        let key = digest_of(key);
        let (first, report) = {
            let mut t = self.table();
            t.expire(at);
            let (e, report) = t.entry(key, self.limit, at);
            let first = e
                .reported
                .is_none_or(|r| at.saturating_duration_since(r) >= THROTTLE_WINDOW);
            if first {
                e.reported = Some(at);
            }
            t.touch(key, at);
            (first, report)
        };
        self.log_evictions(report);
        first
    }

    pub fn blocked(&self, key: &str) -> bool {
        self.blocked_at(key, Instant::now())
    }

    fn blocked_at(&self, key: &str, at: Instant) -> bool {
        if self.limit == 0 {
            return false;
        }
        self.table().entries.get(&digest_of(key)).is_some_and(|e| {
            e.times
                .iter()
                .filter(|t| at.saturating_duration_since(**t) < THROTTLE_WINDOW)
                .count()
                >= self.limit
        })
    }

    /// Counts an attempt before it is made, so attempts in flight at once cannot all pass a check
    /// made before any of them failed. False, and nothing counted, when the budget is spent.
    pub fn take(&self, key: &str) -> bool {
        self.take_at(key, Instant::now())
    }

    fn take_at(&self, key: &str, at: Instant) -> bool {
        self.count_at(key, at, false)
    }

    /// Records an attempt at `at`: refused when the budget is spent, unless `always`, which keeps
    /// the newest `limit` instead.
    fn count_at(&self, key: &str, at: Instant, always: bool) -> bool {
        if self.limit == 0 {
            return true;
        }
        let key = digest_of(key);
        let (taken, report) = {
            let mut t = self.table();
            t.expire(at);
            let limit = self.limit;
            let (e, report) = t.entry(key, limit, at);
            e.times
                .retain(|t| at.saturating_duration_since(*t) < THROTTLE_WINDOW);
            let taken = if e.times.len() < limit {
                e.times.push(at);
                true
            } else if always {
                e.times.remove(0);
                e.times.push(at);
                true
            } else {
                false
            };
            t.touch(key, at);
            (taken, report)
        };
        self.log_evictions(report);
        taken
    }

    /// Gives back an attempt taken by `take` that turned out not to be a wrong password.
    pub fn refund(&self, key: &str) {
        let key = digest_of(key);
        let mut t = self.table();
        if let Some(e) = t.entries.get_mut(&key) {
            e.times.pop();
            if e.times.is_empty() && e.reported.is_none() {
                t.entries.remove(&key);
            }
        }
    }

    pub fn fail(&self, key: &str) {
        self.fail_at(key, Instant::now());
    }

    fn fail_at(&self, key: &str, at: Instant) {
        self.count_at(key, at, true);
    }

    pub fn clear(&self, key: &str) {
        self.table().entries.remove(&digest_of(key));
    }

    #[cfg(test)]
    pub fn failures(&self, key: &str) -> usize {
        self.table()
            .entries
            .get(&digest_of(key))
            .map_or(0, |e| e.times.len())
    }

    /// Keys held now.
    #[cfg(test)]
    pub fn keys(&self) -> usize {
        self.table().entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_throttle_blocks_after_five_failures_and_lifts_after_the_window() {
        let t = Throttle::default();
        let start = Instant::now();
        for _ in 0..THROTTLE_FAILURES - 1 {
            t.fail_at("devtest", start);
        }
        assert!(!t.blocked_at("devtest", start));
        t.fail_at("devtest", start);
        assert!(t.blocked_at("devtest", start));
        assert!(!t.blocked_at("someone-else", start));
        assert!(!t.blocked_at("devtest", start + THROTTLE_WINDOW));
        t.fail_at("devtest", start);
        t.clear("devtest");
        assert!(!t.blocked_at("devtest", start));
    }

    #[test]
    fn an_attempt_is_counted_before_it_is_made_and_refunded_when_not_a_failure() {
        let t = Throttle::new("t", 2);
        let start = Instant::now();
        assert!(t.take_at("192.0.2.1", start));
        assert!(t.take_at("192.0.2.1", start));
        assert!(!t.take_at("192.0.2.1", start), "a third attempt in flight");
        assert_eq!(
            t.failures("192.0.2.1"),
            2,
            "a refused attempt is not counted"
        );
        assert!(
            t.take_at("192.0.2.2", start),
            "another address has its own budget"
        );
        t.refund("192.0.2.1");
        assert!(t.take_at("192.0.2.1", start));
        assert!(!t.take_at("192.0.2.1", start));
        assert!(t.take_at("192.0.2.1", start + THROTTLE_WINDOW));

        let unlimited = Throttle::new("t", 0);
        for _ in 0..100 {
            assert!(unlimited.take_at("192.0.2.1", start));
        }
        assert!(!unlimited.blocked_at("192.0.2.1", start));
    }

    #[test]
    fn a_spent_budget_is_reported_once_a_window() {
        let t = Throttle::new("t", 2);
        let start = Instant::now();
        assert!(t.first_report_at("192.0.2.1", start));
        assert!(!t.first_report_at("192.0.2.1", start + THROTTLE_WINDOW / 2));
        assert!(t.first_report_at("192.0.2.2", start));
        assert!(t.first_report_at("192.0.2.1", start + THROTTLE_WINDOW));
    }

    /// `n` distinct addresses, each taking one attempt at `at`.
    fn flood(t: &Throttle, from: usize, n: usize, at: Instant) {
        for i in from..from + n {
            assert!(
                t.take_at(&format!("flood-{i}"), at),
                "flood-{i} was refused"
            );
        }
    }

    #[test]
    fn a_full_table_forgets_the_key_touched_longest_ago_and_counts_it() {
        let t = Throttle::new("t", 2);
        let cap = t.capacity();
        let start = Instant::now();
        assert!(t.take_at("192.0.2.1", start));
        flood(&t, 0, cap - 1, start);
        assert_eq!(t.keys(), cap);
        // Touched again, the first key is now the newest; the flood's first is the oldest.
        assert!(t.take_at("192.0.2.1", start));
        assert!(
            t.take_at("192.0.2.2", start),
            "a new key was refused at a full table"
        );
        assert_eq!(t.keys(), cap);
        assert_eq!(t.evicted(), 1);
        assert_eq!(t.failures("flood-0"), 0, "the oldest key was kept");
        assert_eq!(
            t.failures("192.0.2.1"),
            2,
            "a key touched since was forgotten"
        );
        assert!(
            !t.take_at("192.0.2.1", start),
            "the kept key's budget was lost"
        );
    }

    #[test]
    fn evictions_are_logged_once_a_window_with_their_count() {
        let t = Throttle::new("t", 2);
        let cap = t.capacity();
        let start = Instant::now();
        flood(&t, 0, cap, start);
        assert_eq!(t.table().lines, 0);
        flood(&t, cap, 1000, start);
        assert_eq!(t.evicted(), 1000);
        assert_eq!(t.table().lines, 1, "more than one line in the window");
        let later = start + THROTTLE_WINDOW / 2;
        flood(&t, cap + 1000, 10, later);
        assert_eq!(t.table().lines, 1);
        // The window after the first line: one more, carrying the evictions since it.
        let next = start + THROTTLE_WINDOW;
        let report = {
            let mut table = t.table();
            table.expire(next - Duration::from_secs(1));
            let (_, report) = table.entry(digest_of("next"), 2, next);
            table.touch(digest_of("next"), next);
            report
        };
        assert_eq!(report, Some(1000 - 1 + 10 + 1));
        assert_eq!(t.table().lines, 2);
        assert_eq!(t.evicted(), 1011);
    }

    #[test]
    fn keys_whose_window_passed_go_in_time_order_without_a_scan() {
        let t = Throttle::new("t", 2);
        let start = Instant::now();
        flood(&t, 0, 1000, start);
        flood(&t, 1000, 10, start + THROTTLE_WINDOW / 2);
        assert_eq!(t.keys(), 1010);
        let before = t.table().steps;
        assert!(t.take_at("192.0.2.1", start + THROTTLE_WINDOW));
        // The first thousand are past their window; the rest are not, and are not looked at.
        assert_eq!(t.keys(), 11);
        assert_eq!(t.table().steps - before, 1001);
        assert_eq!(t.evicted(), 0, "an expiry was counted as an eviction");
    }

    /// The most places a take examines on average, whatever the table holds: its own key's place,
    /// one expiry or eviction, and its share of a sweep of the queue.
    const STEPS_PER_TAKE: u64 = 4;

    #[test]
    fn a_take_costs_the_same_at_a_full_table_as_at_an_empty_one() {
        let t = Throttle::new("t", 30);
        let cap = t.capacity() as u64;
        let start = Instant::now();
        let steps = |t: &Throttle| t.table().steps;
        // Empty: new keys.
        let s0 = steps(&t);
        flood(&t, 0, cap as usize, start);
        let empty = (steps(&t) - s0) as f64 / cap as f64;
        // Full: every take of a new key evicts one.
        let s1 = steps(&t);
        flood(&t, cap as usize, cap as usize, start);
        let full = (steps(&t) - s1) as f64 / cap as f64;
        // Full, the same few keys over and over: each touch leaves a place behind to sweep.
        let s2 = steps(&t);
        for i in 0..4 * cap {
            t.fail_at(&format!("flood-{}", 2 * cap - 1 - i % 8), start);
        }
        let repeated = (steps(&t) - s2) as f64 / (4 * cap) as f64;
        eprintln!(
            "places examined a take: empty {empty:.2}, full {full:.2}, repeated {repeated:.2}"
        );
        for (what, per) in [("empty", empty), ("full", full), ("repeated", repeated)] {
            assert!(
                per <= STEPS_PER_TAKE as f64,
                "{what}: {per:.2} places a take"
            );
        }
        assert!(
            full <= 2.0 * empty.max(1.0),
            "full {full:.2}, empty {empty:.2}"
        );
    }

    #[test]
    fn a_full_throttle_holds_at_most_its_bytes() {
        // Every key at its limit of times, twice the capacity offered: what the throttle holds, by
        // the allocator, from before it was made.
        for limit in [THROTTLE_FAILURES, 30, MAX_FAILED_SIGNINS_PER_ADDRESS] {
            let base = crate::heap::live();
            let t = Throttle::new("t", limit);
            let cap = t.capacity();
            let start = Instant::now();
            for i in 0..2 * cap {
                let key = format!("2001:db8:{i:x}::/64");
                for _ in 0..limit {
                    t.fail_at(&key, start);
                }
            }
            let held = (crate::heap::live() - base) as usize;
            eprintln!("limit {limit}: {cap} keys, {held} bytes held");
            assert_eq!(t.keys(), cap);
            assert!(held <= THROTTLE_HELD_MAX_BYTES, "limit {limit}: {held}");
            assert!(
                held > THROTTLE_HELD_MAX_BYTES / 2,
                "limit {limit}: {held}, not the table"
            );
        }
        assert_eq!(
            THROTTLE_HELD_MAX_BYTES,
            crate::refusals::REFUSALS_HELD_MAX_BYTES
        );
        assert!(
            throttle_capacity(MAX_FAILED_SIGNINS_PER_ADDRESS) >= crate::refusals::REFUSALS_WAITING,
            "fewer keys than the refusal queue has rows"
        );
    }

    #[test]
    fn a_key_of_any_length_costs_the_same() {
        let t = Throttle::new("t", 2);
        let long = "x".repeat(1 << 20);
        let base = crate::heap::live();
        assert!(t.take_at(&long, Instant::now()));
        let held = (crate::heap::live() - base) as usize;
        assert!(held <= 64, "{held} bytes for a key of 1 MiB");
        assert_eq!(t.failures(&long), 1);
    }

    #[test]
    fn a_ticket_is_spent_by_its_first_use() {
        let t = Tickets::default();
        let token = t.issue(1, 2);
        assert_eq!(
            t.redeem(&token),
            Some(Ticket {
                user_id: 1,
                server_id: 2
            })
        );
        assert_eq!(t.redeem(&token), None);
    }

    #[test]
    fn an_expired_ticket_is_refused() {
        let t = Tickets::default();
        let token = t.issue(1, 2);
        let later = Instant::now() + TICKET_TTL;
        assert_eq!(t.redeem_at(&token, later), None);
    }

    #[test]
    fn an_unknown_ticket_is_refused() {
        let t = Tickets::default();
        t.issue(1, 2);
        assert_eq!(t.redeem("deadbeef"), None);
        assert_eq!(t.redeem(""), None);
    }

    #[test]
    fn tokens_are_distinct_and_long() {
        let a = random_token();
        let b = random_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        assert_eq!(token_hash(&a).len(), 32);
    }

    #[test]
    fn the_session_cookie_lives_as_long_as_the_sign_in() {
        let c = session_cookie("abc", 86400, true);
        assert!(c.contains("Max-Age=86400"));
        assert!(c.contains("HttpOnly"));
        assert!(c.contains("SameSite=Strict"));
        assert!(c.ends_with("; Secure"));
        assert!(!session_cookie("abc", 86400, false).contains("Secure"));
    }

    #[test]
    fn cookies_are_read_by_exact_name() {
        let h = "other=1; wa_session=tok; wa_session_x=2";
        assert_eq!(cookie_value(h, COOKIE), Some("tok"));
        assert_eq!(cookie_value("wa_sessionx=1", COOKIE), None);
        assert_eq!(cookie_value("wa_session=", COOKIE), None);
    }
}
