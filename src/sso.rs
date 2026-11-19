//! The single sign-on routes. `saml.rs` checks the protocol; this signs the account in the way a
//! password sign-in does, through `finish_directory` and `start_session`.
//!
//! | Route | |
//! |---|---|
//! | `GET /api/sign-in-methods` | whether the sign-in page offers single sign-on |
//! | `GET /api/saml/start` | sets the flow cookie, redirects to the identity provider |
//! | `POST /api/saml/acs` | the identity provider's POST: signs in, answers with a page |
//! | `GET /api/saml/metadata` | this proxy's metadata, for IT |

use crate::app::App;
use crate::auth;
use crate::saml::{
    SamlError, CHECKS_AT_ONCE, CHECKS_WAITING, FLOW_COOKIE, FLOW_SECS, LATE, MAX_RESPONSE_BYTES,
    QUOTED_MAX_BYTES, REFUSAL_MAX_BYTES,
};
use crate::store::now;
use crate::web::{self, ApiError, ApiResult, Peer, Shared};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{AppendHeaders, Html, IntoResponse, Response};
use axum::{Extension, Json};
use futures_util::StreamExt;
use serde_json::json;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};

/// The activity log's name for a sign-in whose account is not known yet.
const WHO: &str = "(single sign-on)";

/// The largest form body the identity provider's POST may have, read before a check is queued. The
/// largest response read is `MAX_RESPONSE_BYTES`, 349,528 characters of base64. Identity providers
/// write it on one line or in lines of 64 or 76 characters; at 64, CRLF adds 2 bytes in 64, 10,924.
/// Form encoding writes `+`, `/`, `=`, CR and LF as three bytes each, so at worst every character
/// is three. RelayState is at most 80 bytes (SAML bindings 3.4.3) and the field names 25; 1 KiB
/// covers them: 1,082,380 bytes, about half of axum's default 2 MB.
pub const ACS_BODY_LIMIT: usize = {
    let base64 = MAX_RESPONSE_BYTES.div_ceil(3) * 4;
    let line_breaks = base64.div_ceil(64) * 2;
    3 * (base64 + line_breaks) + 1024
};

/// The slowest upload the assertion consumer waits for, 16 KiB a second (128 kbit/s). The form
/// comes from the user's browser over the user's own uplink, so this is the slowest connection a
/// sign-in is made over; a slower sender is cut off.
const ACS_MIN_BYTES_PER_SEC: usize = 16 * 1024;

/// The longest the assertion consumer reads its body: `ACS_BODY_LIMIT` at `ACS_MIN_BYTES_PER_SEC`,
/// 67 seconds. Past it the request is answered 408, so a slow sender is bounded in time as well as
/// in size.
pub const ACS_BODY_DEADLINE: Duration =
    Duration::from_secs(ACS_BODY_LIMIT.div_ceil(ACS_MIN_BYTES_PER_SEC) as u64);

/// The longest the assertion consumer works on one POST, 110 seconds. It holds the body
/// (`ACS_BODY_DEADLINE`, 67 s), a wait behind `CHECKS_WAITING` others and the check (16 checks two
/// at a time at the most measured, 23.75 ms, under a second), and one directory lookup after the
/// response is spent (connect, bind and search, each `DEFAULT_DIRECTORY_TIMEOUT_SECS`, 30 s): 98
/// seconds, under this. It is under `web::REQUEST_DEADLINE`, 120 s, so the outer deadline never
/// answers this route: nothing `acs` does once its own deadline passes waits, and a tokio timeout
/// polls what it wraps before its own clock, so even when both have passed at one poll, the outer
/// one gets `acs`'s answer.
pub const ACS_DEADLINE: Duration = Duration::from_secs(110);

/// What `read_form` holds at most for a body sent in chunks of `chunk` bytes: the form's buffer,
/// reserved once at the Content-Length, or else at `ACS_BODY_LIMIT`, and never grown, and the one
/// chunk being copied into it. The value is decoded where it lies, `+` to a space and `%41` to
/// `A`, each never longer than what it came from, and the buffer, cut to the value, is what waits
/// for the check. The chunks are the transport's: hyper's HTTP/1 reads into a buffer of at most
/// 408 KiB on every connection, whatever its route.
#[cfg(test)]
pub const fn acs_read_held(chunk: usize) -> usize {
    ACS_BODY_LIMIT + chunk
}

/// Refusal rows waiting for the activity log, each at most `REFUSAL_ROW_MAX_BYTES`, so the queue
/// holds at most `REFUSALS_HELD_MAX_BYTES`. The queue fills only while its writer waits for the
/// gate (an import holds it) and refusals keep coming. A sender is refused at most
/// `failed_signins_per_address` times in `auth::THROTTLE_WINDOW`
/// (`DEFAULT_FAILED_SIGNINS_PER_ADDRESS`, 30 in five minutes, by default) and is then answered
/// without a row, so it is that budget that keeps one sender from filling the queue: filling it in
/// one window takes 34 addresses, at 31 rows each. A refusal past a full queue is answered all the
/// same and counted, and the count is written as a row of its own once the writer gets the gate.
pub const REFUSALS_WAITING: usize = 1024;

/// The most the refusal queue holds, 4,579,328 bytes: `REFUSALS_WAITING` rows of
/// `REFUSAL_ROW_MAX_BYTES`.
#[cfg(test)]
pub const REFUSALS_HELD_MAX_BYTES: usize = REFUSALS_WAITING * REFUSAL_ROW_MAX_BYTES;

/// The most a queued refusal row holds, 4,472 bytes: the actor, quoted, at most
/// `QUOTED_MAX_BYTES`; `single sign-on: ` and the refusal, at most `REFUSAL_MAX_BYTES`; and
/// `ROW_FIXED_BYTES`. Every row is checked against it as it is queued, in debug builds.
pub const REFUSAL_ROW_MAX_BYTES: usize =
    QUOTED_MAX_BYTES + "single sign-on: ".len() + REFUSAL_MAX_BYTES + ROW_FIXED_BYTES;

/// A row's own bytes besides its text: its slot in the queue, two boxed strings, 32, and its
/// share of the header of the queue's block of 32 slots, at most 32 more.
const ROW_FIXED_BYTES: usize = 64;

/// Admission to the SAML checks: `CHECKS_AT_ONCE` run, each on a blocking thread, and at most
/// `CHECKS_WAITING` more wait for a turn. Anyone can get a flow cookie, so a check is work any
/// sender can ask for; past the queue a response is turned away at once instead of waiting behind
/// the sender's.
pub struct CheckQueue {
    permits: Arc<Semaphore>,
    waiting: AtomicUsize,
}

/// A place in the queue, given back when its request gets a permit or is abandoned.
struct Place<'q>(&'q AtomicUsize);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl CheckQueue {
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(CHECKS_AT_ONCE)),
            waiting: AtomicUsize::new(0),
        }
    }

    /// What `check` returns, run on a blocking thread once a permit is free. With
    /// `CHECKS_WAITING` requests already waiting it is not run, and the stop is transient. A check
    /// that panics would panic again on the same response, so that stop is terminal. The permit
    /// moves to the blocking thread, so a request abandoned during its check still holds it until
    /// the check ends.
    pub async fn run<T: Send + 'static>(
        &self,
        check: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Stop> {
        let taken = self
            .waiting
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |w| {
                (w < CHECKS_WAITING).then_some(w + 1)
            });
        if taken.is_err() {
            return Err(Stop::Transient(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many sign-ins are being checked; try again in a moment",
            )));
        }
        let place = Place(&self.waiting);
        // The semaphore is never closed, so this waits and never fails.
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|e| Stop::Transient(ApiError::internal(e)))?;
        drop(place);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            check()
        })
        .await
        .map_err(|e| {
            tracing::error!(task = %e.id(), "a single sign-on check panicked");
            Stop::Terminal(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the identity provider's response could not be checked",
            ))
        })
    }

    /// Requests waiting for a permit.
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Permits no check holds.
    #[cfg(test)]
    pub fn free(&self) -> usize {
        self.permits.available_permits()
    }

    /// Every permit, so checks wait until it is dropped.
    #[cfg(test)]
    pub async fn hold_all(&self) -> tokio::sync::OwnedSemaphorePermit {
        Arc::clone(&self.permits)
            .acquire_many_owned(CHECKS_AT_ONCE as u32)
            .await
            .unwrap()
    }
}

impl Default for CheckQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// A refusal on its way to the activity log, each text exactly sized.
struct Row {
    who: Box<str>,
    detail: Box<str>,
}

/// Refusals that found the queue full, written as one row once the writer gets to them.
#[derive(Default)]
struct Lost {
    count: u64,
    first: i64,
    last: i64,
}

/// Single sign-on refusals go to the activity log through a queue of `REFUSALS_WAITING` drained by
/// one writer task, so a refusal is answered at once, whatever holds the gate the log is written
/// under. The writer starts with the first POST and ends when the app is dropped.
pub struct RefusalLog {
    queue: mpsc::Sender<Row>,
    unstarted: Mutex<Option<mpsc::Receiver<Row>>>,
    lost: Mutex<Lost>,
}

impl RefusalLog {
    pub fn new() -> Self {
        let (queue, rows) = mpsc::channel(REFUSALS_WAITING);
        Self {
            queue,
            unstarted: Mutex::new(Some(rows)),
            lost: Mutex::default(),
        }
    }

    /// Starts the writer, once. It holds the app weakly, so the app's queue ending ends it.
    pub fn start(&self, app: &Shared) {
        if let Some(rows) = lock(&self.unstarted).take() {
            tokio::spawn(write_refusals(Arc::downgrade(app), rows));
        }
    }

    /// Queues a row without waiting; with the queue full the row is counted instead.
    fn record(&self, who: &str, detail: String) {
        debug_assert!(
            who.len() + detail.len() + ROW_FIXED_BYTES <= REFUSAL_ROW_MAX_BYTES,
            "a refusal row of {} bytes",
            who.len() + detail.len()
        );
        let row = Row {
            who: who.into(),
            detail: detail.into_boxed_str(),
        };
        if self.queue.try_send(row).is_err() {
            let mut lost = lock(&self.lost);
            let at = now();
            if lost.count == 0 {
                lost.first = at;
                tracing::error!(
                    queue = REFUSALS_WAITING,
                    "single sign-on refusals are not being recorded: the queue to the activity \
                     log is full; the count is recorded when it drains"
                );
            }
            lost.count += 1;
            lost.last = at;
        }
    }

    /// The refusal's error, its row queued: `single sign-on: ` and why, as it always was.
    fn refuse(&self, who: &str, status: StatusCode, why: String) -> ApiError {
        self.record(who, format!("single sign-on: {why}"));
        ApiError::new(status, why)
    }

    /// The count of rows the full queue turned away, taken.
    fn take_lost(&self) -> Option<Lost> {
        let mut lost = lock(&self.lost);
        (lost.count > 0).then(|| std::mem::take(&mut *lost))
    }

    /// Fills the queue, as a writer held at the gate would find it, with rows of `who` and
    /// `detail` bytes.
    #[cfg(test)]
    pub fn fill(&self, who: usize, detail: usize) {
        while self.queue.capacity() > 0 {
            self.record(&"w".repeat(who), "d".repeat(detail));
        }
    }

    /// Refusals turned away by a full queue and not yet written.
    #[cfg(test)]
    pub fn lost(&self) -> u64 {
        lock(&self.lost).count
    }
}

impl Default for RefusalLog {
    fn default() -> Self {
        Self::new()
    }
}

/// The writer: each row under a shared hold of the gate, as any request writes, and after it the
/// count of rows a full queue turned away. A row is turned away only while the queue is full, and
/// the rows in it come out after, so the count is written after the next of them.
async fn write_refusals(app: Weak<App>, mut rows: mpsc::Receiver<Row>) {
    while let Some(row) = rows.recv().await {
        let Some(app) = app.upgrade() else {
            return;
        };
        let _shared = app.gate.read().await;
        app.store.audit(&row.who, "signin.refused", &row.detail);
        if let Some(lost) = app.refusals.take_lost() {
            tracing::error!(
                lost = lost.count,
                "single sign-on refusals were not recorded while the activity log's queue was full"
            );
            app.store.audit(
                WHO,
                "signin.refused",
                &format!(
                    "single sign-on: {} refusals not recorded between {} and {}: the queue of {} \
                     to the activity log was full",
                    lost.count,
                    utc(lost.first),
                    utc(lost.last),
                    REFUSALS_WAITING
                ),
            );
        }
    }
}

/// `2026-11-18 12:00:00 UTC` from unix seconds.
fn utc(secs: i64) -> String {
    let (y, m, d, h, mi, s) = crate::migrate::utc_parts(secs);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

pub async fn methods(State(app): State<Shared>) -> Json<serde_json::Value> {
    Json(json!({ "sso": app.saml.is_some() }))
}

/// The identity provider's POST back is cross-site, which only SameSite=None carries a cookie on;
/// the config requires an https url, so Secure always holds where the browser sees the page.
fn flow_cookie(value: &str, max_age: i64) -> String {
    format!(
        "{FLOW_COOKIE}={value}; Path=/api/saml; Max-Age={max_age}; HttpOnly; Secure; SameSite=None"
    )
}

pub async fn start(State(app): State<Shared>) -> ApiResult<Response> {
    let sp = app.saml.as_ref().ok_or_else(ApiError::not_found)?;
    let (url, flow) = sp.start(sp.now());
    Ok((
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, url),
            (header::SET_COOKIE, flow_cookie(&flow, FLOW_SECS)),
        ],
    )
        .into_response())
}

pub async fn metadata(State(app): State<Shared>) -> ApiResult<Response> {
    let sp = app.saml.as_ref().ok_or_else(ApiError::not_found)?;
    Ok((
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        sp.metadata(),
    )
        .into_response())
}

/// Why a sign-in stopped, decided where the error is made: whether the same POST, flow cookie and
/// response, could pass if it came again.
#[derive(Debug)]
pub enum Stop {
    /// It could: the response was not checked, or was turned away for a reason that passes (the
    /// check queue full, the spent table full, the sender over its budget, the body slower than
    /// its deadline or cut off, the deadline passing before the response was spent). Nothing was
    /// spent, so the flow cookie is kept and the browser can send the form again.
    Transient(ApiError),
    /// It could not: the form or the response was refused, or it passed and was spent, or this
    /// proxy cannot sign it in. The flow cookie is cleared.
    Terminal(ApiError),
}

/// The `+` or `%` escape at `raw[i]` as form encoding reads it: the byte it stands for and how many
/// bytes it took. A `%` not followed by two hex digits stands for itself, as `form_urlencoded` has it.
fn unescape(raw: &[u8], i: usize) -> (u8, usize) {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    match raw[i] {
        b'+' => (b' ', 1),
        b'%' => match (
            raw.get(i + 1).and_then(|&b| hex(b)),
            raw.get(i + 2).and_then(|&b| hex(b)),
        ) {
            (Some(hi), Some(lo)) => (hi << 4 | lo, 3),
            _ => (b'%', 1),
        },
        b => (b, 1),
    }
}

/// Whether the form-encoded `raw` decodes to `name`, without decoding it anywhere.
fn names(raw: &[u8], name: &[u8]) -> bool {
    let mut i = 0;
    let mut want = name.iter();
    while i < raw.len() {
        let (b, took) = unescape(raw, i);
        if want.next() != Some(&b) {
            return false;
        }
        i += took;
    }
    want.next().is_none()
}

/// Where the SAMLResponse value lies in the form, refused unless there is exactly one.
fn response_in(form: &[u8]) -> Result<std::ops::Range<usize>, Stop> {
    let mut found = None;
    let mut start = 0;
    for pair in form.split(|&b| b == b'&') {
        let range = start..start + pair.len();
        start = range.end + 1;
        let (name, value) = match pair.iter().position(|&b| b == b'=') {
            Some(eq) => (&pair[..eq], range.start + eq + 1..range.end),
            None => (pair, range.end..range.end),
        };
        if !pair.is_empty() && names(name, b"SAMLResponse") {
            if found.is_some() {
                return Err(Stop::Terminal(ApiError::bad_request(
                    "the identity provider's POST has more than one SAMLResponse",
                )));
            }
            found = Some(value);
        }
    }
    found.ok_or_else(|| {
        Stop::Terminal(ApiError::bad_request(
            "the identity provider's POST has no SAMLResponse",
        ))
    })
}

/// The SAMLResponse of the POST's form, read within `ACS_BODY_LIMIT` and `ACS_BODY_DEADLINE`
/// into one buffer and decoded where it lies, so the read holds at most `acs_read_held` and what
/// waits for the check is that buffer, cut to the value.
async fn read_form(headers: &HeaderMap, request: Request) -> Result<String, Stop> {
    use Stop::{Terminal, Transient};
    let form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    if !form {
        return Err(Terminal(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "the identity provider's POST is not a form",
        )));
    }
    let too_large = || {
        Terminal(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the identity provider's response is too large",
        ))
    };
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if length.is_some_and(|n| n > ACS_BODY_LIMIT) {
        return Err(too_large());
    }
    let room = length.unwrap_or(ACS_BODY_LIMIT);
    let mut buffer = Vec::with_capacity(room);
    let read = tokio::time::timeout(ACS_BODY_DEADLINE, async {
        let mut body = request.into_body().into_data_stream();
        while let Some(chunk) = body.next().await {
            // The connection failed while the body came: the same form may arrive whole.
            let chunk = chunk.map_err(|_| {
                Transient(ApiError::bad_request(
                    "the identity provider's POST could not be read",
                ))
            })?;
            if chunk.len() > room - buffer.len() {
                return Err(if buffer.len() + chunk.len() > ACS_BODY_LIMIT {
                    too_large()
                } else {
                    Terminal(ApiError::bad_request(
                        "the identity provider's POST is longer than its Content-Length",
                    ))
                });
            }
            buffer.extend_from_slice(&chunk);
        }
        Ok(())
    })
    .await;
    match read {
        Ok(Ok(())) => {}
        Ok(Err(stop)) => return Err(stop),
        Err(_) => {
            return Err(Transient(ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                format!(
                    "the identity provider's response took longer than {} seconds to arrive; \
                     try again",
                    ACS_BODY_DEADLINE.as_secs()
                ),
            )))
        }
    }
    let value = response_in(&buffer)?;
    // Decoded to the front of the buffer: each escape is written no further on than it was read.
    let (mut from, mut to) = (value.start, 0);
    while from < value.end {
        let (b, took) = unescape(&buffer[..value.end], from);
        buffer[to] = b;
        from += took;
        to += 1;
    }
    buffer.truncate(to);
    String::from_utf8(buffer).map_err(|_| {
        Terminal(ApiError::bad_request(
            "the identity provider's SAMLResponse is not text",
        ))
    })
}

/// Where one POST stands, shared with its check's blocking thread: a deadline that passes stops
/// the response being spent if it has not been, and otherwise knows that it was.
#[derive(Default)]
struct Attempt {
    state: AtomicU8,
    /// Whom the response named, once it passed.
    who: Mutex<Option<String>>,
}

const OPEN: u8 = 0;
const SPENT: u8 = 1;
const EXPIRED: u8 = 2;

impl Attempt {
    /// Asked by the check as it spends the response: false once the deadline has passed.
    fn spend(&self) -> bool {
        self.state
            .compare_exchange(OPEN, SPENT, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// The stop when `ACS_DEADLINE` passes: transient while nothing was spent, and from then on
    /// nothing will be; terminal once the response was spent, with a row saying so.
    fn expired(&self, app: &App) -> Stop {
        let secs = ACS_DEADLINE.as_secs();
        if self
            .state
            .compare_exchange(OPEN, EXPIRED, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Stop::Transient(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("the sign-in took longer than {secs} seconds; try again"),
            ));
        }
        let who = lock(&self.who).clone().unwrap_or_else(|| WHO.to_owned());
        Stop::Terminal(app.refusals.refuse(
            &who,
            StatusCode::GATEWAY_TIMEOUT,
            format!(
                "timed out: the sign-in took longer than {secs} seconds after the identity \
                 provider's response was accepted; sign in again"
            ),
        ))
    }
}

/// An attempt counted against the sender's budget, given back when dropped unless it was a refusal.
struct Counted {
    app: Shared,
    client: String,
    refused: bool,
}

impl Drop for Counted {
    fn drop(&mut self) {
        if !self.refused {
            self.app.saml_throttle.refund(&self.client);
        }
    }
}

/// Answers with a page, as the browser arrives here by navigation. On success the page moves on to
/// the server list itself: the session cookie is SameSite=Strict, and a redirect continuing the
/// identity provider's cross-site POST would not carry it, where a navigation this page starts does.
/// Every stop, and whether it clears the flow cookie, is decided before anything is waited on
/// after it, and the whole POST runs under `ACS_DEADLINE`.
pub async fn acs(
    State(app): State<Shared>,
    peer: Option<Extension<Peer>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    app.refusals.start(&app);
    let client = web::client_key(peer.map(|p| p.0 .0));
    let attempt = Arc::new(Attempt::default());
    let work = async {
        let response = read_form(&headers, request).await?;
        sign_in(&app, &headers, &client, response, &attempt).await
    };
    let outcome = match tokio::time::timeout(ACS_DEADLINE, work).await {
        Ok(outcome) => outcome,
        Err(_) => Err(attempt.expired(&app)),
    };
    let spent = flow_cookie("", 0);
    let (e, clear) = match outcome {
        Ok(session) => {
            return (
                AppendHeaders([(header::SET_COOKIE, session), (header::SET_COOKIE, spent)]),
                Html(page(
                    "<h2>Signed in</h2>\n<p><a href=\"/\">Continue to your servers</a></p>\n\
                     <script src=\"/saml-done.js\"></script>",
                )),
            )
                .into_response()
        }
        Err(Stop::Transient(e)) => (e, false),
        Err(Stop::Terminal(e)) => (e, true),
    };
    let html = Html(page(&format!(
        "<h2>Single sign-on did not sign you in</h2>\n<p class=\"error\">{}</p>\n\
         <p><a href=\"/api/saml/start\">Try again</a> or <a href=\"/\">sign in with your \
         password</a></p>",
        html_escape(&e.message)
    )));
    if clear {
        (e.status, AppendHeaders([(header::SET_COOKIE, spent)]), html).into_response()
    } else {
        (e.status, html).into_response()
    }
}

fn page(body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>web-access</title>\n<link rel=\"stylesheet\" href=\"/app.css\">\n\
         <script src=\"/theme.js\"></script>\n</head>\n<body>\n<main>\n\
         <section class=\"card signin-card\">\n{body}\n</section>\n</main>\n</body>\n</html>\n"
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The session cookie for the account the identity provider vouched for. `response` moves to the
/// check, so a waiting request holds the one buffer `read_form` made.
async fn sign_in(
    app: &Shared,
    headers: &HeaderMap,
    client: &str,
    response: String,
    attempt: &Arc<Attempt>,
) -> Result<String, Stop> {
    use Stop::{Terminal, Transient};
    if app.saml.is_none() {
        return Err(Terminal(ApiError::not_found()));
    }
    let flow = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|h| auth::cookie_value(h, FLOW_COOKIE));
    // As a password sign-in counts wrong passwords: counted before the check, so checks in flight
    // at once cannot overrun the budget, and given back unless the response was refused.
    if !app.saml_throttle.take(client) {
        if app.saml_throttle.first_report(client) {
            tracing::warn!(%client, "single sign-on refusals from this address are throttled");
            app.refusals.record(
                WHO,
                format!(
                    "single sign-on: {} was refused {} times in {} minutes; its responses are \
                     turned away unchecked and unrecorded until the {} minutes pass",
                    client,
                    app.saml_throttle.limit(),
                    auth::THROTTLE_WINDOW.as_secs() / 60,
                    auth::THROTTLE_WINDOW.as_secs() / 60,
                ),
            );
        }
        return Err(Transient(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many refused sign-ins from this address; try again in a few minutes",
        )));
    }
    let mut counted = Counted {
        app: Arc::clone(app),
        client: client.to_owned(),
        refused: false,
    };
    let (checker, flow, attempt_) = (
        Arc::clone(app),
        flow.map(str::to_owned),
        Arc::clone(attempt),
    );
    // The refusal is recorded here, where it is made, so a request abandoned meanwhile still
    // leaves its row.
    let verified = app
        .saml_checks
        .run(move || {
            let sp = checker
                .saml
                .as_ref()
                .ok_or_else(|| Terminal(ApiError::not_found()))?;
            let result = sp.accept_if(&response, flow.as_deref(), sp.now(), &|| attempt_.spend());
            counted.refused = matches!(result, Err(SamlError::Refused(_)));
            drop(counted);
            result.map_err(|e| match e {
                SamlError::Busy(why) if why == LATE => {
                    Transient(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, why))
                }
                SamlError::Busy(why) => Transient(checker.refusals.refuse(
                    WHO,
                    StatusCode::SERVICE_UNAVAILABLE,
                    why,
                )),
                e => Terminal(checker.refusals.refuse(
                    WHO,
                    StatusCode::UNAUTHORIZED,
                    e.to_string(),
                )),
            })
        })
        .await??;
    // From here the response is spent: a retry of it is refused, so every stop is terminal.
    // The identity provider's words, kept in the activity log: quoted, so bounded.
    let who = verified.who();
    *lock(&attempt.who) = Some(who.clone());
    let Some(directory) = app.lookup_directory() else {
        return Err(Terminal(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "single sign-on needs the directory's service account",
        )));
    };
    // As in a password sign-in: read under a short hold, the slow part without the gate, and the
    // result recorded only in the database it was read from.
    let (generation, password) = {
        let _shared = app.gate.read().await;
        (app.generation(), app.directory_password())
    };
    let Some(password) = password.map_err(|e| Terminal(e.into()))? else {
        return Err(Terminal(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the directory service account's password is not set; an administrator sets it on \
             the Migration page",
        )));
    };
    let account = match directory.lookup_by_sid(&password, &verified.sid).await {
        Ok(Some(a)) if a.usable() => a,
        Ok(Some(_)) => {
            let why = format!(
                "the directory account with SID {} is disabled or expired",
                verified.sid
            );
            return Err(Terminal(app.refusals.refuse(
                &who,
                StatusCode::FORBIDDEN,
                why,
            )));
        }
        Ok(None) => {
            let why = format!(
                "no account in the directory has the SID {} the identity provider sent",
                verified.sid
            );
            return Err(Terminal(app.refusals.refuse(
                &who,
                StatusCode::FORBIDDEN,
                why,
            )));
        }
        Err(e) => {
            tracing::warn!(%who, error = %e, "single sign-on could not read the account");
            return Err(Terminal(e.into()));
        }
    };

    let _shared = app.gate.read().await;
    if app.generation() != generation {
        return Err(Terminal(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the proxy's data was replaced while you signed in; sign in again",
        )));
    }
    let user = web::finish_directory(app, &account).map_err(Terminal)?;
    let (token, _, lasts) = web::start_session(app, &user).map_err(Terminal)?;
    let _ = app.store.sessions_purge(now());
    app.store.audit(
        &user.username,
        "signin",
        &format!("single sign-on as {who}"),
    );
    Ok(auth::session_cookie(&token, lasts, app.secure_cookies))
}

#[cfg(test)]
mod tests {
    use super::{
        acs_read_held, ACS_BODY_DEADLINE, ACS_BODY_LIMIT, ACS_DEADLINE, REFUSALS_HELD_MAX_BYTES,
        REFUSALS_WAITING,
    };
    use crate::saml::{
        parse_instant, CHECKS_AT_ONCE, CHECKS_WAITING, FLOW_COOKIE, FLOW_SECS, MAX_RESPONSE_BYTES,
        QUOTED_MAX_BYTES, REFUSAL_MAX_BYTES,
    };
    use crate::web::tests::{test_app, test_app_local, test_app_sso, test_app_sso_directory};
    use crate::web::{router, Shared, REQUEST_DEADLINE};
    use axum::body::Body;
    use axum::http::{header, HeaderMap, Request, StatusCode};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use futures_util::StreamExt;
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    const SIGNED: &str = include_str!("../tests/fixtures/saml/response-assertion-signed.xml");

    /// One minute after the fixtures were issued.
    fn at() -> i64 {
        parse_instant("2026-10-08T12:01:00Z").unwrap()
    }

    struct Answer {
        status: StatusCode,
        cookies: Vec<String>,
        location: Option<String>,
        content_type: Option<String>,
        body: String,
    }

    async fn send(app: &Shared, req: Request<Body>) -> Answer {
        let res = router(Arc::clone(app)).oneshot(req).await.unwrap();
        let header_text = |name| {
            res.headers()
                .get(name)
                .map(|v: &axum::http::HeaderValue| v.to_str().unwrap().to_owned())
        };
        let location = header_text(header::LOCATION);
        let content_type = header_text(header::CONTENT_TYPE);
        let cookies = res
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        Answer {
            status,
            cookies,
            location,
            content_type,
            body: String::from_utf8(bytes.to_vec()).unwrap(),
        }
    }

    fn get(path: &str) -> Request<Body> {
        Request::builder()
            .uri(path)
            .header(header::HOST, "access.example.test")
            .body(Body::empty())
            .unwrap()
    }

    /// The identity provider's POST: from its own origin, carrying no page's data instance.
    fn idp_post(response: &str, flow: Option<&str>) -> Request<Body> {
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &STANDARD.encode(response))
            .append_pair("RelayState", "")
            .finish();
        let mut b = Request::builder()
            .method("POST")
            .uri("/api/saml/acs")
            .header(header::HOST, "access.example.test")
            .header(header::ORIGIN, "https://idp.example.test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(f) = flow {
            b = b.header(header::COOKIE, format!("{FLOW_COOKIE}={f}"));
        }
        b.body(Body::from(body)).unwrap()
    }

    #[tokio::test]
    async fn the_sign_in_page_is_told_whether_single_sign_on_is_offered() {
        for (app, offered) in [(test_app(), false), (test_app_sso(None), true)] {
            let a = send(&app, get("/api/sign-in-methods")).await;
            assert_eq!(a.status, StatusCode::OK);
            let v: serde_json::Value = serde_json::from_str(&a.body).unwrap();
            assert_eq!(v["sso"], offered);
        }
    }

    #[tokio::test]
    async fn start_sends_the_browser_to_the_identity_provider_with_a_flow_cookie() {
        assert_eq!(
            send(&test_app(), get("/api/saml/start")).await.status,
            StatusCode::NOT_FOUND
        );
        let a = send(&test_app_sso(None), get("/api/saml/start")).await;
        assert_eq!(a.status, StatusCode::SEE_OTHER);
        assert!(a
            .location
            .unwrap()
            .starts_with("https://idp.example.test/adfs/ls/?SAMLRequest="));
        let [cookie] = &a.cookies[..] else {
            panic!("{:?}", a.cookies)
        };
        for part in [
            format!("{FLOW_COOKIE}=_"),
            format!("Max-Age={FLOW_SECS};"),
            "Path=/api/saml;".into(),
            "HttpOnly".into(),
            "Secure".into(),
            "SameSite=None".into(),
        ] {
            assert!(cookie.contains(&part), "{part} missing from {cookie}");
        }
    }

    #[tokio::test]
    async fn the_metadata_names_this_proxy() {
        let a = send(&test_app_sso(None), get("/api/saml/metadata")).await;
        assert_eq!(a.status, StatusCode::OK);
        assert_eq!(
            a.content_type.as_deref(),
            Some("application/samlmetadata+xml")
        );
        assert!(a
            .body
            .contains("entityID=\"https://access.example.test/api/saml/metadata\""));
        assert!(a
            .body
            .contains("Location=\"https://access.example.test/api/saml/acs\""));
    }

    #[tokio::test]
    async fn the_identity_providers_post_is_answered_with_a_page_and_logged() {
        let app = test_app_sso(Some(at()));
        let a = send(&app, idp_post(SIGNED, None)).await;
        // Past the origin and data-instance checks, refused by the SAML checks.
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
        assert!(a.body.starts_with("<!DOCTYPE html>"));
        assert!(a.body.contains("did not start the sign-in"), "{}", a.body);
        assert!(
            a.cookies
                .iter()
                .any(|c| c.starts_with(&format!("{FLOW_COOKIE}=;")) && c.contains("Max-Age=0;")),
            "{:?}",
            a.cookies
        );
        assert!(!a.cookies.iter().any(|c| c.starts_with("wa_session=")));
        let logged = app.store.audit_list(10, None).unwrap();
        assert!(logged.iter().any(|r| r.action == "signin.refused"
            && r.actor == "(single sign-on)"
            && r.detail.contains("did not start")));
    }

    #[tokio::test]
    async fn an_accepted_response_goes_on_to_the_directory() {
        // The SAML checks pass; this proxy's directory has no service account password set.
        let app = test_app_sso(Some(at()));
        let flow = app
            .saml
            .as_ref()
            .unwrap()
            .flow_for("_req1", at() + FLOW_SECS);
        let a = send(&app, idp_post(SIGNED, Some(&flow))).await;
        assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "{}", a.body);
        assert!(a.body.contains("password is not set"), "{}", a.body);
    }

    #[tokio::test]
    async fn responses_are_checked_a_few_at_once() {
        // With every permit held a POST waits, and is answered once one is free. Without the
        // permit it would be refused at once, well inside the wait.
        let app = test_app_sso(Some(at()));
        let held = app.saml_checks.hold_all().await;
        let waiting = send(&app, idp_post(SIGNED, None));
        tokio::pin!(waiting);
        tokio::select! {
            a = &mut waiting => panic!("checked with no permit free: {}", a.status),
            _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
        }
        drop(held);
        assert_eq!(waiting.await.status, StatusCode::UNAUTHORIZED);
    }

    /// Waits up to five seconds for `done`.
    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{what}: not within five seconds");
    }

    #[tokio::test]
    async fn past_the_queue_a_response_is_turned_away_at_once() {
        // Every permit held and the queue full: the next POST is answered 503 without waiting,
        // and the queued ones run once permits are free.
        let app = test_app_sso(Some(at()));
        let held = app.saml_checks.hold_all().await;
        let queued: Vec<_> = (0..CHECKS_WAITING)
            .map(|_| {
                let app = Arc::clone(&app);
                tokio::spawn(async move { app.saml_checks.run(|| ()).await.is_ok() })
            })
            .collect();
        until("the queue fills", || {
            app.saml_checks.waiting() == CHECKS_WAITING
        })
        .await;
        let turned = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            send(&app, idp_post(SIGNED, None)),
        )
        .await
        .expect("answered while every permit was held");
        assert_eq!(
            turned.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            turned.body
        );
        assert!(turned.body.contains("too many sign-ins"), "{}", turned.body);
        drop(held);
        for q in queued {
            assert!(q.await.unwrap(), "a queued check ran");
        }
        assert_eq!(app.saml_checks.waiting(), 0);
    }

    /// A POST to the assertion consumer with `body` as its form.
    fn acs_body(body: String) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/saml/acs")
            .header(header::HOST, "access.example.test")
            .header(header::ORIGIN, "https://idp.example.test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    }

    #[test]
    fn the_form_limit_is_derived_from_the_largest_response() {
        let base64 = MAX_RESPONSE_BYTES.div_ceil(3) * 4;
        assert_eq!(base64, 349_528);
        assert_eq!(base64.div_ceil(64) * 2, 10_924);
        assert_eq!(super::ACS_BODY_LIMIT, 1_082_380);
    }

    #[tokio::test]
    async fn an_oversized_form_is_refused_before_it_waits() {
        // Every permit held: a body over the limit is answered 413 without taking a place in the
        // queue. Past the limit but under axum's 2 MB default, it would wait for a permit.
        let app = test_app_sso(Some(at()));
        let _held = app.saml_checks.hold_all().await;
        let mut body = String::from("SAMLResponse=");
        body.push_str(&"%2B".repeat(super::ACS_BODY_LIMIT / 3));
        assert!(body.len() > super::ACS_BODY_LIMIT && body.len() < 2_000_000);
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            send(&app, acs_body(body)),
        )
        .await
        .expect("answered without waiting for a permit");
        assert_eq!(
            answer.status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{}",
            answer.body
        );
        assert_eq!(app.saml_checks.waiting(), 0);
    }

    #[tokio::test]
    async fn the_largest_legitimate_form_is_read() {
        // The longest base64 a response may have, in CRLF-ended lines of 64, each character
        // form-encoded, is read and answered as a response; with no sign-in started, refused.
        let base64 = "+".repeat(MAX_RESPONSE_BYTES.div_ceil(3) * 4);
        let lines: Vec<&str> = base64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &lines.join("\r\n"))
            .append_pair("RelayState", "")
            .finish();
        assert!(
            body.len() + 1024 > super::ACS_BODY_LIMIT,
            "{} bytes",
            body.len()
        );
        let answer = send(&test_app_sso(Some(at())), acs_body(body)).await;
        assert_ne!(
            answer.status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{}",
            answer.body
        );
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    }

    /// Whether the answer clears the flow cookie.
    fn clears_flow(a: &Answer) -> bool {
        a.cookies
            .iter()
            .any(|c| c.starts_with(&format!("{FLOW_COOKIE}=")))
    }

    #[tokio::test]
    async fn a_full_queue_keeps_the_flow_cookie_for_a_retry() {
        // Every permit held and 16 waiting: a POST with a valid flow cookie is turned away 503,
        // and the cookie is left alone, so the same POST later gets past the SAML checks.
        let app = test_app_sso(Some(at()));
        let flow = app
            .saml
            .as_ref()
            .unwrap()
            .flow_for("_req1", at() + FLOW_SECS);
        let held = app.saml_checks.hold_all().await;
        let queued: Vec<_> = (0..CHECKS_WAITING)
            .map(|_| {
                let app = Arc::clone(&app);
                tokio::spawn(async move { app.saml_checks.run(|| ()).await.is_ok() })
            })
            .collect();
        until("the queue fills", || {
            app.saml_checks.waiting() == CHECKS_WAITING
        })
        .await;
        let turned = send(&app, idp_post(SIGNED, Some(&flow))).await;
        assert_eq!(turned.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(turned.body.contains("too many sign-ins"), "{}", turned.body);
        assert!(!clears_flow(&turned), "{:?}", turned.cookies);
        drop(held);
        for q in queued {
            assert!(q.await.unwrap());
        }
        let again = send(&app, idp_post(SIGNED, Some(&flow))).await;
        assert_eq!(
            again.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            again.body
        );
        assert!(again.body.contains("password is not set"), "{}", again.body);
        // Past the checks the response is spent, so that stop clears the cookie.
        assert!(clears_flow(&again), "{:?}", again.cookies);
    }

    #[tokio::test]
    async fn a_full_spent_table_keeps_the_flow_cookie_for_a_retry() {
        let app = test_app_sso(Some(at()));
        let sp = app.saml.as_ref().unwrap();
        let flow = sp.flow_for("_req1", at() + FLOW_SECS);
        sp.fill_spent(true);
        let busy = send(&app, idp_post(SIGNED, Some(&flow))).await;
        assert_eq!(
            busy.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            busy.body
        );
        assert!(busy.body.contains("too many sign-ins"), "{}", busy.body);
        assert!(!clears_flow(&busy), "{:?}", busy.cookies);
        sp.fill_spent(false);
        let again = send(&app, idp_post(SIGNED, Some(&flow))).await;
        assert!(again.body.contains("password is not set"), "{}", again.body);
    }

    #[tokio::test]
    async fn a_waiting_request_holds_no_more_than_the_form_limit() {
        // A body of the limit, all of it the SAMLResponse, waits for a permit: what the request
        // holds then, measured by the allocator on this thread, is the value once. Plain, the
        // value is a slice of the body; with one escape it is decoded into a string that grew by
        // doubling, whose spare room is given back.
        let name = "SAMLResponse=";
        for (what, escape) in [("plain", ""), ("escaped", "%41")] {
            let app = test_app_sso(Some(at()));
            let held = app.saml_checks.hold_all().await;
            // The body is counted: the request is sent with it, then drops it once read.
            let base = crate::heap::live();
            let fill = super::ACS_BODY_LIMIT - name.len() - escape.len();
            let request = acs_body(format!("{name}{escape}{}", "A".repeat(fill)));
            let (answer, holding) = tokio::join!(send(&app, request), async {
                until("the request waits", || app.saml_checks.waiting() == 1).await;
                let holding = crate::heap::live() - base;
                drop(held);
                holding
            });
            assert_eq!(
                answer.status,
                StatusCode::UNAUTHORIZED,
                "{what}: {}",
                answer.body
            );
            let limit = super::ACS_BODY_LIMIT as isize;
            eprintln!("{what}: {holding} bytes held while waiting, limit {limit}");
            assert!(
                holding > limit / 2,
                "{what}: {holding}, the value is not on this heap"
            );
            assert!(
                holding <= limit + 64 * 1024,
                "{what}: {holding} bytes held by a waiting request, limit {limit}"
            );
        }
    }

    #[test]
    fn the_body_deadline_is_the_largest_form_at_the_slowest_rate() {
        assert_eq!(super::ACS_MIN_BYTES_PER_SEC, 16 * 1024);
        assert_eq!(super::ACS_BODY_DEADLINE.as_secs(), 67);
        assert!(
            super::ACS_BODY_LIMIT as u64
                <= super::ACS_BODY_DEADLINE.as_secs() * super::ACS_MIN_BYTES_PER_SEC as u64
        );
    }

    /// The largest form an identity provider writes: the longest base64, CRLF every 64, every
    /// character form-encoded.
    fn largest_form() -> String {
        let base64 = "+".repeat(MAX_RESPONSE_BYTES.div_ceil(3) * 4);
        let lines: Vec<&str> = base64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", &lines.join("\r\n"))
            .append_pair("RelayState", "")
            .finish()
    }

    /// The POST of `body` sent `rate` bytes a second, a chunk each second, with the flow cookie.
    fn trickled(body: String, rate: usize, flow: &str) -> Request<Body> {
        let chunks: Vec<Vec<u8>> = body.as_bytes().chunks(rate).map(<[u8]>::to_vec).collect();
        let stream = futures_util::stream::unfold((chunks, 0usize), |(chunks, i)| async move {
            if i == chunks.len() {
                return None;
            }
            if i > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            let chunk = axum::body::Bytes::from(chunks[i].clone());
            Some((Ok::<_, std::io::Error>(chunk), (chunks, i + 1)))
        });
        Request::builder()
            .method("POST")
            .uri("/api/saml/acs")
            .header(header::HOST, "access.example.test")
            .header(header::ORIGIN, "https://idp.example.test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, format!("{FLOW_COOKIE}={flow}"))
            .body(Body::from_stream(stream))
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn the_largest_form_at_the_slowest_rate_is_read() {
        // ACS_MIN_BYTES_PER_SEC, the largest form: read within the deadline and checked.
        let app = test_app_sso(Some(at()));
        let flow = app
            .saml
            .as_ref()
            .unwrap()
            .flow_for("_req1", at() + FLOW_SECS);
        let started = tokio::time::Instant::now();
        let a = send(
            &app,
            trickled(largest_form(), super::ACS_MIN_BYTES_PER_SEC, &flow),
        )
        .await;
        let took = started.elapsed();
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
        assert!(took >= std::time::Duration::from_secs(60), "{took:?}");
        assert!(took < super::ACS_BODY_DEADLINE, "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_sender_is_cut_off_at_the_deadline() {
        // Half the slowest rate, and a sender that stops after its first bytes: each is answered
        // 408 at the deadline, with the flow cookie kept for a retry.
        let app = test_app_sso(Some(at()));
        let flow = app
            .saml
            .as_ref()
            .unwrap()
            .flow_for("_req1", at() + FLOW_SECS);
        let half = trickled(largest_form(), super::ACS_MIN_BYTES_PER_SEC / 2, &flow);
        let stalled = {
            let first = futures_util::stream::once(async {
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"SAMLResponse=PHI"))
            });
            let mut r = trickled(String::new(), 1, &flow);
            *r.body_mut() = Body::from_stream(first.chain(futures_util::stream::pending()));
            r
        };
        for (what, request) in [("half rate", half), ("stalled", stalled)] {
            let started = tokio::time::Instant::now();
            let a = tokio::time::timeout(2 * super::ACS_BODY_DEADLINE, send(&app, request))
                .await
                .unwrap_or_else(|_| panic!("{what}: not answered in twice the deadline"));
            let took = started.elapsed();
            assert_eq!(a.status, StatusCode::REQUEST_TIMEOUT, "{what}: {}", a.body);
            assert!(
                a.body.contains("took longer than 67 seconds"),
                "{what}: {}",
                a.body
            );
            assert!(!clears_flow(&a), "{what}: {:?}", a.cookies);
            assert!(took >= super::ACS_BODY_DEADLINE, "{what}: {took:?}");
            assert!(
                took < super::ACS_BODY_DEADLINE + std::time::Duration::from_secs(1),
                "{what}: {took:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_abandoned_wait_gives_its_place_back() {
        let app = test_app_sso(Some(at()));
        let _held = app.saml_checks.hold_all().await;
        let waiter = {
            let app = Arc::clone(&app);
            tokio::spawn(async move { app.saml_checks.run(|| ()).await.map(|_| ()) })
        };
        until("the request waits", || app.saml_checks.waiting() == 1).await;
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert_eq!(app.saml_checks.waiting(), 0);
    }

    #[tokio::test]
    async fn an_abandoned_check_keeps_its_permit_until_it_ends() {
        // The request is dropped while its check runs: the permit stays with the blocking
        // thread, so the check still counts against the limit until it returns.
        let app = test_app_sso(Some(at()));
        let (entered, started) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let request = {
            let app = Arc::clone(&app);
            tokio::spawn(async move {
                app.saml_checks
                    .run(move || {
                        entered.send(()).unwrap();
                        released.recv().unwrap();
                    })
                    .await
                    .map(|_| ())
            })
        };
        tokio::task::spawn_blocking(move || started.recv().unwrap())
            .await
            .unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(app.saml_checks.free(), CHECKS_AT_ONCE - 1);
        release.send(()).unwrap();
        until("the permit comes back", || {
            app.saml_checks.free() == CHECKS_AT_ONCE
        })
        .await;
    }

    #[tokio::test]
    async fn the_page_escapes_what_the_identity_provider_said() {
        let app = test_app_sso(Some(at()));
        let flow = app
            .saml
            .as_ref()
            .unwrap()
            .flow_for("_req1", at() + FLOW_SECS);
        let refused = SIGNED.replace(
            "status:Success\"/>",
            "status:Responder\"/><samlp:StatusMessage>&lt;img src=x&gt;</samlp:StatusMessage>",
        );
        let a = send(&app, idp_post(&refused, Some(&flow))).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
        assert!(a.body.contains("&lt;img src=x&gt;"), "{}", a.body);
        assert!(!a.body.contains("<img"), "{}", a.body);
    }

    // ---- stops decided before anything is waited on, under acs's own deadline ----------------

    /// The signed fixture with its NameID changed: its digest no longer matches, so the check
    /// refuses it.
    fn tampered() -> String {
        SIGNED.replace("jdoe@corp", "boss@corp")
    }

    fn started_flow(app: &Shared) -> String {
        app.saml
            .as_ref()
            .unwrap()
            .flow_for("_req1", at() + FLOW_SECS)
    }

    /// The activity log's refusal rows, newest first.
    fn refusal_rows(app: &Shared) -> Vec<String> {
        app.store
            .audit_list(10_000, None)
            .unwrap()
            .into_iter()
            .filter(|r| r.action == "signin.refused")
            .map(|r| r.detail)
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_is_answered_while_the_gate_is_held_for_writing() {
        // An import holds the gate: the refusal is answered at once and clears the flow cookie,
        // and its row is written once the gate is free.
        let app = test_app_sso(Some(at()));
        let flow = started_flow(&app);
        let import = app.gate.write().await;
        let started = tokio::time::Instant::now();
        let a = send(&app, idp_post(&tampered(), Some(&flow))).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
        assert!(clears_flow(&a), "{:?}", a.cookies);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert!(refusal_rows(&app).is_empty());
        drop(import);
        until("the refusal is recorded", || refusal_rows(&app).len() == 1).await;
    }

    /// A POST answered within twice the outer deadline, and how long it took.
    async fn timed(app: &Shared, req: Request<Body>) -> (Answer, Duration) {
        let started = tokio::time::Instant::now();
        let a = tokio::time::timeout(2 * REQUEST_DEADLINE, send(app, req))
            .await
            .expect("answered");
        (a, started.elapsed())
    }

    #[track_caller]
    fn timed_out_at_the_acs_deadline(a: &Answer, took: Duration) {
        assert_eq!(a.status, StatusCode::GATEWAY_TIMEOUT, "{}", a.body);
        assert!(a.body.contains("timed out"), "{}", a.body);
        assert!(clears_flow(a), "{:?}", a.cookies);
        assert!(took >= ACS_DEADLINE, "{took:?}");
        assert!(took < REQUEST_DEADLINE, "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_spent_response_held_at_the_gate_stops_at_the_acs_deadline() {
        // The response passes and is spent, then waits for the gate an import holds: acs answers
        // at its own deadline, terminally, before the outer deadline could, and records it.
        let app = test_app_sso(Some(at()));
        let flow = started_flow(&app);
        let import = app.gate.write().await;
        let (a, took) = timed(&app, idp_post(SIGNED, Some(&flow))).await;
        timed_out_at_the_acs_deadline(&a, took);
        drop(import);
        until("the timeout is recorded", || {
            refusal_rows(&app).iter().any(|d| d.contains("timed out"))
        })
        .await;
        let again = send(&app, idp_post(SIGNED, Some(&flow))).await;
        assert!(again.body.contains("already used"), "{}", again.body);
    }

    #[tokio::test(start_paused = true)]
    async fn a_directory_lookup_slower_than_the_acs_deadline_is_a_terminal_stop() {
        // A domain controller that takes the connection and never answers, with each step's
        // timeout ten times the deadline.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let app = test_app_sso_directory(
            Some(at()),
            &format!(
                "[directory]\ndomain = \"corp.example.com\"\nurls = [\"ldaps://127.0.0.1:{port}\"]\n\
                 timeout_secs = {}\n",
                10 * ACS_DEADLINE.as_secs()
            ),
        );
        app.set_directory_password("throwaway").unwrap();
        let flow = started_flow(&app);
        let (a, took) = timed(&app, idp_post(SIGNED, Some(&flow))).await;
        timed_out_at_the_acs_deadline(&a, took);
        until("the timeout is recorded", || {
            refusal_rows(&app)
                .iter()
                .any(|d| d.contains("timed out") && d.contains("after the identity provider"))
        })
        .await;
        drop(silent);
    }

    #[tokio::test(start_paused = true)]
    async fn a_response_waiting_for_a_check_past_the_acs_deadline_keeps_the_flow_cookie() {
        // Every permit held: nothing was checked, so nothing was spent, and the stop is transient.
        let app = test_app_sso(Some(at()));
        let flow = started_flow(&app);
        let _held = app.saml_checks.hold_all().await;
        let (a, took) = timed(&app, idp_post(SIGNED, Some(&flow))).await;
        assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "{}", a.body);
        assert!(!clears_flow(&a), "{:?}", a.cookies);
        assert!(took >= ACS_DEADLINE && took < REQUEST_DEADLINE, "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_past_a_full_refusal_queue_is_answered_and_counted() {
        // The writer waits at the gate an import holds and the queue is full: a refusal is still
        // answered at once, its row is counted, and the count is written once the gate is free.
        let app = test_app_sso(Some(at()));
        let flow = started_flow(&app);
        app.refusals.start(&app);
        let import = app.gate.write().await;
        app.refusals.fill(8, 8);
        // The writer takes a row and waits at the gate; one more fills the place it left.
        tokio::time::sleep(Duration::from_millis(10)).await;
        app.refusals.fill(8, 8);
        let a = send(&app, idp_post(&tampered(), Some(&flow))).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
        assert!(clears_flow(&a), "{:?}", a.cookies);
        assert_eq!(app.refusals.lost(), 1);
        drop(import);
        until("the count is recorded", || {
            refusal_rows(&app).iter().any(|d| {
                d.starts_with("single sign-on: 1 refusals not recorded between ")
                    && d.ends_with(&format!(
                        "the queue of {REFUSALS_WAITING} to the activity log was full"
                    ))
            })
        })
        .await;
        assert_eq!(app.refusals.lost(), 0);
        assert_eq!(refusal_rows(&app).len(), REFUSALS_WAITING + 2);
    }

    #[test]
    fn the_refusal_queue_holds_at_most_its_derived_bytes() {
        // Filled with rows of the longest actor and refusal: what it holds, by the allocator.
        let log = super::RefusalLog::new();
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
        assert_eq!(super::REFUSAL_ROW_MAX_BYTES, 4_472);
        assert_eq!(REFUSALS_HELD_MAX_BYTES, 4_579_328);
    }

    #[tokio::test]
    async fn a_check_that_panics_is_a_terminal_stop() {
        // It would panic again on the same response.
        let app = test_app_sso(Some(at()));
        let r = app
            .saml_checks
            .run(|| -> u8 { panic!("a check failed") })
            .await;
        assert!(matches!(r, Err(super::Stop::Terminal(_))), "{r:?}");
        assert_eq!(app.saml_checks.free(), CHECKS_AT_ONCE);
    }

    #[test]
    fn the_acs_deadline_holds_its_stages_and_sits_under_the_request_deadline() {
        let lookup = 3 * Duration::from_secs(crate::config::DEFAULT_DIRECTORY_TIMEOUT_SECS);
        assert!(ACS_BODY_DEADLINE + lookup + Duration::from_secs(1) <= ACS_DEADLINE);
        assert!(ACS_DEADLINE < REQUEST_DEADLINE);
        assert_eq!(ACS_DEADLINE.as_secs(), 110);
        assert_eq!(REQUEST_DEADLINE.as_secs(), 120);
        assert_eq!(crate::config::DEFAULT_DIRECTORY_TIMEOUT_SECS, 10);
    }

    // ---- the per-address budget --------------------------------------------------------------

    #[tokio::test]
    async fn refusals_past_the_address_budget_are_turned_away_unrecorded() {
        // A budget of 2: a response that passes is given back, two refusals are answered and
        // recorded, and the rest are turned away, unchecked, with the flow cookie kept, and one
        // row for the budget being spent.
        let app = test_app_sso_directory(
            Some(at()),
            "[directory]\ndomain = \"corp.example.com\"\nurls = [\"ldaps://dc.corp.example.com\"]\n\
             failed_signins_per_address = 2\n",
        );
        let flow = started_flow(&app);
        let passed = send(&app, idp_post(SIGNED, Some(&flow))).await;
        assert!(
            passed.body.contains("password is not set"),
            "{}",
            passed.body
        );
        for _ in 0..2 {
            let a = send(&app, idp_post(SIGNED, None)).await;
            assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
        }
        for _ in 0..3 {
            let a = send(&app, idp_post(SIGNED, Some(&flow))).await;
            assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);
            assert!(!clears_flow(&a), "{:?}", a.cookies);
        }
        until("the budget is recorded", || {
            refusal_rows(&app)
                .iter()
                .any(|d| d.contains("unknown was refused 2 times in 5 minutes"))
        })
        .await;
        assert_eq!(refusal_rows(&app).len(), 3, "{:?}", refusal_rows(&app));
        assert_eq!(app.saml_throttle.failures("unknown"), 2);
    }

    #[test]
    fn the_address_budget_is_the_password_one() {
        // Without a directory section the default applies, so refusals are counted all the same.
        let local = test_app_local(true, false);
        assert!(local.cfg.directory.is_none());
        assert_eq!(
            local.saml_throttle.limit(),
            crate::config::DEFAULT_FAILED_SIGNINS_PER_ADDRESS
        );
        assert_eq!(crate::config::DEFAULT_FAILED_SIGNINS_PER_ADDRESS, 30);
        assert_eq!(crate::auth::THROTTLE_WINDOW.as_secs(), 300);
        // Addresses that fill the refusal queue in one window at the default: each has its
        // refusals and the row for its budget being spent.
        let rows_per_address = crate::config::DEFAULT_FAILED_SIGNINS_PER_ADDRESS + 1;
        assert_eq!(REFUSALS_WAITING.div_ceil(rows_per_address), 34);
    }

    // ---- the form, read into one buffer and decoded where it lies -----------------------------

    /// The chunks a body arrives in, in the tests.
    const CHUNK: usize = 16 * 1024;

    /// A form POST of `body`, its chunks copied out as they are read, as a connection's are.
    fn chunked(body: &str, length: Option<usize>) -> (HeaderMap, Request<Body>) {
        chunked_from(body.as_bytes().into(), length)
    }

    /// As `chunked`, from bytes the caller may keep: a body freed while the heap is measured would
    /// hide as much allocated after it.
    fn chunked_from(body: Arc<[u8]>, length: Option<usize>) -> (HeaderMap, Request<Body>) {
        let len = body.len();
        let chunks = futures_util::stream::iter((0..len).step_by(CHUNK)).map(move |i| {
            Ok::<_, std::io::Error>(axum::body::Bytes::copy_from_slice(
                &body[i..(i + CHUNK).min(len)],
            ))
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        if let Some(n) = length {
            headers.insert(header::CONTENT_LENGTH, n.into());
        }
        let request = Request::builder()
            .method("POST")
            .uri("/api/saml/acs")
            .body(Body::from_stream(chunks))
            .unwrap();
        (headers, request)
    }

    /// A runtime on this thread, so the allocator sees all a read does.
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    /// `read_form` on a runtime of this thread.
    fn read(headers: &HeaderMap, request: Request<Body>) -> Result<String, super::Stop> {
        runtime().block_on(super::read_form(headers, request))
    }

    #[test]
    fn the_form_is_read_into_one_buffer_at_the_limit() {
        // A body of exactly the limit, in 16 KiB chunks, plain, with one escape, and with escapes
        // and spaces through it: the read holds the buffer and one chunk, measured by the
        // allocator, and the value comes out decoded.
        let name = "SAMLResponse=";
        let fill = |unit: &str| {
            let mut v = unit.repeat((ACS_BODY_LIMIT - name.len()) / unit.len());
            v.push_str(&"A".repeat(ACS_BODY_LIMIT - name.len() - v.len()));
            v
        };
        let shapes = [
            ("plain", "A".repeat(ACS_BODY_LIMIT - name.len())),
            (
                "one escape",
                format!("%41{}", "A".repeat(ACS_BODY_LIMIT - name.len() - 3)),
            ),
            ("escapes and spaces", fill("%41+")),
        ];
        assert_eq!(acs_read_held(CHUNK), 1_098_764);
        for (what, value) in shapes {
            let body = format!("{name}{value}");
            assert_eq!(body.len(), ACS_BODY_LIMIT, "{what}");
            let decoded = value.replace("%41", "A").replace('+', " ");
            let sent: Arc<[u8]> = body.as_bytes().into();
            for length in [None, Some(ACS_BODY_LIMIT)] {
                // The test keeps `sent`, so the request's copy is not freed inside the measure.
                let (headers, request) = chunked_from(Arc::clone(&sent), length);
                let runtime = runtime();
                let (read, held) =
                    crate::heap::peak(|| runtime.block_on(super::read_form(&headers, request)));
                let read = read.unwrap_or_else(|e| panic!("{what}: {e:?}"));
                assert!(read == decoded, "{what}: decoded wrong");
                let limit = acs_read_held(CHUNK);
                eprintln!("{what}, Content-Length {length:?}: {held} held, derived {limit}");
                assert!(held <= limit, "{what}: {held} bytes held, derived {limit}");
                assert!(
                    held >= ACS_BODY_LIMIT,
                    "{what}: {held}, the buffer is not on this heap"
                );
            }
        }
    }

    #[test]
    fn the_form_is_decoded_as_form_urlencoded_decodes_it() {
        // Random forms of names, separators and escapes, good and broken: the value read is the
        // one form_urlencoded reads, and a form without exactly one is refused.
        let pieces = [
            "A",
            "+",
            "%",
            "%4",
            "%41",
            "%2B",
            "%zz",
            "%C3%A9",
            "%FF",
            "&",
            "=",
            "x",
            "SAMLResponse=",
            "SAMLRespons%65=",
            "SAMLResponse",
            "RelayState=",
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..3000 {
            let n = next() % 12;
            let body: String = (0..n)
                .map(|_| pieces[(next() % pieces.len() as u64) as usize])
                .collect();
            let wanted: Vec<String> = form_urlencoded::parse(body.as_bytes())
                .filter(|(name, _)| name == "SAMLResponse")
                .map(|(_, v)| v.into_owned())
                .collect();
            let (headers, request) = chunked(&body, None);
            match (read(&headers, request), wanted.as_slice()) {
                (Ok(v), [w]) => assert_eq!(&v, w, "{body}"),
                (Err(super::Stop::Terminal(e)), [w]) => {
                    assert!(w.contains('\u{fffd}'), "{body}: {}", e.message)
                }
                (Err(super::Stop::Terminal(_)), _) => {}
                (other, _) => panic!("{body}: {other:?} for {wanted:?}"),
            }
        }
    }

    #[test]
    fn a_body_past_its_length_or_a_length_past_the_limit_is_refused() {
        // A Content-Length over the limit is refused before a byte is read: the body never ends.
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        headers.insert(header::CONTENT_LENGTH, (ACS_BODY_LIMIT + 1).into());
        let never = Request::builder()
            .body(Body::from_stream(futures_util::stream::pending::<
                Result<axum::body::Bytes, std::io::Error>,
            >()))
            .unwrap();
        match read(&headers, never) {
            Err(super::Stop::Terminal(e)) => assert_eq!(e.status, StatusCode::PAYLOAD_TOO_LARGE),
            other => panic!("{other:?}"),
        }
        // A body longer than its Content-Length would grow the buffer: refused.
        let (headers, request) = chunked("SAMLResponse=PHI&RelayState=", Some(10));
        match read(&headers, request) {
            Err(super::Stop::Terminal(e)) => assert_eq!(e.status, StatusCode::BAD_REQUEST),
            other => panic!("{other:?}"),
        }
    }
}
