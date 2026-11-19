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
use crate::saml::{CHECKS_AT_ONCE, CHECKS_WAITING, FLOW_COOKIE, FLOW_SECS, MAX_RESPONSE_BYTES};
use crate::store::now;
use crate::web::{self, ApiError, ApiResult, Shared};
use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{AppendHeaders, Html, IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// The activity log's name for a sign-in whose account is not known yet.
const WHO: &str = "(single sign-on)";

/// The largest form body the identity provider's POST may have, read before a check is queued, so
/// a waiting request holds no more than this. The largest response read is `MAX_RESPONSE_BYTES`,
/// 349,528 characters of base64. Identity providers write it on one line or in lines of 64 or 76
/// characters; at 64, CRLF adds 2 bytes in 64, 10,924. Form encoding writes `+`, `/`, `=`, CR
/// and LF as three bytes each, so at worst every character is three. RelayState is at most 80
/// bytes (SAML bindings 3.4.3) and the field names 25; 1 KiB covers them: 1,082,380 bytes, about
/// half of axum's default 2 MB.
pub const ACS_BODY_LIMIT: usize = {
    let base64 = MAX_RESPONSE_BYTES.div_ceil(3) * 4;
    let line_breaks = base64.div_ceil(64) * 2;
    3 * (base64 + line_breaks) + 1024
};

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

    /// What `check` returns, run on a blocking thread once a permit is free, or `None` when
    /// `CHECKS_WAITING` requests already wait. The permit moves to the blocking thread, so a
    /// request abandoned during its check still holds it until the check ends.
    pub async fn run<T: Send + 'static>(
        &self,
        check: impl FnOnce() -> T + Send + 'static,
    ) -> ApiResult<Option<T>> {
        let taken = self
            .waiting
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |w| {
                (w < CHECKS_WAITING).then_some(w + 1)
            });
        if taken.is_err() {
            return Ok(None);
        }
        let place = Place(&self.waiting);
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(ApiError::internal)?;
        drop(place);
        let checked = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            check()
        })
        .await
        .map_err(ApiError::internal)?;
        Ok(Some(checked))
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

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
}

/// Answers with a page, as the browser arrives here by navigation. On success the page moves on to
/// the server list itself: the session cookie is SameSite=Strict, and a redirect continuing the
/// identity provider's cross-site POST would not carry it, where a navigation this page starts does.
pub async fn acs(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<AcsForm>,
) -> Response {
    let spent = flow_cookie("", 0);
    match sign_in(&app, &headers, &form.saml_response).await {
        Ok(session) => (
            AppendHeaders([(header::SET_COOKIE, session), (header::SET_COOKIE, spent)]),
            Html(page(
                "<h2>Signed in</h2>\n<p><a href=\"/\">Continue to your servers</a></p>\n\
                 <script src=\"/saml-done.js\"></script>",
            )),
        )
            .into_response(),
        Err(e) => (
            e.status,
            AppendHeaders([(header::SET_COOKIE, spent)]),
            Html(page(&format!(
                "<h2>Single sign-on did not sign you in</h2>\n<p class=\"error\">{}</p>\n\
                 <p><a href=\"/api/saml/start\">Try again</a> or <a href=\"/\">sign in with your \
                 password</a></p>",
                html_escape(&e.message)
            ))),
        )
            .into_response(),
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

async fn refuse(app: &App, who: &str, status: StatusCode, why: String) -> ApiError {
    let _shared = app.gate.read().await;
    app.store
        .audit(who, "signin.refused", &format!("single sign-on: {why}"));
    ApiError::new(status, why)
}

/// The session cookie for the account the identity provider vouched for.
async fn sign_in(app: &Shared, headers: &HeaderMap, response: &str) -> ApiResult<String> {
    if app.saml.is_none() {
        return Err(ApiError::not_found());
    }
    let flow = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|h| auth::cookie_value(h, FLOW_COOKIE));
    // As in a password sign-in: read under a short hold, the slow part without the gate, and the
    // result recorded only in the database it was checked against.
    let (generation, password) = {
        let _shared = app.gate.read().await;
        (app.generation(), app.directory_password())
    };
    let (checker, response, flow) = (
        Arc::clone(app),
        response.to_owned(),
        flow.map(str::to_owned),
    );
    let queued = app
        .saml_checks
        .run(move || {
            let sp = checker.saml.as_ref().ok_or_else(ApiError::not_found)?;
            Ok::<_, ApiError>(sp.accept(&response, flow.as_deref(), sp.now()))
        })
        .await?;
    let Some(checked) = queued else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many sign-ins are being checked; try again in a moment",
        ));
    };
    let checked = checked?;
    let verified = match checked {
        Ok(v) => v,
        Err(e) => return Err(refuse(app, WHO, StatusCode::UNAUTHORIZED, e.to_string()).await),
    };
    // The identity provider's words, kept in the activity log: quoted, so bounded.
    let who = verified.who();
    let Some(directory) = app.lookup_directory() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "single sign-on needs the directory's service account",
        ));
    };
    let Some(password) = password? else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the directory service account's password is not set; an administrator sets it on \
             the Migration page",
        ));
    };
    let account = match directory.lookup_by_sid(&password, &verified.sid).await {
        Ok(Some(a)) if a.usable() => a,
        Ok(Some(_)) => {
            let why = format!(
                "the directory account with SID {} is disabled or expired",
                verified.sid
            );
            return Err(refuse(app, &who, StatusCode::FORBIDDEN, why).await);
        }
        Ok(None) => {
            let why = format!(
                "no account in the directory has the SID {} the identity provider sent",
                verified.sid
            );
            return Err(refuse(app, &who, StatusCode::FORBIDDEN, why).await);
        }
        Err(e) => {
            tracing::warn!(%who, error = %e, "single sign-on could not read the account");
            return Err(e.into());
        }
    };

    let _shared = app.gate.read().await;
    if app.generation() != generation {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the proxy's data was replaced while you signed in; sign in again",
        ));
    }
    let user = web::finish_directory(app, &account)?;
    let (token, _, lasts) = web::start_session(app, &user)?;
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
    use crate::saml::{
        parse_instant, CHECKS_AT_ONCE, CHECKS_WAITING, FLOW_COOKIE, FLOW_SECS, MAX_RESPONSE_BYTES,
    };
    use crate::web::tests::{test_app, test_app_sso};
    use crate::web::{router, Shared};
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use std::sync::Arc;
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
                tokio::spawn(async move { app.saml_checks.run(|| ()).await.unwrap().is_some() })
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
}
