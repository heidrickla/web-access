//! HTTP: the pages, the user API and the WebSocket that carries RDP.
//!
//! The browser client (`ironrdp-web`, WASM) and the pages are EMBEDDED IN THE BINARY, so a
//! deployment is one MSI and one service, and the served client cannot drift from the proxy it talks
//! to.

use crate::app::App;
use crate::auth::{self, COOKIE};
use crate::directory::{normalize_username, DirError};
use crate::migrate::MigrateError;
use crate::policy::{self, PolicyError};
use crate::proxy::Session;
use crate::settings;
use crate::socket::Slot;
use crate::store::{now, StoreError, StoredCredential, User};
use crate::vault::{credential_aad, Vault, VaultError};

use axum::body::Body;
use axum::extract::{FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::WebSocketStream;

pub type Shared = Arc<App>;

/// The remote address of the connection a request arrived on.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

impl<S: Send + Sync> FromRequestParts<S> for Slot {
    type Rejection = axum::extract::rejection::ExtensionRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // Router-only tests have no accepted socket and need no connection charge.
        #[cfg(test)]
        if parts.extensions.get::<Self>().is_none() {
            return Ok(Self::default());
        }
        let axum::Extension(slot) =
            axum::Extension::<Self>::from_request_parts(parts, state).await?;
        Ok(slot)
    }
}

/// The connection's lease, as the accept loop keeps it: when the connection is closed, or none.
/// A request that shows a live sign-in lifts it (`CurrentUser` marks it); the next request that
/// does not starts it again from that request.
#[derive(Clone)]
pub struct SignedIn(Arc<tokio::sync::watch::Sender<Option<tokio::time::Instant>>>);

impl SignedIn {
    pub fn new(lease: Arc<tokio::sync::watch::Sender<Option<tokio::time::Instant>>>) -> Self {
        Self(lease)
    }

    /// A request began: a lifted lease runs again from now, `lease` long.
    pub fn request_began(&self, lease: std::time::Duration) {
        self.0.send_if_modified(|until| {
            let lifted = until.is_none();
            if lifted {
                *until = Some(tokio::time::Instant::now() + lease);
            }
            lifted
        });
    }

    /// This request showed a live sign-in: the lease is lifted, and a lease already lifted is
    /// left as it is, with no change sent.
    pub fn mark(&self) {
        self.0.send_if_modified(|until| until.take().is_some());
    }
}

/// How long an accepted upgrade may take to hand over the connection.
const UPGRADE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

pub const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
    connect-src 'self'; img-src 'self' data: blob:; frame-ancestors 'none'; \
    base-uri 'none'; form-action 'self'";

/// (request path, content type, bytes).
pub const ASSETS: &[(&str, &str, &[u8])] = &[
    (
        "/",
        "text/html; charset=utf-8",
        include_bytes!("../web/index.html"),
    ),
    (
        "/index.html",
        "text/html; charset=utf-8",
        include_bytes!("../web/index.html"),
    ),
    (
        "/admin",
        "text/html; charset=utf-8",
        include_bytes!("../web/admin.html"),
    ),
    (
        "/admin.html",
        "text/html; charset=utf-8",
        include_bytes!("../web/admin.html"),
    ),
    (
        "/app.css",
        "text/css; charset=utf-8",
        include_bytes!("../web/app.css"),
    ),
    (
        "/app.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../web/app.js"),
    ),
    (
        "/admin.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../web/admin.js"),
    ),
    (
        "/theme.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../web/theme.js"),
    ),
    (
        "/saml-done.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../web/saml-done.js"),
    ),
    (
        "/ironrdp_web.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../web/ironrdp_web.js"),
    ),
    (
        "/ironrdp_web_bg.wasm",
        "application/wasm",
        include_bytes!("../web/ironrdp_web_bg.wasm"),
    ),
    (
        "/notices",
        "text/html; charset=utf-8",
        include_bytes!("../web/notices.html"),
    ),
    (
        "/notices-client",
        "text/html; charset=utf-8",
        include_bytes!("../web/notices-client.html"),
    ),
    // The names the pages cross-link by, which also resolve beside the installed binary.
    (
        "/notices.html",
        "text/html; charset=utf-8",
        include_bytes!("../web/notices.html"),
    ),
    (
        "/notices-client.html",
        "text/html; charset=utf-8",
        include_bytes!("../web/notices-client.html"),
    ),
];

// ---- errors ---------------------------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, m)
    }
    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not found")
    }
    pub fn conflict(m: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, m)
    }
    pub fn internal(e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "request failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the proxy could not complete that request",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::not_found(),
            StoreError::Conflict(m) => Self::conflict(m),
            StoreError::Invalid(m) => Self::bad_request(m),
            other => Self::internal(other),
        }
    }
}

impl From<VaultError> for ApiError {
    fn from(e: VaultError) -> Self {
        match e {
            VaultError::Locked | VaultError::NoRecovery => Self::conflict(e.to_string()),
            VaultError::WrongPassphrase | VaultError::Weak => Self::bad_request(e.to_string()),
            VaultError::Store(s) => s.into(),
            other => Self::internal(other),
        }
    }
}

impl From<MigrateError> for ApiError {
    fn from(e: MigrateError) -> Self {
        match e {
            MigrateError::NoRecovery => Self::conflict(e.to_string()),
            MigrateError::WrongPassphrase
            | MigrateError::BadArchive(_)
            | MigrateError::Newer(_)
            | MigrateError::Confirm(_)
            | MigrateError::Expired
            | MigrateError::Integrity(_) => Self::bad_request(e.to_string()),
            MigrateError::Vault(v) => v.into(),
            MigrateError::Store(s) => s.into(),
            other => Self::internal(other),
        }
    }
}

impl From<DirError> for ApiError {
    fn from(e: DirError) -> Self {
        match e {
            DirError::InvalidCredentials | DirError::OtherDomain(_) | DirError::Refused(_) => {
                Self::new(StatusCode::UNAUTHORIZED, e.to_string())
            }
            DirError::Unreachable(_) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "the directory could not be reached; try again shortly",
            ),
            other => Self::internal(other),
        }
    }
}

impl From<PolicyError> for ApiError {
    fn from(e: PolicyError) -> Self {
        match e {
            // One answer for "no such server" and "not yours".
            PolicyError::Denied(_) => Self::not_found(),
            PolicyError::Store(s) => s.into(),
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

// ---- who is asking --------------------------------------------------------------------------

/// A signed-in user, from the session cookie.
pub struct CurrentUser {
    pub user: User,
    pub token_hash: Vec<u8>,
}

impl FromRequestParts<Shared> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Shared) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|h| auth::cookie_value(h, COOKIE))
            .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "sign in"))?;
        let token_hash = auth::token_hash(token);
        let user = session_of(app, &token_hash)?;
        if let Some(connection) = parts.extensions.get::<SignedIn>() {
            connection.mark();
        }
        Ok(Self { user, token_hash })
    }
}

fn session_of(app: &App, token_hash: &[u8]) -> ApiResult<User> {
    app.store
        .session_user(token_hash, now())?
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "sign in"))
}

fn admin_only(app: &App, user: User) -> ApiResult<User> {
    if app.is_admin(&user) {
        Ok(user)
    } else {
        Err(ApiError::new(StatusCode::FORBIDDEN, "administrators only"))
    }
}

/// A signed-in administrator.
pub struct AdminUser(pub User);

impl FromRequestParts<Shared> for AdminUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Shared) -> Result<Self, Self::Rejection> {
        let current = CurrentUser::from_request_parts(parts, app).await?;
        Ok(Self(admin_only(app, current.user)?))
    }
}

/// The session of a caller who was an administrator when the request arrived, for routes that
/// take the gate themselves. This check only turns others away before a body is read; the handler
/// repeats it under its own hold with `revalidate_admin`.
pub struct AdminToken(pub Vec<u8>);

impl FromRequestParts<Shared> for AdminToken {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Shared) -> Result<Self, Self::Rejection> {
        let current = CurrentUser::from_request_parts(parts, app).await?;
        admin_only(app, current.user)?;
        Ok(Self(current.token_hash))
    }
}

/// The administrator holding this session in the database as it is now. Called with the gate held.
pub fn revalidate_admin(app: &App, token_hash: &[u8]) -> ApiResult<User> {
    admin_only(app, session_of(app, token_hash)?)
}

/// Origin must name the same host the request was sent to.
pub fn same_origin(headers: &HeaderMap) -> bool {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    match (host, origin) {
        (Some(host), Some(origin)) => origin
            .split_once("://")
            .map(|(_, rest)| rest.trim_end_matches('/').eq_ignore_ascii_case(host))
            .unwrap_or(false),
        _ => false,
    }
}

/// The identity provider's POST arrives from its own origin. What it carries is checked instead:
/// a signed assertion answering a request this browser's flow cookie names.
const SSO_POST: &str = "/api/saml/acs";

/// Every state-changing request must come from a page this proxy served.
async fn origin_guard(req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let sso = *req.method() == Method::POST && req.uri().path() == SSO_POST;
    if safe || sso || same_origin(req.headers()) {
        next.run(req).await
    } else {
        ApiError::new(StatusCode::FORBIDDEN, "cross-origin request refused").into_response()
    }
}

/// Sent only by an HTTPS listener: a browser ignores it over plain HTTP, and over a certificate it
/// does not trust.
pub const HSTS: &str = "max-age=31536000";

async fn security_headers(State(app): State<Shared>, mut res: Response) -> Response {
    let h = res.headers_mut();
    if app.secure_cookies {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS),
        );
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    res
}

// ---- router ---------------------------------------------------------------------------------

pub fn router(app: Shared) -> Router {
    Router::new()
        .route(
            "/api/login",
            post(login).layer(axum::extract::DefaultBodyLimit::max(LOGIN_BODY_LIMIT)),
        )
        .route("/api/sign-in-methods", get(crate::sso::methods))
        .route("/api/saml/start", get(crate::sso::start))
        .route(SSO_POST, post(crate::sso::acs))
        .route("/api/saml/metadata", get(crate::sso::metadata))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/me/servers", get(my_servers))
        .route("/api/me/servers/{id}/wake", post(wake_server))
        .route("/api/me/servers/{id}/certificate", get(server_certificate))
        .route("/api/me/notices", get(my_notices))
        .route("/api/connect", post(connect))
        .route(
            "/api/credentials/{server}",
            put(save_credential).delete(forget_credential),
        )
        .route("/ws", get(ws_upgrade))
        .nest("/api/admin", crate::admin::router())
        .fallback(static_asset)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&app),
            gate_requests,
        ))
        .layer(middleware::from_fn(deadline))
        .layer(middleware::from_fn(origin_guard))
        .layer(middleware::map_response_with_state(
            Arc::clone(&app),
            security_headers,
        ))
        .with_state(app)
}

/// Routes that take the gate themselves, by method and path; a trailing `/` matches a prefix.
/// Sign-in and the admin routes that consult the directory do their slow part (a password hash, an
/// LDAP round trip) without it and hold it only to read and write the database. The export and the
/// import confirmation hold it exclusively; the import upload takes it once its body has arrived.
/// Each re-checks its caller under its own hold.
pub const SELF_GATED_ROUTES: &[(&str, &str)] = &[
    ("POST", "/api/login"),
    // Waking a server waits up to a minute and a half for it to answer.
    ("POST", "/api/me/servers/"),
    ("POST", SSO_POST),
    ("POST", "/api/admin/users"),
    ("POST", "/api/admin/settings/directory-password"),
    ("POST", "/api/admin/migration/export"),
    ("POST", "/api/admin/migration/import"),
    ("POST", "/api/admin/migration/import/"),
];

fn route_in(routes: &[(&str, &str)], method: &Method, path: &str) -> bool {
    routes.iter().any(|(m, p)| {
        *m == method.as_str()
            && if p.ends_with('/') {
                path.starts_with(p)
            } else {
                path == *p
            }
    })
}

/// Largest body read before the gate is taken. The same as axum's default body limit.
pub const GATED_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// Largest password sign-in form, 8 KiB: a name of 256 bytes and a password of 1,024, every byte
/// written as a six-byte `\u` escape (7,680), and the braces and keys around them.
pub const LOGIN_BODY_LIMIT: usize = 8 * 1024;

/// What a body read before its sender is known may bring, by route: None for a self-gated route
/// that checks its caller before it reads, as every one but the password sign-in and the identity
/// provider's POST does. The identity provider's POST takes its room itself, so it can answer with
/// a page.
fn unauthenticated_body_limit(method: &Method, path: &str) -> Option<usize> {
    if !route_in(SELF_GATED_ROUTES, method, path) {
        Some(GATED_BODY_LIMIT)
    } else if method == Method::POST && path == "/api/login" {
        Some(LOGIN_BODY_LIMIT)
    } else {
        None
    }
}

/// The answer to a request whose body finds `bodies::BODIES_HELD_MAX_BYTES` taken.
pub fn bodies_busy() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "the proxy is reading as many requests as it holds at once; try again",
    )
}

/// Every request runs under a shared hold of the gate, so an import or a freezing export waits for
/// requests in flight and none straddles the swap. THE BODY IS READ FIRST: the lock queues new
/// readers behind a waiting writer, so a client dribbling a body while holding a share would stall
/// every request behind the import it delays. A body read before its sender is known first takes
/// its room from `App::bodies` and keeps it until the response, or is answered 503 at once.
async fn gate_requests(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let _held = match unauthenticated_body_limit(req.method(), req.uri().path()) {
        Some(limit) => match app
            .bodies
            .reserve(crate::bodies::most_of(req.body(), limit))
        {
            Some(held) => Some(held),
            None => {
                let mut res = bodies_busy().into_response();
                stamp_instance(&app, &mut res);
                return res;
            }
        },
        None => None,
    };
    if route_in(SELF_GATED_ROUTES, req.method(), req.uri().path()) {
        let mut res = next.run(req).await;
        stamp_instance(&app, &mut res);
        return res;
    }
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, GATED_BODY_LIMIT).await {
        Ok(b) => b,
        Err(_) => {
            return ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request body is too large",
            )
            .into_response()
        }
    };
    let req = Request::from_parts(parts, Body::from(bytes));
    let _shared = app.gate.read().await;
    if needs_instance(req.method(), req.uri().path()) {
        if let Err(e) = same_instance(&app, req.headers()) {
            let mut res = e.into_response();
            stamp_instance(&app, &mut res);
            return res;
        }
    }
    let mut res = next.run(req).await;
    stamp_instance(&app, &mut res);
    res
}

/// Carried by every response, and by every change a page sends.
pub const INSTANCE_HEADER: &str = "x-data-instance";

/// The request carries the instance of the database as it is now. Called with the gate held.
fn same_instance(app: &App, headers: &HeaderMap) -> ApiResult<()> {
    let current = app.instance();
    let sent = headers.get(INSTANCE_HEADER).and_then(|v| v.to_str().ok());
    if current.is_empty() || sent != Some(current.as_str()) {
        Err(ApiError::conflict(
            "this proxy's data changed after the page was loaded; reload the page",
        ))
    } else {
        Ok(())
    }
}

/// Changes name rows by id, and ids are only meaningful in the database the page loaded them
/// from. Sign-out names nothing, and the migration routes are what change the database.
/// Self-gated routes, the identity provider's POST among them, are not asked.
fn needs_instance(method: &Method, path: &str) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        && path.starts_with("/api/")
        && path != "/api/logout"
        && !path.starts_with("/api/admin/migration/")
}

fn stamp_instance(app: &App, res: &mut Response) {
    if let Ok(v) = HeaderValue::from_str(&app.instance()) {
        res.headers_mut().insert(INSTANCE_HEADER, v);
    }
}

/// How long a request, body included, may take. Migration requests carry or build the whole
/// database; their work runs in a task of its own, which a deadline does not cut short.
pub const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);
pub const MIGRATION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30 * 60);

const MIGRATION_ROUTES: &[(&str, &str)] = &[
    ("POST", "/api/admin/migration/export"),
    ("POST", "/api/admin/migration/import"),
    ("POST", "/api/admin/migration/import/"),
];

async fn deadline(req: Request, next: Next) -> Response {
    let limit = if route_in(MIGRATION_ROUTES, req.method(), req.uri().path()) {
        MIGRATION_DEADLINE
    } else {
        REQUEST_DEADLINE
    };
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(res) => res,
        Err(_) => {
            ApiError::new(StatusCode::REQUEST_TIMEOUT, "the request took too long").into_response()
        }
    }
}

include!(concat!(env!("OUT_DIR"), "/packed.rs"));

/// The gzip and ETags build.rs made for the file behind a request path.
fn packed(path: &str) -> Option<(&'static [u8], &'static str, &'static str)> {
    let file = match path {
        "/" => "index.html",
        "/admin" => "admin.html",
        "/notices" => "notices.html",
        "/notices-client" => "notices-client.html",
        p => p.strip_prefix('/')?,
    };
    PACKED
        .iter()
        .find(|(f, ..)| *f == file)
        .map(|(_, gz, etag, gz_etag)| (*gz, *etag, *gz_etag))
}

/// Whether the request's Accept-Encoding takes gzip (a `q=0` refuses it).
fn takes_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|coding| {
            let mut parts = coding.split(';').map(str::trim);
            let name = parts.next().unwrap_or("");
            let refused = parts.any(|p| {
                p.strip_prefix("q=")
                    .and_then(|q| q.parse::<f32>().ok())
                    .is_some_and(|q| q == 0.0)
            });
            name.eq_ignore_ascii_case("gzip") && !refused
        })
}

/// Pages and the client are revalidated on every load, so an upgrade is picked up at once, and a
/// repeat load of the multi-megabyte client costs a 304.
async fn static_asset(method: Method, uri: Uri, headers: HeaderMap) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    let Some((path, content_type, body)) = ASSETS.iter().find(|(p, _, _)| *p == uri.path()) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let cache = [
        (header::CACHE_CONTROL, "no-cache"),
        (header::VARY, "Accept-Encoding"),
    ];
    let Some((gz, etag, gz_etag)) = packed(path) else {
        return ([(header::CONTENT_TYPE, *content_type)], cache, *body).into_response();
    };
    let gzip = takes_gzip(&headers);
    let tag = if gzip { gz_etag } else { etag };
    let current = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().trim_start_matches("W/") == tag);
    if current {
        return (StatusCode::NOT_MODIFIED, [(header::ETAG, tag)], cache).into_response();
    }
    if gzip {
        return (
            [
                (header::CONTENT_TYPE, *content_type),
                (header::CONTENT_ENCODING, "gzip"),
                (header::ETAG, gz_etag),
            ],
            cache,
            gz,
        )
            .into_response();
    }
    (
        [(header::CONTENT_TYPE, *content_type), (header::ETAG, etag)],
        cache,
        *body,
    )
        .into_response()
}

// ---- sign-in --------------------------------------------------------------------------------

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct Me {
    username: String,
    display_name: Option<String>,
    is_admin: bool,
    /// Seconds the sign-in has left, so the page can renew it before a session it opens would be
    /// cut mid-shift. Counted here, so the browser's clock does not matter.
    remaining_secs: Option<i64>,
    /// Opening a server with less than this left asks for the password first; 0 never asks.
    renew_below_secs: i64,
    /// The largest file the page sends or fetches over the clipboard channel; none is no limit.
    max_file_bytes: Option<u64>,
    /// Files crossing the clipboard channel are held until scanned, and the page shows what the
    /// scan decided.
    scanning: bool,
}

fn me_of(app: &App, user: &User, expires: Option<i64>) -> ApiResult<Me> {
    let settings = settings::read(&app.store)?;
    Ok(Me {
        username: user.username.clone(),
        display_name: user.display_name.clone(),
        is_admin: app.is_admin(user),
        remaining_secs: expires.map(|e| (e - now()).max(0)),
        renew_below_secs: settings.renew_below_secs(),
        max_file_bytes: settings.max_file_bytes(),
        scanning: app.scan.is_some(),
    })
}

const REFUSED: &str = "the username or password is not correct, or the account cannot sign in";

/// The refusal's row goes to the activity log through `refusals`, within its hour's budget: the
/// sender is not authenticated, so the row is not written on the request's path.
fn refused(app: &App, username: &str, why: &str) -> ApiError {
    app.refusals.record(username, why.to_owned());
    ApiError::new(StatusCode::UNAUTHORIZED, REFUSED)
}

/// What the user is told of a directory refusal: its reason once the password is proven.
fn told(r: crate::directory::Refusal) -> String {
    if r.proves_password() {
        r.to_string()
    } else {
        REFUSED.to_owned()
    }
}

/// What a password check decided, before anything is written.
enum Checked {
    /// The row whose hash was checked, by id and incarnation.
    Local {
        user_id: i64,
        incarnation: i64,
        hash: String,
    },
    Directory(crate::directory::Account),
    Refused(&'static str),
    /// Active Directory refused an account and said why; the user is told.
    Told(crate::directory::Refusal),
}

async fn login(
    State(app): State<Shared>,
    peer: Option<axum::Extension<Peer>>,
    slot: Slot,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    app.refusals.start(&app);
    let username = normalize_username(&req.username)
        .ok_or_else(|| ApiError::bad_request("enter your username"))?;
    if req.password.len() > 1024 {
        return Err(ApiError::bad_request("that password is too long"));
    }
    // What to check against is read under a short hold. The check itself, a password hash or a
    // directory bind, runs without the gate, so a slow one never holds up an import.
    let (generation, local) = {
        let _shared = app.gate.read().await;
        let local = match app.store.user_by_name(&username)?.filter(|u| u.local) {
            Some(u) => Some((
                u.id,
                u.incarnation,
                app.store.local_hash(u.id)?.unwrap_or_default(),
            )),
            None => None,
        };
        (app.generation(), local)
    };
    // A local account never reaches the directory, and a directory user never reaches a hash.
    let checked = match local {
        Some((user_id, incarnation, hash)) => {
            check_local(&app, &username, user_id, incarnation, hash, &req.password).await?
        }
        None => {
            let client = client_key(peer.map(|p| p.0 .0));
            check_directory(
                &app,
                &slot,
                &client,
                &req.username,
                &username,
                &req.password,
            )
            .await?
        }
    };

    // Recorded under a hold, and only in the database the check was made against.
    let _shared = app.gate.read().await;
    if app.generation() != generation {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the proxy's data was replaced while you signed in; sign in again",
        ));
    }
    let user = match checked {
        Checked::Refused(why) => return Err(refused(&app, &username, why)),
        Checked::Told(r) => {
            app.refusals
                .record(&username, format!("directory: {r} (data {})", r.code()));
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, told(r)));
        }
        Checked::Local {
            user_id,
            incarnation,
            hash,
        } => finish_local(&app, &username, user_id, incarnation, &hash)?,
        Checked::Directory(account) => finish_directory(&app, &account)?,
    };

    let (token, expires, lasts) = start_session(&app, &user)?;
    let _ = app.store.sessions_purge(now());
    app.store.audit(
        &user.username,
        "signin",
        if user.local { "local account" } else { "" },
    );

    let user = app
        .store
        .user_by_id(user.id)?
        .ok_or_else(ApiError::not_found)?;
    Ok((
        [(
            header::SET_COOKIE,
            auth::session_cookie(&token, lasts, app.secure_cookies),
        )],
        Json(me_of(&app, &user, Some(expires))?),
    )
        .into_response())
}

const CHANGED: &str = "the account changed during sign-in";

/// A sign-in session for the row that was authenticated, and only that row: refused when its id
/// has since been given to another row. Lasts as long as the Settings tab says at this moment.
pub(crate) fn start_session(app: &App, user: &User) -> ApiResult<(String, i64, i64)> {
    let token = auth::random_token();
    let lasts = settings::read(&app.store)?.signin_secs();
    let expires = now() + lasts;
    if !app.store.session_create(
        &auth::token_hash(&token),
        user.id,
        user.incarnation,
        expires,
    )? {
        return Err(refused(app, &user.username, CHANGED));
    }
    Ok((token, expires, lasts))
}

const THROTTLED: &str = "too many failed sign-ins; refused without checking the password";

async fn check_local(
    app: &Shared,
    username: &str,
    user_id: i64,
    incarnation: i64,
    hash: String,
    password: &str,
) -> ApiResult<Checked> {
    if !app.cfg.allow_local_accounts {
        return Ok(Checked::Refused(
            "local accounts are not allowed by config.toml",
        ));
    }
    // No directory lockout stands behind a local account, so the proxy keeps its own.
    if app.throttle.blocked(username) {
        return Ok(Checked::Refused(THROTTLED));
    }
    // Each hash holds 64 MiB, so only a few run at once. The permit belongs to the hashing task, so
    // the bound holds when a request is abandoned mid-hash.
    let permit = Arc::clone(&app.hash_permits)
        .acquire_owned()
        .await
        .map_err(ApiError::internal)?;
    if app.throttle.blocked(username) {
        return Ok(Checked::Refused(THROTTLED));
    }
    let candidate = password.to_owned();
    let stored = hash.clone();
    let counter = Arc::clone(app);
    let name = username.to_owned();
    let ok = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let ok = crate::vault::verify_password(&candidate, &stored);
        // Counted by the hashing task, so a request abandoned mid-hash still counts.
        if ok {
            counter.throttle.clear(&name);
        } else {
            counter.throttle.fail(&name);
        }
        ok
    })
    .await
    .map_err(ApiError::internal)?;
    if !ok {
        return Ok(Checked::Refused("local password did not match"));
    }
    Ok(Checked::Local {
        user_id,
        incarnation,
        hash,
    })
}

/// The account must still be the local account whose hash was checked, the same row: a password
/// reset meanwhile does not let the old one in, and nor does a new row on a reused id.
fn finish_local(
    app: &App,
    username: &str,
    user_id: i64,
    incarnation: i64,
    hash: &str,
) -> ApiResult<User> {
    let user = app
        .store
        .user_by_id(user_id)?
        .filter(|u| u.local && u.incarnation == incarnation);
    let current = app.store.local_hash(user_id)?;
    let Some(user) = user.filter(|_| current.as_deref() == Some(hash)) else {
        return Err(refused(app, username, CHANGED));
    };
    // Saved credentials are bound to a SID; a local account gets a synthetic one.
    let sid = user
        .sid
        .clone()
        .unwrap_or_else(|| format!("local:{}", &auth::random_token()[..32]));
    if !app
        .store
        .user_record_login(user.id, user.incarnation, &sid, None)?
    {
        return Err(refused(app, username, CHANGED));
    }
    Ok(user)
}

/// `typed` is the name as the user entered it; `username` its short form, for the log.
const THROTTLED_ADDRESS: &str =
    "too many failed sign-ins from this address; refused without asking the directory";

/// What a client's failed sign-ins are counted against: its IPv4 address, or its IPv6 /64, since
/// one host can hold a whole /64.
pub(crate) fn client_key(peer: Option<SocketAddr>) -> String {
    match peer.map(|p| p.ip().to_canonical()) {
        Some(std::net::IpAddr::V4(v4)) => v4.to_string(),
        Some(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        None => "unknown".to_owned(),
    }
}

/// Whether a directory answer was a wrong password, the only answer that keeps its place in the
/// client's budget. A lockout is answered whatever password is typed, so it counts too.
fn guessed_wrong(result: &Result<crate::directory::Account, DirError>) -> bool {
    match result {
        Err(DirError::InvalidCredentials) => true,
        Err(DirError::Refused(r)) => !r.proves_password(),
        _ => false,
    }
}

async fn check_directory(
    app: &App,
    slot: &Slot,
    client: &str,
    typed: &str,
    username: &str,
    password: &str,
) -> ApiResult<Checked> {
    let Some(directory) = &app.directory else {
        return Ok(Checked::Refused("no directory is configured"));
    };
    // The directory's lockout guards each account; this bounds how many accounts one client can
    // try passwords on. The attempt is counted before the bind, so binds in flight at once count.
    if !app.address_throttle.take(client) {
        return Ok(Checked::Refused(THROTTLED_ADDRESS));
    }
    let result = directory.authenticate(slot, typed, password).await;
    if !guessed_wrong(&result) {
        app.address_throttle.refund(client);
    }
    match result {
        Ok(account) => Ok(Checked::Directory(account)),
        Err(DirError::InvalidCredentials) => {
            Ok(Checked::Refused("directory refused the credentials"))
        }
        Err(DirError::Refused(r)) => Ok(Checked::Told(r)),
        Err(DirError::OtherDomain(who)) => {
            tracing::warn!(%who, "a sign-in's password was accepted for an account in another domain");
            Ok(Checked::Refused(
                "the account is not in the configured domain",
            ))
        }
        Err(e) => {
            tracing::warn!(%username, error = %e, "sign-in could not reach a decision");
            Err(e.into())
        }
    }
}

pub(crate) fn finish_directory(app: &App, account: &crate::directory::Account) -> ApiResult<User> {
    let user = match app.store.user_by_name(&account.username)? {
        Some(u) => u,
        None => match app.store.directory_user_by_sid(&account.sid)? {
            // Renamed in the directory: the row bound to this account keeps its servers and saved
            // credentials under the new name.
            Some(old) => {
                if !app.store.user_rename(
                    old.id,
                    old.incarnation,
                    &account.sid,
                    &account.username,
                )? {
                    return Err(refused(app, &account.username, CHANGED));
                }
                app.store.audit(
                    &account.username,
                    "user.renamed",
                    &format!("renamed in the directory from {}", old.username),
                );
                app.store
                    .user_by_id(old.id)?
                    .filter(|u| u.incarnation == old.incarnation)
                    .ok_or_else(|| refused(app, &account.username, CHANGED))?
            }
            // Created and read back in one step, so the row carried on is the row created.
            None => app
                .store
                .user_create_returning(&account.username, account.display_name.as_deref())?,
        },
    };
    // A local account created under this name while the directory was asked is not the directory's.
    if user.local {
        return Err(refused(
            app,
            &account.username,
            "a local account holds this name",
        ));
    }
    // A username reused by a different account never inherits the old one's list or credentials.
    if let Some(bound) = &user.sid {
        if *bound != account.sid {
            return Err(sid_mismatch(app, &user, account, bound)?);
        }
    }
    // The binding is written only if the row is still unbound or bound to this SID, so a second
    // sign-in that read the row unbound cannot share it with the account that bound it first.
    if !app.store.user_record_login(
        user.id,
        user.incarnation,
        &account.sid,
        account.display_name.as_deref(),
    )? {
        let now_bound = app
            .store
            .user_by_id(user.id)?
            .filter(|u| u.incarnation == user.incarnation)
            .and_then(|u| u.sid);
        return Err(match now_bound {
            Some(bound) if bound != account.sid => sid_mismatch(app, &user, account, &bound)?,
            _ => refused(app, &account.username, CHANGED),
        });
    }
    Ok(user)
}

/// The account signing in is not the one this row is bound to. Flagged for an administrator.
fn sid_mismatch(
    app: &App,
    user: &User,
    account: &crate::directory::Account,
    bound: &str,
) -> ApiResult<ApiError> {
    app.store.user_flag_mismatch(user.id)?;
    app.store.audit(
        &account.username,
        "signin.refused",
        &format!(
            "account SID {} does not match the registered {bound}",
            account.sid
        ),
    );
    Ok(ApiError::new(
        StatusCode::FORBIDDEN,
        "this account does not match the one registered here; an administrator must confirm it",
    ))
}

async fn logout(State(app): State<Shared>, current: CurrentUser) -> ApiResult<Response> {
    app.store.session_delete(&current.token_hash)?;
    // RDP connections opened under this sign-in end with it.
    app.live.end_session(&current.token_hash);
    app.store.audit(&current.user.username, "signout", "");
    Ok((
        [(header::SET_COOKIE, auth::clear_cookie(app.secure_cookies))],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}

async fn me(State(app): State<Shared>, current: CurrentUser) -> ApiResult<Json<Me>> {
    let expires = app.store.session_expires(&current.token_hash)?;
    Ok(Json(me_of(&app, &current.user, expires)?))
}

#[derive(Deserialize)]
struct NoticesQuery {
    #[serde(default)]
    after: u64,
}

/// What the file scan decided for this user since `after`, and the number to ask after next.
async fn my_notices(
    State(app): State<Shared>,
    current: CurrentUser,
    Query(q): Query<NoticesQuery>,
) -> Json<serde_json::Value> {
    let (notices, last) = app.notices.since(current.user.id, q.after);
    Json(json!({ "notices": notices, "last": last }))
}

// ---- the user's servers -----------------------------------------------------------------------

#[derive(Serialize)]
struct ListedGroup {
    name: Option<String>,
    servers: Vec<ListedServerJson>,
}

#[derive(Serialize)]
struct ListedServerJson {
    id: i64,
    name: String,
    host: String,
    /// Filled into the server sign-in.
    domain: Option<String>,
    /// Woken before a connection. The MAC address itself stays on the admin pages.
    wake: bool,
    saved: bool,
    connected: bool,
    reconnect: bool,
}

async fn my_servers(
    State(app): State<Shared>,
    current: CurrentUser,
) -> ApiResult<Json<serde_json::Value>> {
    let user = &current.user;
    let listed = policy::permitted(&app.store, user.id)?;
    let saved = app.store.saved_server_ids(user.id)?;
    let connected = app.live.servers_for(user.id);
    let recent = app
        .store
        .recent_ends(user.id, now() - settings::read(&app.store)?.signin_secs())?;

    // Already ordered by group order, group name, server name.
    let mut groups: Vec<ListedGroup> = Vec::new();
    for l in listed {
        let s = &l.server;
        let item = ListedServerJson {
            id: s.id,
            name: s.name.clone(),
            host: s.host.clone(),
            domain: s.domain.clone(),
            wake: s.wake.is_some(),
            saved: saved.contains(&s.id),
            connected: connected.contains(&s.id),
            reconnect: recent.contains_key(&s.id) && !connected.contains(&s.id),
        };
        match groups.last_mut() {
            Some(g) if g.name == l.group_name => g.servers.push(item),
            _ => groups.push(ListedGroup {
                name: l.group_name.clone(),
                servers: vec![item],
            }),
        }
    }
    Ok(Json(json!({ "groups": groups })))
}

/// The certificate a connection to one of the user's servers last refused, and the one trusted for
/// it, for the page to show; and whether this user may trust the refused one.
async fn server_certificate(
    State(app): State<Shared>,
    current: CurrentUser,
    Path(server_id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = &current.user;
    let server = policy::resolve(&app.store, user.id, &server_id.to_string())?;
    let cert = app
        .store
        .server_cert(server.id)?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(json!({
        "server": server.name,
        "seen": cert.seen.as_deref().map(crate::certs::summary),
        "pinned": cert.pinned.as_deref().map(crate::certs::summary),
        "can_trust": app.is_admin(user),
    })))
}

/// Wake a server that sleeps: probe its port, and if nothing answers, send the magic packet and
/// wait for it to. Self-gated: the wait would otherwise hold up an import, and every request queued
/// behind that import, for as long as it lasts. The checks a gated route gets are made here, under
/// the gate, and the wait runs without it.
async fn wake_server(
    State(app): State<Shared>,
    current: CurrentUser,
    Path(server_id): Path<i64>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let (user, server, generation) = {
        let _shared = app.gate.read().await;
        same_instance(&app, &headers)?;
        let user = session_of(&app, &current.token_hash)?;
        let server = policy::resolve(&app.store, user.id, &server_id.to_string())?;
        (user, server, app.generation())
    };
    let Some(wake) = server.wake else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("{} has no MAC address to wake it by", server.name),
        ));
    };
    let target = crate::wake::Target {
        host: server.host.clone(),
        port: server.port,
        wake,
    };
    let record = {
        let app = Arc::clone(&app);
        let target = target.clone();
        let username = user.username.clone();
        let server = server.name.clone();
        move |result| async move {
            record_wake(&app, generation, &username, &server, &target, &result).await;
        }
    };
    let work = {
        let app = Arc::clone(&app);
        move |permit| async move { crate::wake::wake(&target, app.wakes.plan(), permit).await }
    };
    let outcome = app
        .wakes
        .join_or_start_with((generation, server_id), work, record)
        .await
        .map_err(|e| {
            ApiError::new(
                if e == crate::wake::BUSY_REASON {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::BAD_GATEWAY
                },
                e,
            )
        })?;
    Ok(Json(
        json!({ "state": outcome.state(), "secs": outcome.secs() }),
    ))
}

/// The log line for every wake; an Activity entry for one that sent packets, in the database it
/// was asked of.
async fn record_wake(
    app: &App,
    generation: u64,
    username: &str,
    server: &str,
    target: &crate::wake::Target,
    result: &crate::wake::WakeResult,
) {
    let to = target.wake.destination(app.wakes.plan().port);
    let outcome = match result {
        Ok(o) => *o,
        Err(e) => {
            tracing::warn!(user = %username, %server, mac = %target.wake.mac, %to, error = %e, "wake failed");
            return;
        }
    };
    tracing::info!(
        user = %username, %server, host = %target.host, mac = %target.wake.mac, %to,
        state = outcome.state(), secs = outcome.secs(), "wake"
    );
    if outcome.sent_packets() {
        let _shared = app.gate.read().await;
        if app.generation() == generation {
            app.store
                .audit(username, "server.wake", &format!("{server}: {outcome}"));
        }
    }
}

#[derive(Deserialize)]
struct ConnectRequest {
    server: i64,
}

async fn connect(
    State(app): State<Shared>,
    current: CurrentUser,
    Json(req): Json<ConnectRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = &current.user;
    let server = policy::resolve(&app.store, user.id, &req.server.to_string())?;
    let ticket = app.tickets.issue(user.id, server.id);

    // A saved credential goes to its owner's browser for this connection only: the RDP client
    // performs NLA in the browser, so that is where the password has to be.
    let credential = match (app.store.credential_get(user.id, server.id)?, &user.sid) {
        (Some(stored), Some(sid)) if app.vault.is_unlocked() => {
            match app.vault.open(
                &credential_aad(sid, server.id),
                &stored.nonce,
                &stored.secret,
            ) {
                Ok(password) => Some(json!({
                    "username": stored.username,
                    "domain": stored.domain,
                    "password": String::from_utf8_lossy(&password),
                })),
                Err(e) => {
                    tracing::warn!(user = %user.username, server = %server.name, error = %e, "a saved credential did not open");
                    None
                }
            }
        }
        _ => None,
    };
    Ok(Json(json!({
        "ticket": ticket,
        "server": { "id": server.id, "name": server.name },
        "credential": credential,
    })))
}

#[derive(Deserialize)]
struct SaveCredential {
    username: String,
    #[serde(default)]
    domain: Option<String>,
    password: String,
}

/// Why saving is unavailable right now, if it is.
fn saving_blocked(app: &App) -> Option<&'static str> {
    if app.frozen() {
        return Some("saving is paused while this proxy is being migrated");
    }
    if !matches!(Vault::recovery_set(&app.store), Ok(true)) {
        return Some("saving credentials is not yet enabled on this proxy; an administrator must set the recovery passphrase");
    }
    if !app.vault.is_unlocked() {
        return Some("the credential store is locked; an administrator must unlock it");
    }
    None
}

async fn save_credential(
    State(app): State<Shared>,
    current: CurrentUser,
    Path(server_id): Path<i64>,
    Json(req): Json<SaveCredential>,
) -> ApiResult<StatusCode> {
    if let Some(why) = saving_blocked(&app) {
        return Err(ApiError::conflict(why));
    }
    let user = &current.user;
    let server = policy::resolve(&app.store, user.id, &server_id.to_string())?;
    let username = req.username.trim();
    let domain = req
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty());
    if username.is_empty()
        || username.len() > 256
        || req.password.is_empty()
        || req.password.len() > 1024
        || domain.is_some_and(|d| d.len() > 256)
    {
        return Err(ApiError::bad_request(
            "a username and password are required",
        ));
    }
    let sid = user
        .sid
        .as_deref()
        .ok_or_else(|| ApiError::conflict("sign in again before saving"))?;
    let (nonce, secret) = app
        .vault
        .seal(&credential_aad(sid, server.id), req.password.as_bytes())?;
    app.store.credential_put(
        user.id,
        server.id,
        &StoredCredential {
            username: username.to_owned(),
            domain: domain.map(str::to_owned),
            nonce,
            secret,
        },
    )?;
    app.store
        .audit(&user.username, "credential.save", &server.name);
    Ok(StatusCode::NO_CONTENT)
}

async fn forget_credential(
    State(app): State<Shared>,
    current: CurrentUser,
    Path(server_id): Path<i64>,
) -> ApiResult<StatusCode> {
    if app.frozen() {
        return Err(ApiError::conflict(
            "changes are paused while this proxy is being migrated",
        ));
    }
    let user = &current.user;
    let server = policy::resolve(&app.store, user.id, &server_id.to_string())?;
    if app.store.credential_delete(user.id, server.id)? {
        app.store
            .audit(&user.username, "credential.forget", &server.name);
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- the WebSocket ----------------------------------------------------------------------------

async fn ws_upgrade(
    State(app): State<Shared>,
    current: CurrentUser,
    slot: Slot,
    mut req: Request,
) -> ApiResult<Response> {
    let headers = req.headers();
    // A GET, so origin_guard let it through; a WebSocket is not subject to the same-origin policy,
    // so the check is made here.
    if !same_origin(headers) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "cross-origin request refused",
        ));
    }
    let is_upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let key = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .map(|k| derive_accept_key(k.as_bytes()));
    let (true, Some(accept)) = (is_upgrade, key) else {
        return Err(ApiError::bad_request("expected a WebSocket upgrade"));
    };
    let peer = req
        .extensions()
        .get::<Peer>()
        .map(|p| p.0)
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let pacing = req
        .extensions()
        .get::<crate::pace::Pacing>()
        .cloned()
        .unwrap_or_default();
    let on_upgrade = hyper::upgrade::on(&mut req);
    // The monitor can abort the upgraded browser leg as well as the HTTP task.
    let holders = req.extensions().get::<crate::monitor::Holders>().cloned();

    // Registered NOW, before anything is read from the socket, so revocation, sign-out or an import
    // reaches a connection that is still setting up. The guard removes the entry however the task
    // ends.
    let user = current.user;
    let token_hash = current.token_hash;
    let (live_id, mut ended) = app
        .live
        .register(user.id, token_hash.clone(), app.generation());
    let guard = crate::live::LiveGuard::new(Arc::clone(&app), live_id);
    let session = tokio::spawn(async move {
        let _guard = guard;
        let upgraded = tokio::select! {
            r = tokio::time::timeout(UPGRADE_DEADLINE, on_upgrade) => match r {
                Ok(Ok(u)) => u,
                Ok(Err(e)) => {
                    tracing::warn!(%peer, error = %e, "websocket upgrade failed");
                    return;
                }
                Err(_) => {
                    tracing::warn!(%peer, "websocket upgrade timed out");
                    return;
                }
            },
            _ = &mut ended => return,
        };
        let ws = WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
        let session = Session {
            slot,
            app: &app,
            user: &user,
            token_hash: &token_hash,
            peer,
            live_id,
            pacing,
        };
        if let Err(e) = session.run(ws, ended).await {
            tracing::warn!(%peer, user = %user.username, error = %e, "session ended");
        }
    });
    // The session holds the connection's stream from the upgrade on, so the monitor's abort must
    // reach it.
    if let Some(holders) = holders {
        holders.add(session.abort_handle());
    }

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept)
        .body(Body::empty())
        .map_err(ApiError::internal)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::config::Config;
    use crate::directory::Directory;
    use crate::store::ServerSpec;
    use crate::vault::KeyFile;
    use tower::ServiceExt;

    /// A proxy with a scratch database, a key-file vault and a directory it never contacts.
    pub fn test_app() -> Shared {
        test_app_keyed([9; 32], "testhost")
    }

    /// As `test_app`, with this host's local key and name, to stand in for two different hosts.
    pub fn test_app_keyed(key: [u8; 32], host: &str) -> Shared {
        build(key, host, "", true)
    }

    /// Local accounts allowed or not, with or without a directory.
    pub fn test_app_local(allow: bool, with_directory: bool) -> Shared {
        build(
            [9; 32],
            "testhost",
            &format!("allow_local_accounts = {allow}\n"),
            with_directory,
        )
    }

    fn build(key: [u8; 32], host: &str, top: &str, with_directory: bool) -> Shared {
        Arc::new(build_app(key, host, top, with_directory, ""))
    }

    /// `extra` follows the directory section, so its first keys are the directory's.
    pub(crate) fn build_app(
        key: [u8; 32],
        host: &str,
        top: &str,
        with_directory: bool,
        extra: &str,
    ) -> App {
        let dir =
            std::env::temp_dir().join(format!("web-access-test-{}", &auth::random_token()[..12]));
        std::fs::create_dir_all(&dir).unwrap();
        let directory_section = if with_directory {
            "[directory]\ndomain = \"corp.example.com\"\nurls = [\"ldaps://dc.corp.example.com\"]\n"
        } else {
            ""
        };
        let text = format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\nadmins = [\"boss\"]\n{top}[tls]\nverify = \"insecure\"\n{directory_section}{extra}",
            dir.to_string_lossy()
        );
        let cfg = Config::parse("test", &text).unwrap();
        let store = crate::store::Store::open(&cfg.database_path()).unwrap();
        let vault = Vault::load(&store, Box::new(KeyFile::from_key(key))).unwrap();
        let directory = cfg.directory.as_ref().map(Directory::unconnected);
        let target_tls = crate::proxy::tls_setup(&cfg.tls).unwrap();
        let app = App::from_parts(cfg, store, vault, directory, target_tls, host.into(), false);
        crate::app::new_instance(&app.store).unwrap();
        app
    }

    /// A proxy offering single sign-on against the identity provider of the SAML fixtures, its
    /// clock at `now`.
    pub fn test_app_sso(now: Option<i64>) -> Shared {
        test_app_sso_directory(
            now,
            "[directory]\ndomain = \"corp.example.com\"\nurls = [\"ldaps://dc.corp.example.com\"]\n",
        )
    }

    /// The same, with `directory` as its directory section, which `service_account` is added to.
    pub fn test_app_sso_directory(now: Option<i64>, directory: &str) -> Shared {
        let mut app = build_app(
            [9; 32],
            "testhost",
            "",
            false,
            &format!(
                "{directory}service_account = \"svc\"\n[saml]\nurl = \"https://access.example.test\"\nidp_metadata = \"unused\"\n"
            ),
        );
        let cfg = app.cfg.saml.clone().unwrap();
        let idp =
            crate::saml::parse_metadata(include_str!("../tests/fixtures/saml/idp-metadata.xml"))
                .unwrap();
        let mut sp = crate::saml::ServiceProvider::new(&cfg, idp);
        sp.test_now = now;
        app.saml = Some(sp);
        Arc::new(app)
    }

    /// Sign a user in directly, returning the cookie header value.
    pub fn signed_in(app: &App, username: &str) -> (i64, String) {
        let id = match app.store.user_by_name(username).unwrap() {
            Some(u) => u.id,
            None => app.store.user_create(username, None).unwrap(),
        };
        let incarnation = app.store.user_by_id(id).unwrap().unwrap().incarnation;
        assert!(app
            .store
            .user_record_login(id, incarnation, &format!("S-1-5-21-{id}"), None)
            .unwrap());
        let token = auth::random_token();
        assert!(app
            .store
            .session_create(&auth::token_hash(&token), id, incarnation, now() + 3600)
            .unwrap());
        (id, format!("{COOKIE}={token}"))
    }

    pub async fn call(
        app: &Shared,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        // As a page loaded from the database as it is now.
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "proxy.test")
            .header(header::ORIGIN, "https://proxy.test")
            .header(INSTANCE_HEADER, app.instance());
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        let req = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let res = router(Arc::clone(app)).oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 64 << 20)
            .await
            .unwrap();
        let v = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, v)
    }

    #[tokio::test]
    async fn unauthenticated_api_calls_are_refused() {
        let app = test_app();
        for (m, p) in [
            ("GET", "/api/me"),
            ("GET", "/api/me/servers"),
            ("POST", "/api/logout"),
        ] {
            let (s, _) = call(&app, m, p, None, None).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{m} {p}");
        }
    }

    #[tokio::test]
    async fn a_cross_origin_post_is_refused() {
        let app = test_app();
        let (_, cookie) = signed_in(&app, "jdoe");
        let req = Request::builder()
            .method("POST")
            .uri("/api/logout")
            .header(header::HOST, "proxy.test")
            .header(header::ORIGIN, "https://evil.test")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let res = router(Arc::clone(&app)).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_list_shows_only_assigned_servers_grouped() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let g = app.store.group_create("Historians").unwrap();
        let a = app
            .store
            .server_create(&ServerSpec {
                group_id: Some(g),
                ..ServerSpec::new("hist-01", "hist-01.example")
            })
            .unwrap();
        let _b = app
            .store
            .server_create(&ServerSpec::new("dc-01", "dc-01.example"))
            .unwrap();
        let c = app
            .store
            .server_create(&ServerSpec::new("eng-01", "eng-01.example"))
            .unwrap();
        app.store.set_assignments(uid, &[a, c]).unwrap();
        let (s, v) = call(&app, "GET", "/api/me/servers", Some(&cookie), None).await;
        assert_eq!(s, StatusCode::OK);
        let groups = v["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["name"], "Historians");
        assert_eq!(groups[0]["servers"][0]["name"], "hist-01");
        assert!(groups[1]["name"].is_null());
        assert_eq!(groups[1]["servers"][0]["name"], "eng-01");
    }

    #[tokio::test]
    async fn connecting_to_an_unassigned_server_looks_like_a_missing_one() {
        let app = test_app();
        let (_, cookie) = signed_in(&app, "jdoe");
        let other = app
            .store
            .server_create(&ServerSpec::new("dc-01", "dc-01.example"))
            .unwrap();
        let (s1, v1) = call(
            &app,
            "POST",
            "/api/connect",
            Some(&cookie),
            Some(json!({"server": other})),
        )
        .await;
        let (s2, v2) = call(
            &app,
            "POST",
            "/api/connect",
            Some(&cookie),
            Some(json!({"server": 9999})),
        )
        .await;
        assert_eq!(s1, StatusCode::NOT_FOUND);
        assert_eq!((s1, v1), (s2, v2));
    }

    #[tokio::test]
    async fn saving_needs_a_recovery_passphrase_then_round_trips_through_connect() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let a = app
            .store
            .server_create(&ServerSpec::new("hist-01", "hist-01.example"))
            .unwrap();
        app.store.set_assignments(uid, &[a]).unwrap();
        let cred = json!({"username": "ops", "domain": "PLANT", "password": "p@ss"});

        let (s, _) = call(
            &app,
            "PUT",
            &format!("/api/credentials/{a}"),
            Some(&cookie),
            Some(cred.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "no recovery passphrase yet");

        app.vault
            .set_recovery(&app.store, None, "a long recovery phrase")
            .unwrap();
        let (s, _) = call(
            &app,
            "PUT",
            &format!("/api/credentials/{a}"),
            Some(&cookie),
            Some(cred),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);

        let (s, v) = call(
            &app,
            "POST",
            "/api/connect",
            Some(&cookie),
            Some(json!({"server": a})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["credential"]["username"], "ops");
        assert_eq!(v["credential"]["domain"], "PLANT");
        assert_eq!(v["credential"]["password"], "p@ss");
        assert_eq!(v["ticket"].as_str().unwrap().len(), 64);

        let (_, list) = call(&app, "GET", "/api/me/servers", Some(&cookie), None).await;
        assert_eq!(list["groups"][0]["servers"][0]["saved"], true);

        let (s, _) = call(
            &app,
            "DELETE",
            &format!("/api/credentials/{a}"),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (_, v) = call(
            &app,
            "POST",
            "/api/connect",
            Some(&cookie),
            Some(json!({"server": a})),
        )
        .await;
        assert!(v["credential"].is_null());
    }

    #[tokio::test]
    async fn a_frozen_proxy_refuses_saves() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let a = app
            .store
            .server_create(&ServerSpec::new("hist-01", "h"))
            .unwrap();
        app.store.set_assignments(uid, &[a]).unwrap();
        app.vault
            .set_recovery(&app.store, None, "a long recovery phrase")
            .unwrap();
        app.store.set_flag(crate::app::META_FROZEN, true).unwrap();
        let (s, v) = call(
            &app,
            "PUT",
            &format!("/api/credentials/{a}"),
            Some(&cookie),
            Some(json!({"username": "ops", "password": "x"})),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert!(v["error"].as_str().unwrap().contains("migrated"));
    }

    #[tokio::test]
    async fn a_session_lasts_a_full_day_and_no_longer() {
        let app = test_app();
        let uid = app.store.user_create("jdoe", None).unwrap();
        let start = now();
        let ttl = crate::settings::Settings::default().signin_secs();
        let incarnation = app.store.user_by_id(uid).unwrap().unwrap().incarnation;
        app.store
            .session_create(b"h", uid, incarnation, start + ttl)
            .unwrap();
        assert!(
            app.store
                .session_user(b"h", start + ttl - 60)
                .unwrap()
                .is_some(),
            "23h59m"
        );
        assert!(
            app.store.session_user(b"h", start + ttl).unwrap().is_none(),
            "24h"
        );
    }

    /// Behind ids that are never reused: a sign-in whose account row was replaced on the same id
    /// before its session was created gets no session.
    #[tokio::test]
    async fn a_sign_in_gets_no_session_on_a_row_that_reused_its_id() {
        let app = test_app();
        let alice_id = app.store.user_create("alice", None).unwrap();
        let alice = app.store.user_by_id(alice_id).unwrap().unwrap();
        app.store.user_delete(alice_id).unwrap();
        let bob = app.store.user_create_at(alice_id, "bob").unwrap();
        let refused = start_session(&app, &alice).unwrap_err();
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        let fresh = app.store.user_by_id(bob).unwrap().unwrap();
        assert!(start_session(&app, &fresh).is_ok());
    }

    async fn login_as(
        app: &Shared,
        username: &str,
        password: &str,
    ) -> (StatusCode, Option<String>) {
        let req = Request::builder()
            .method("POST")
            .uri("/api/login")
            .header(header::HOST, "proxy.test")
            .header(header::ORIGIN, "https://proxy.test")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": username, "password": password}).to_string(),
            ))
            .unwrap();
        let res = router(Arc::clone(app)).oneshot(req).await.unwrap();
        let cookie = res
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(str::to_owned);
        (res.status(), cookie)
    }

    fn local_account(app: &App, name: &str, password: &str) -> i64 {
        let hash = crate::vault::hash_password(password).unwrap();
        app.store
            .local_account_set(name, &hash, "local:test")
            .unwrap()
    }

    /// The Set-Cookie header of a sign-in, whole.
    async fn login_header(app: &Shared, username: &str, password: &str) -> String {
        let req = Request::builder()
            .method("POST")
            .uri("/api/login")
            .header(header::HOST, "proxy.test")
            .header(header::ORIGIN, "https://proxy.test")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": username, "password": password}).to_string(),
            ))
            .unwrap();
        let res = router(Arc::clone(app)).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        res.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn a_sign_in_lasts_as_long_as_the_settings_say_from_the_next_sign_in() {
        let app = test_app_local(true, false);
        local_account(&app, "devtest", "a dev test password");
        let set = login_header(&app, "devtest", "a dev test password").await;
        assert!(set.contains("Max-Age=86400"), "{set}");
        let cookie = set.split(';').next().unwrap().to_owned();
        let (_, me) = call(&app, "GET", "/api/me", Some(&cookie), None).await;
        assert_eq!(me["renew_below_secs"], 18 * 3600);
        assert!(me["max_file_bytes"].is_null(), "{me}");

        crate::settings::write(
            &app.store,
            &crate::settings::Settings {
                signin_hours: 2,
                renew_below_hours: 1,
                max_file_mb: 3,
            },
        )
        .unwrap();
        // The sign-in already made keeps its expiry; the page reads the rest at once.
        let (_, me) = call(&app, "GET", "/api/me", Some(&cookie), None).await;
        assert!(me["remaining_secs"].as_i64().unwrap() > 7200, "{me}");
        assert_eq!(me["renew_below_secs"], 3600);
        assert_eq!(me["max_file_bytes"], 3 * 1024 * 1024);

        let set = login_header(&app, "devtest", "a dev test password").await;
        assert!(set.contains("Max-Age=7200"), "{set}");
        let cookie = set.split(';').next().unwrap().to_owned();
        let (_, me) = call(&app, "GET", "/api/me", Some(&cookie), None).await;
        let left = me["remaining_secs"].as_i64().unwrap();
        assert!((7195..=7200).contains(&left), "remaining_secs {left}");
    }

    #[tokio::test]
    async fn a_local_account_signs_in_with_no_directory_at_all() {
        let app = test_app_local(true, false);
        local_account(&app, "devtest", "a dev test password");
        let (s, cookie) = login_as(&app, "devtest", "a dev test password").await;
        assert_eq!(s, StatusCode::OK);
        let (s, me) = call(&app, "GET", "/api/me", cookie.as_deref(), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(me["username"], "devtest");
        // A fresh sign-in reports its whole day, counted on the proxy.
        let ttl = crate::settings::Settings::default().signin_secs();
        let left = me["remaining_secs"].as_i64().unwrap();
        assert!((ttl - 5..=ttl).contains(&left), "remaining_secs {left}");
        let (s, _) = login_as(&app, "devtest", "not the password").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        // Without a directory, any other name is refused rather than tried anywhere.
        let (s, _) = login_as(&app, "jdoe", "whatever it is").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_local_account_cannot_sign_in_unless_allowed() {
        let app = test_app_local(false, true);
        local_account(&app, "devtest", "a dev test password");
        let (s, cookie) = login_as(&app, "devtest", "a dev test password").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(cookie.is_none());
    }

    #[tokio::test]
    async fn a_local_account_named_as_a_bootstrap_admin_reaches_the_admin_pages() {
        let app = test_app_local(true, false);
        local_account(&app, "boss", "a dev test password");
        let (_, cookie) = login_as(&app, "boss", "a dev test password").await;
        let (s, _) = call(&app, "GET", "/api/admin/users", cookie.as_deref(), None).await;
        assert_eq!(s, StatusCode::OK);
    }

    /// A client dribbling a body must not hold the gate while it does.
    #[tokio::test]
    async fn a_slow_body_does_not_hold_the_gate() {
        let app = test_app();
        let never = futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
        // A route the middleware gates.
        let req = Request::builder()
            .method("POST")
            .uri("/api/connect")
            .header(header::HOST, "proxy.test")
            .header(header::ORIGIN, "https://proxy.test")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from_stream(never))
            .unwrap();
        let task = tokio::spawn(router(Arc::clone(&app)).oneshot(req));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            app.gate.try_write().is_ok(),
            "a request still receiving its body holds the gate"
        );
        task.abort();
    }

    /// A local sign-in waits for a hashing permit without holding the gate, so neither a burst of
    /// sign-ins nor one slow hash holds up an import.
    #[tokio::test]
    async fn a_local_sign_in_hashes_within_the_bound_and_outside_the_gate() {
        let app = test_app_local(true, false);
        // A malformed stored hash fails at once, so only the permit can make this wait.
        app.store
            .local_account_set("devtest", "not-a-hash", "local:test")
            .unwrap();
        let all = Arc::clone(&app.hash_permits)
            .acquire_many_owned(crate::app::HASH_PERMITS as u32)
            .await
            .unwrap();
        let app2 = Arc::clone(&app);
        let task =
            tokio::spawn(async move { login_as(&app2, "devtest", "any password at all").await });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !task.is_finished(),
            "a password was checked with every hashing permit taken"
        );
        assert!(
            app.gate.try_write().is_ok(),
            "a sign-in held the gate while waiting to hash"
        );
        drop(all);
        assert_eq!(task.await.unwrap().0, StatusCode::UNAUTHORIZED);
    }

    /// A sign-in checked against one database is not recorded in the one an import put in its place.
    #[tokio::test]
    async fn a_sign_in_that_straddles_an_import_is_not_recorded() {
        let app = test_app_local(true, false);
        app.store
            .local_account_set("devtest", "not-a-hash", "local:test")
            .unwrap();
        let all = Arc::clone(&app.hash_permits)
            .acquire_many_owned(crate::app::HASH_PERMITS as u32)
            .await
            .unwrap();
        let app2 = Arc::clone(&app);
        let task =
            tokio::spawn(async move { login_as(&app2, "devtest", "any password at all").await });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        app.bump_generation();
        drop(all);
        assert_eq!(task.await.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// A directory sign-in never lands on a local account, even one created under its name while
    /// the directory was being asked.
    #[tokio::test]
    async fn a_directory_sign_in_never_lands_on_a_local_account() {
        let app = test_app_local(true, true);
        app.store
            .local_account_set("jdoe", "not-a-hash", "local:test")
            .unwrap();
        let account = crate::directory::Account {
            username: "jdoe".into(),
            display_name: None,
            sid: "S-1-5-21-1".into(),
            disabled: false,
            expired: false,
        };
        let refused = finish_directory(&app, &account).unwrap_err();
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        let user = app.store.user_by_name("jdoe").unwrap().unwrap();
        assert_eq!(
            user.sid.as_deref(),
            Some("local:test"),
            "the local account was bound to a directory SID"
        );
    }

    /// An account renamed in the directory signs in on its own row, renamed, with its servers,
    /// and a new account under the old name gets a row of its own.
    #[tokio::test]
    async fn an_account_renamed_in_the_directory_keeps_its_row() {
        let app = test_app_local(false, true);
        let account = |name: &str, sid: &str| crate::directory::Account {
            username: name.into(),
            display_name: None,
            sid: sid.into(),
            disabled: false,
            expired: false,
        };
        let first = finish_directory(&app, &account("jsmith", "S-1-5-21-7")).unwrap();
        let server = app
            .store
            .server_create(&ServerSpec::new("hist-01", "h"))
            .unwrap();
        app.store.set_assignments(first.id, &[server]).unwrap();

        let renamed = finish_directory(&app, &account("jdoe", "S-1-5-21-7")).unwrap();
        assert_eq!(renamed.id, first.id, "the renamed account got a new row");
        assert_eq!(renamed.username, "jdoe");
        assert!(app.store.user_by_name("jsmith").unwrap().is_none());
        assert_eq!(app.store.assignment_ids(first.id).unwrap(), vec![server]);

        let newcomer = finish_directory(&app, &account("jsmith", "S-1-5-21-8")).unwrap();
        assert_ne!(
            newcomer.id, first.id,
            "a new account took the renamed one's row"
        );
    }

    fn last_audit(app: &App) -> (String, String) {
        let row = app.store.audit_list(1, None).unwrap().remove(0);
        (row.action, row.detail)
    }

    /// A flood of addresses, each spending its budget, past twice what a throttle holds: on each of
    /// the three throttles a fresh address still gets its whole budget, and the flood is counted
    /// as evictions rather than held.
    #[test]
    fn an_address_flood_refuses_no_fresh_address_on_any_throttle() {
        let app = test_app();
        for (what, t) in [
            ("local accounts", &app.throttle),
            ("directory sign-ins", &app.address_throttle),
            ("single sign-on", &app.saml_throttle),
        ] {
            assert!(t.limit() > 0, "{what}");
            let cap = t.capacity();
            for i in 0..2 * cap {
                let flooder = format!("2001:db8:{i:x}::/64");
                while t.take(&flooder) {}
            }
            assert_eq!(t.keys(), cap, "{what}");
            assert!(t.evicted() >= cap as u64, "{what}: {} evicted", t.evicted());
            for n in 0..t.limit() {
                assert!(
                    t.take("192.0.2.7"),
                    "{what}: a fresh address refused at attempt {n}"
                );
            }
            assert!(!t.take("192.0.2.7"), "{what}: past its budget");
        }
    }

    /// Senders that start a body and never finish it, its length unstated, on a gated route and
    /// on the password sign-in: as many wait as `BODIES_HELD_MAX_BYTES` has room for at the
    /// route's limit, the next is answered 503 at once, and the room comes back when they go.
    #[tokio::test(start_paused = true)]
    async fn bodies_past_their_budget_are_answered_busy_at_once() {
        use crate::bodies::BODIES_HELD_MAX_BYTES;
        for (what, path, limit) in [
            ("a gated route", "/api/logout", GATED_BODY_LIMIT),
            ("the password sign-in", "/api/login", LOGIN_BODY_LIMIT),
        ] {
            let app = test_app_local(true, false);
            let request = || {
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(header::HOST, "proxy.test")
                    .header(header::ORIGIN, "https://proxy.test")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from_stream(futures_util::stream::pending::<
                        Result<axum::body::Bytes, std::io::Error>,
                    >()))
                    .unwrap()
            };
            let fit = BODIES_HELD_MAX_BYTES / limit;
            let waiting: Vec<_> = (0..fit)
                .map(|_| tokio::spawn(router(Arc::clone(&app)).oneshot(request())))
                .collect();
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            let held = BODIES_HELD_MAX_BYTES - app.bodies.left();
            let next = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                router(Arc::clone(&app)).oneshot(request()),
            )
            .await;
            println!(
                "{what}: {fit} bodies of at most {limit} wait, holding {held} of \
                 {BODIES_HELD_MAX_BYTES} bytes; the next: {:?}",
                next.as_ref().map(|r| r.as_ref().map(|r| r.status()))
            );
            let next = next.unwrap_or_else(|_| panic!("{what}: the next is not answered at once"));
            assert_eq!(
                next.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{what}"
            );
            assert_eq!(held, fit * limit, "{what}");
            for w in &waiting {
                assert!(
                    !w.is_finished(),
                    "{what}: a body within the budget was answered"
                );
                w.abort();
            }
            for w in waiting {
                let _ = w.await;
            }
            assert_eq!(app.bodies.left(), BODIES_HELD_MAX_BYTES, "{what}");
        }
    }

    /// A password sign-in form past `LOGIN_BODY_LIMIT` is refused unread.
    #[tokio::test]
    async fn a_sign_in_form_past_its_limit_is_refused() {
        let app = test_app_local(true, false);
        let form = |password: String| {
            Request::builder()
                .method("POST")
                .uri("/api/login")
                .header(header::HOST, "proxy.test")
                .header(header::ORIGIN, "https://proxy.test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "nobody", "password": password}).to_string(),
                ))
                .unwrap()
        };
        // The largest form that passes the limit: every byte of the longest password escaped.
        let escaped = form("\u{1}".repeat(1024));
        let size = crate::bodies::most_of(escaped.body(), usize::MAX);
        assert!(size <= LOGIN_BODY_LIMIT, "{size}");
        let res = router(Arc::clone(&app)).oneshot(escaped).await.unwrap();
        println!("a form of {size} bytes: {}", res.status());
        assert_ne!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let res = router(Arc::clone(&app))
            .oneshot(form("a".repeat(LOGIN_BODY_LIMIT)))
            .await
            .unwrap();
        println!(
            "a form of {} bytes: {}",
            LOGIN_BODY_LIMIT + 40,
            res.status()
        );
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// A flood of refused sign-ins writes at most the hour's budget of rows to the activity log,
    /// and one row counting the rest; each is answered all the same.
    #[tokio::test(start_paused = true)]
    async fn refused_sign_ins_past_the_hours_budget_are_counted_not_written() {
        let app = test_app_local(true, false);
        let cost = |a: &crate::store::AuditRow| {
            a.actor.len() + a.detail.len() + crate::refusals::ROW_STORED_BYTES
        };
        let mut sent = 0;
        let mut spent = 0;
        while spent <= 2 * crate::refusals::REFUSAL_BYTES_PER_HOUR {
            let (status, _) = login_as(&app, "nobody", "a password").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            sent += 1;
            spent += "nobody".len()
                + "no directory is configured".len()
                + crate::refusals::ROW_STORED_BYTES;
        }
        crate::refusals::written(&app).await;
        let rows = app.store.audit_list(100_000, None).unwrap();
        let refusals: Vec<_> = rows.iter().filter(|r| r.actor == "nobody").collect();
        let bytes: usize = refusals.iter().map(|r| cost(r)).sum();
        eprintln!(
            "{sent} refused, {} rows of {bytes} bytes written",
            refusals.len()
        );
        assert!(bytes <= crate::refusals::REFUSAL_BYTES_PER_HOUR, "{bytes}");
        assert!(
            bytes > crate::refusals::REFUSAL_BYTES_PER_HOUR - 128,
            "{bytes}"
        );
        // The first refusal turned away is counted at once, the rest a minute later.
        let counts: Vec<usize> = rows
            .iter()
            .filter(|r| r.actor == "(refusals)")
            .map(|r| r.detail.split(' ').next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(counts.len(), 2, "{counts:?}");
        assert_eq!(counts.iter().sum::<usize>(), sent - refusals.len());
    }

    /// Once a client address has spent its budget, a directory sign-in is refused without a bind.
    /// This directory is never contacted, so asking it would answer unreachable, not 401.
    #[tokio::test]
    async fn a_spent_address_budget_refuses_directory_sign_ins_unasked() {
        let app = test_app();
        while app.address_throttle.take("unknown") {}
        let (status, _) = login_as(&app, "jdoe", "a password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        crate::refusals::written(&app).await;
        assert_eq!(
            last_audit(&app),
            ("signin.refused".into(), THROTTLED_ADDRESS.into())
        );
    }

    /// A wrong password keeps its place in the budget; an attempt the directory could not decide
    /// gives its place back.
    #[tokio::test]
    async fn only_a_wrong_password_spends_the_address_budget() {
        let app = Arc::new(build_app(
            [9; 32],
            "testhost",
            "",
            false,
            "[directory]\ndomain = \"corp.example.com\"\nurls = [\"ldaps://127.0.0.1:1\"]\ntimeout_secs = 5\nfailed_signins_per_address = 2\n",
        ));
        // A control character makes the sign-in name invalid: refused as a wrong password, unbound.
        let (status, _) = login_as(&app, "a\u{1}\\jdoe", "a password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(app.address_throttle.failures("unknown"), 1);
        let (status, _) = login_as(&app, "jdoe", "a password").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(app.address_throttle.failures("unknown"), 1);
        let (status, _) = login_as(&app, "a\u{1}\\jdoe", "a password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        crate::refusals::written(&app).await;
        assert_ne!(last_audit(&app).1, THROTTLED_ADDRESS);
        let (status, _) = login_as(&app, "jdoe", "a password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        crate::refusals::written(&app).await;
        assert_eq!(last_audit(&app).1, THROTTLED_ADDRESS);
    }

    #[test]
    fn a_lockout_and_a_wrong_password_spend_the_budget_and_nothing_else_does() {
        use crate::directory::Refusal;
        assert!(guessed_wrong(&Err(DirError::InvalidCredentials)));
        assert!(guessed_wrong(&Err(DirError::Refused(Refusal::Locked))));
        for kept in [
            DirError::Refused(Refusal::Disabled),
            DirError::Refused(Refusal::PasswordMustChange),
            DirError::OtherDomain("OTHER\\jdoe".into()),
            DirError::Unreachable("dc1: refused".into()),
            DirError::Protocol("who-am-i".into()),
        ] {
            assert!(!guessed_wrong(&Err(kept)));
        }
    }

    #[test]
    fn failures_are_counted_per_ipv4_address_and_per_ipv6_64() {
        let key = |s: &str| client_key(Some(s.parse().unwrap()));
        assert_eq!(key("192.0.2.7:50000"), "192.0.2.7");
        assert_eq!(key("[::ffff:192.0.2.7]:50000"), "192.0.2.7");
        assert_eq!(
            key("[2001:db8:1:2:aa::1]:443"),
            key("[2001:db8:1:2:bb::9]:443")
        );
        assert_ne!(key("[2001:db8:1:2::1]:443"), key("[2001:db8:1:3::1]:443"));
        assert_eq!(client_key(None), "unknown");
    }

    /// A failed local password counts toward the throttle even when its request is abandoned
    /// mid-hash.
    #[tokio::test]
    async fn an_abandoned_local_sign_in_still_counts_as_a_failure() {
        let app = test_app_local(true, false);
        // A real hash, so the check takes long enough to abandon partway.
        local_account(&app, "devtest", "a dev test password");
        let app2 = Arc::clone(&app);
        let task =
            tokio::spawn(async move { login_as(&app2, "devtest", "not the password").await });
        let hashing = crate::app::HASH_PERMITS - 1;
        for _ in 0..30_000 {
            if app.hash_permits.available_permits() == hashing {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(
            app.hash_permits.available_permits(),
            hashing,
            "the hash never started"
        );
        task.abort();
        let _ = task.await;
        for _ in 0..6000 {
            if app.hash_permits.available_permits() == crate::app::HASH_PERMITS {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            app.throttle.failures("devtest"),
            1,
            "a failure abandoned mid-hash was not counted"
        );
    }

    /// A change naming rows by id is refused unless it comes from a page loaded from the database as
    /// it is now: after an import, a page loaded before it cannot act on rows that took old ids.
    #[tokio::test]
    async fn a_change_from_a_page_loaded_before_an_import_is_refused() {
        let app = test_app();
        let (_, cookie) = signed_in(&app, "boss");
        let jdoe = app.store.user_create("jdoe", None).unwrap();
        let stale = app.instance();
        crate::app::new_instance(&app.store).unwrap();
        let patch = |instance: Option<String>| {
            let mut b = Request::builder()
                .method("PATCH")
                .uri(format!("/api/admin/users/{jdoe}"))
                .header(header::HOST, "proxy.test")
                .header(header::ORIGIN, "https://proxy.test")
                .header(header::COOKIE, cookie.clone())
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(i) = instance {
                b = b.header(INSTANCE_HEADER, i);
            }
            b.body(Body::from(json!({"is_admin": true}).to_string()))
                .unwrap()
        };
        for sent in [Some(stale), None] {
            let res = router(Arc::clone(&app))
                .oneshot(patch(sent.clone()))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::CONFLICT, "sent {sent:?}");
            assert_eq!(
                res.headers()
                    .get(INSTANCE_HEADER)
                    .and_then(|v| v.to_str().ok()),
                Some(app.instance().as_str()),
                "the refusal did not tell the page the current instance"
            );
            assert!(
                !app.store.user_by_id(jdoe).unwrap().unwrap().is_admin,
                "a stale change landed"
            );
        }
        let res = router(Arc::clone(&app))
            .oneshot(patch(Some(app.instance())))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        assert!(app.store.user_by_id(jdoe).unwrap().unwrap().is_admin);
    }

    /// After five failures a local account is refused without its password being checked, even the
    /// right one.
    #[tokio::test]
    async fn repeated_local_failures_are_refused_without_hashing() {
        let app = test_app_local(true, false);
        app.store
            .local_account_set("devtest", "not-a-hash", "local:test")
            .unwrap();
        for _ in 0..auth::THROTTLE_FAILURES {
            assert_eq!(
                login_as(&app, "devtest", "wrong").await.0,
                StatusCode::UNAUTHORIZED
            );
        }
        local_account(&app, "devtest", "a dev test password");
        let all = Arc::clone(&app.hash_permits)
            .acquire_many_owned(crate::app::HASH_PERMITS as u32)
            .await
            .unwrap();
        let (s, cookie) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            login_as(&app, "devtest", "a dev test password"),
        )
        .await
        .expect("a throttled sign-in waited to hash");
        drop(all);
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(cookie.is_none());
    }

    #[tokio::test]
    async fn signing_out_ends_its_connections() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let hash = auth::token_hash(cookie.split_once('=').unwrap().1);
        let (_, mut mine) = app.live.register(uid, hash, 0);
        let (_, mut elsewhere) = app.live.register(uid, b"another browser".to_vec(), 0);
        let (s, _) = call(&app, "POST", "/api/logout", Some(&cookie), None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert!(
            mine.try_recv().is_ok(),
            "the connection outlived its sign-in"
        );
        assert!(
            elsewhere.try_recv().is_err(),
            "another sign-in's connection was ended"
        );
    }

    #[tokio::test]
    async fn signing_out_ends_the_session() {
        let app = test_app();
        let (_, cookie) = signed_in(&app, "jdoe");
        let (s, _) = call(&app, "POST", "/api/logout", Some(&cookie), None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _) = call(&app, "GET", "/api/me", Some(&cookie), None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn a_directory_refusal_is_named_only_when_the_password_was_right() {
        use crate::directory::Refusal;
        assert_eq!(told(Refusal::Locked), REFUSED, "a lockout was named");
        for r in [
            Refusal::PasswordMustChange,
            Refusal::Restricted,
            Refusal::Disabled,
            Refusal::Expired,
        ] {
            assert_eq!(told(r), r.to_string());
        }
    }

    #[tokio::test]
    async fn the_sign_in_reports_the_time_it_has_left() {
        let app = test_app();
        // `signed_in` makes a session that ends in an hour.
        let (_, cookie) = signed_in(&app, "jdoe");
        let (s, me) = call(&app, "GET", "/api/me", Some(&cookie), None).await;
        assert_eq!(s, StatusCode::OK);
        let left = me["remaining_secs"].as_i64().unwrap();
        assert!((3595..=3600).contains(&left), "remaining_secs {left}");
    }

    fn page(path: &str) -> String {
        let html =
            std::str::from_utf8(ASSETS.iter().find(|(p, _, _)| *p == path).unwrap().2).unwrap();
        // Comments are stripped first: a comment EXPLAINING the rule would otherwise match it.
        let mut stripped = String::with_capacity(html.len());
        let mut rest = html;
        while let Some(start) = rest.find("<!--") {
            stripped.push_str(&rest[..start]);
            rest = match rest[start..].find("-->") {
                Some(end) => &rest[start + end + 3..],
                None => "",
            };
        }
        stripped.push_str(rest);
        stripped
    }

    /// HSTS goes with an HTTPS listener only, and the page may connect to its own origin only.
    #[tokio::test]
    async fn hsts_follows_the_listener_and_the_csp_connects_only_to_this_origin() {
        for secure in [false, true] {
            let mut app = build_app([9; 32], "testhost", "", true, "");
            app.secure_cookies = secure;
            let app = Arc::new(app);
            for (method, path) in [("GET", "/"), ("GET", "/api/me")] {
                let req = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::HOST, "proxy.test")
                    .body(Body::empty())
                    .unwrap();
                let res = router(Arc::clone(&app)).oneshot(req).await.unwrap();
                let h = res.headers();
                let hsts = h
                    .get(header::STRICT_TRANSPORT_SECURITY)
                    .map(|v| v.to_str().unwrap());
                assert_eq!(hsts, secure.then_some(HSTS), "{path} secure={secure}");
                let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
                let connect: Vec<&str> = csp
                    .split(';')
                    .map(str::trim)
                    .filter(|d| d.starts_with("connect-src"))
                    .collect();
                assert_eq!(connect, ["connect-src 'self'"], "{path}");
            }
        }
    }

    /// The CSP forbids inline <style>, inline <script> and inline event handlers. Inlining any of
    /// them produced a page that rendered unstyled and did nothing, with the cause visible only in
    /// the console.
    #[test]
    fn no_page_inlines_anything_the_csp_forbids() {
        for path in ["/", "/admin", "/notices", "/notices-client"] {
            let html = page(path);
            assert!(!html.contains("<style"), "{path}: inline <style>");
            assert!(
                !html.contains(" style=\""),
                "{path}: inline style attribute"
            );
            // Any on…= attribute in any tag; the text between tags is not looked at.
            for tag in html.split('<').skip(1).filter_map(|t| t.split('>').next()) {
                let handler = tag.split_whitespace().skip(1).find(|attr| {
                    let name = attr.split('=').next().unwrap_or("").to_ascii_lowercase();
                    attr.contains('=')
                        && name.len() > 2
                        && name.starts_with("on")
                        && name[2..].chars().all(|c| c.is_ascii_lowercase())
                });
                assert!(handler.is_none(), "{path}: inline handler {handler:?}");
            }
            for fragment in html.split("<script").skip(1) {
                let tag = fragment.split('>').next().unwrap_or("");
                assert!(tag.contains("src="), "{path}: inline <script{tag}>");
            }
        }
    }

    async fn fetch_asset(path: &str, headers: &[(&str, &str)]) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut req = Request::builder()
            .uri(path)
            .header(header::HOST, "proxy.test");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = router(test_app())
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn every_asset_has_its_gzip_and_it_matches() {
        for (path, _, body) in ASSETS {
            let (gz, etag, gz_etag) = packed(path).unwrap_or_else(|| panic!("{path} not packed"));
            assert_eq!(gunzip(gz), *body, "{path}");
            assert_ne!(etag, gz_etag);
        }
    }

    #[tokio::test]
    async fn assets_are_revalidated_compressed_and_answered_304_when_unchanged() {
        let raw = ASSETS.iter().find(|(p, ..)| *p == "/app.js").unwrap().2;
        let (s, h, body) = fetch_asset("/app.js", &[("accept-encoding", "br, gzip")]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h[header::CONTENT_ENCODING], "gzip");
        assert_eq!(h[header::CACHE_CONTROL], "no-cache");
        assert_eq!(gunzip(&body), raw);
        let gz_tag = h[header::ETAG].to_str().unwrap().to_owned();

        let (s, h, body) = fetch_asset(
            "/app.js",
            &[("accept-encoding", "gzip"), ("if-none-match", &gz_tag)],
        )
        .await;
        assert_eq!(s, StatusCode::NOT_MODIFIED);
        assert_eq!(h[header::ETAG], gz_tag.as_str());
        assert!(body.is_empty());

        // Without gzip the other representation is sent, whatever tag the gzip one had.
        let (s, h, body) = fetch_asset("/app.js", &[("if-none-match", &gz_tag)]).await;
        assert_eq!(s, StatusCode::OK);
        assert!(h.get(header::CONTENT_ENCODING).is_none());
        assert_eq!(body, raw);
        let (s, _, body) = fetch_asset("/app.js", &[("accept-encoding", "gzip;q=0")]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, raw);
    }

    #[tokio::test]
    async fn api_answers_are_never_cached() {
        let (_, h, _) = fetch_asset("/api/me", &[]).await;
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
    }

    /// scripts/build-client.sh reproduces these bytes from the pinned IronRDP commit, and
    /// docs/client.md records the same digests.
    #[test]
    fn the_served_client_is_the_recorded_build() {
        let sha = |path: &str| {
            let body = ASSETS.iter().find(|(p, ..)| *p == path).unwrap().2;
            ring::digest::digest(&ring::digest::SHA256, body)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let recorded_in = include_str!("../docs/client.md");
        for (path, recorded) in [
            (
                "/ironrdp_web_bg.wasm",
                "10977895b445466d5a8ed190db9b3168f728759e38a00bd5f416ef75750c6959",
            ),
            (
                "/ironrdp_web.js",
                "c15053f41c67de504634da3ff2784ff6ac843c881ce4ebe46a1a3e32c893803d",
            ),
        ] {
            assert_eq!(sha(path), recorded, "{path} is not the recorded build");
            assert!(
                recorded_in.contains(recorded),
                "docs/client.md does not record {path}"
            );
        }
    }

    #[test]
    fn everything_the_pages_reference_is_served() {
        for (path, needles) in [
            ("/", vec!["./app.css", "./app.js", "./theme.js"]),
            ("/admin", vec!["./app.css", "./admin.js", "./theme.js"]),
        ] {
            let html = page(path);
            for needle in needles {
                assert!(html.contains(needle), "{path} does not reference {needle}");
                let served = needle.trim_start_matches('.');
                assert!(
                    ASSETS.iter().any(|(p, _, _)| *p == served),
                    "{served} not served"
                );
            }
        }
        let app = std::str::from_utf8(ASSETS.iter().find(|(p, _, _)| *p == "/app.js").unwrap().2)
            .unwrap();
        assert!(app.contains("./ironrdp_web.js"));
    }

    #[test]
    fn origin_must_match_host() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("proxy.test:8443"));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://proxy.test:8443"),
        );
        assert!(same_origin(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://proxy.test"),
        );
        assert!(!same_origin(&h));
        h.remove(header::ORIGIN);
        assert!(!same_origin(&h));
    }

    // ---- waking a server ------------------------------------------------------------------------

    use crate::wake::{Plan, Wake, Wakes};
    use std::time::Duration;
    use tokio::net::UdpSocket;

    /// Packets go to `udp` on this host; the probes and the wait are short.
    fn quick(udp: u16, give_up: Duration) -> Plan {
        Plan {
            probe_timeout: Duration::from_millis(300),
            probe_every: Duration::from_millis(100),
            give_up,
            packets: 3,
            packet_every: Duration::from_millis(50),
            port: udp,
        }
    }

    fn test_app_waking(plan: Plan) -> Shared {
        let mut app = build_app([9; 32], "testhost", "", true, "");
        app.wakes = Wakes::new(plan);
        Arc::new(app)
    }

    const MAC: &str = "02:00:5e:10:20:30";

    /// A server on this host's `rdp` port, woken by packets to 127.0.0.1, assigned to `uid`.
    fn waking_server(app: &App, uid: i64, rdp: u16, mac: Option<&str>) -> i64 {
        let spec = ServerSpec {
            port: rdp,
            wake: mac.map(|m| Wake::parse(m, "127.0.0.1").unwrap().unwrap()),
            ..ServerSpec::new("ws-01", "127.0.0.1")
        };
        let id = app.store.server_create(&spec).unwrap();
        app.store.set_assignments(uid, &[id]).unwrap();
        id
    }

    /// A port nothing listens on, until a test binds it again.
    fn closed_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn packet_sink() -> (UdpSocket, u16) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        (udp, port)
    }

    /// Every datagram that arrives until `quiet` passes without one.
    async fn received(udp: &UdpSocket, quiet: Duration) -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(Ok(n)) = tokio::time::timeout(quiet, udp.recv(&mut buf)).await {
            got.push(buf[..n].to_vec());
        }
        got
    }

    fn wake_entries(app: &App) -> Vec<String> {
        app.store
            .audit_list(50, None)
            .unwrap()
            .into_iter()
            .filter(|r| r.action == "server.wake")
            .map(|r| r.detail)
            .collect()
    }

    async fn wake_entries_after(app: &App, count: usize) -> Vec<String> {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let entries = wake_entries(app);
                if entries.len() >= count {
                    return entries;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the completed wake was not recorded")
    }

    fn wake_path(id: i64) -> String {
        format!("/api/me/servers/{id}/wake")
    }

    #[tokio::test]
    async fn waking_an_unassigned_or_unknown_server_answers_as_connect_does() {
        let (_udp, port) = packet_sink().await;
        let app = test_app_waking(quick(port, Duration::from_secs(1)));
        let (_, cookie) = signed_in(&app, "jdoe");
        let (other, _) = signed_in(&app, "asmith");
        let theirs = waking_server(&app, other, closed_port(), Some(MAC));
        for id in [theirs, 9999] {
            let woken = call(&app, "POST", &wake_path(id), Some(&cookie), None).await;
            let connected = call(
                &app,
                "POST",
                "/api/connect",
                Some(&cookie),
                Some(json!({ "server": id })),
            )
            .await;
            assert_eq!(woken.0, StatusCode::NOT_FOUND);
            assert_eq!(woken, connected, "server {id}");
        }
    }

    #[tokio::test]
    async fn waking_takes_the_session_origin_and_instance_guards() {
        let (_udp, port) = packet_sink().await;
        let app = test_app_waking(quick(port, Duration::from_secs(1)));
        let (uid, cookie) = signed_in(&app, "jdoe");
        let id = waking_server(&app, uid, closed_port(), Some(MAC));
        let send = |origin: &str, instance: Option<String>, cookie: Option<&str>| {
            let mut b = Request::builder()
                .method("POST")
                .uri(wake_path(id))
                .header(header::HOST, "proxy.test")
                .header(header::ORIGIN, origin);
            if let Some(i) = instance {
                b = b.header(INSTANCE_HEADER, i);
            }
            if let Some(c) = cookie {
                b = b.header(header::COOKIE, c);
            }
            router(Arc::clone(&app)).oneshot(b.body(Body::empty()).unwrap())
        };
        let res = send("https://proxy.test", Some(app.instance()), None)
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = send("https://evil.test", Some(app.instance()), Some(&cookie))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let res = send("https://proxy.test", None, Some(&cookie))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        let res = send(
            "https://proxy.test",
            Some("an-old-page".into()),
            Some(&cookie),
        )
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        assert!(wake_entries(&app).is_empty());
    }

    #[tokio::test]
    async fn a_server_without_a_mac_address_is_not_woken() {
        let (udp, port) = packet_sink().await;
        let app = test_app_waking(quick(port, Duration::from_secs(1)));
        let (uid, cookie) = signed_in(&app, "jdoe");
        let id = waking_server(&app, uid, closed_port(), None);
        let (s, v) = call(&app, "POST", &wake_path(id), Some(&cookie), None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(v["error"], "ws-01 has no MAC address to wake it by");
        assert!(received(&udp, Duration::from_millis(200)).await.is_empty());
    }

    #[tokio::test]
    async fn an_awake_server_answers_at_once_and_is_sent_nothing() {
        let (udp, port) = packet_sink().await;
        let app = test_app_waking(quick(port, Duration::from_secs(5)));
        let (uid, cookie) = signed_in(&app, "jdoe");
        let rdp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let id = waking_server(&app, uid, rdp.local_addr().unwrap().port(), Some(MAC));
        let (s, v) = call(&app, "POST", &wake_path(id), Some(&cookie), None).await;
        assert_eq!(
            (s, v),
            (StatusCode::OK, json!({"state": "awake", "secs": 0}))
        );
        assert!(received(&udp, Duration::from_millis(300)).await.is_empty());
        assert!(wake_entries(&app).is_empty());
    }

    #[tokio::test]
    async fn a_sleeping_server_is_sent_the_magic_packet_and_reported_woken_once_it_answers() {
        let (udp, port) = packet_sink().await;
        let app = test_app_waking(quick(port, Duration::from_secs(20)));
        let (uid, cookie) = signed_in(&app, "jdoe");
        let rdp = closed_port();
        let id = waking_server(&app, uid, rdp, Some(MAC));
        // The server wakes when the first packet reaches it: its port starts listening.
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let n = udp.recv(&mut buf).await.unwrap();
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", rdp))
                .await
                .unwrap();
            (buf[..n].to_vec(), listener)
        });
        let (s, v) = call(&app, "POST", &wake_path(id), Some(&cookie), None).await;
        let (first, _listener) = server.await.unwrap();
        // Built here, not by the code under test: six 0xFF bytes, then the MAC address 16 times.
        let mut expected = vec![0xff; 6];
        for _ in 0..16 {
            expected.extend_from_slice(&[0x02, 0x00, 0x5e, 0x10, 0x20, 0x30]);
        }
        assert_eq!(first, expected);
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["state"], "woke", "{v}");
        assert!(v["secs"].as_u64().unwrap() < 20, "{v}");
        let entries = wake_entries_after(&app, 1).await;
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].starts_with("ws-01: woke after "), "{entries:?}");
    }

    #[tokio::test]
    async fn a_server_that_never_answers_is_reported_once_the_wait_runs_out() {
        let (udp, port) = packet_sink().await;
        let app = test_app_waking(quick(port, Duration::from_millis(800)));
        let (uid, cookie) = signed_in(&app, "jdoe");
        let id = waking_server(&app, uid, closed_port(), Some(MAC));
        let started = std::time::Instant::now();
        let (s, v) = call(&app, "POST", &wake_path(id), Some(&cookie), None).await;
        assert_eq!(
            (s, v),
            (StatusCode::OK, json!({"state": "no_answer", "secs": 0}))
        );
        assert!(started.elapsed() >= Duration::from_millis(800));
        let packets = received(&udp, Duration::from_millis(300)).await;
        assert_eq!(packets.len(), 3);
        assert!(packets.iter().all(|p| p.len() == 102));
        assert_eq!(
            wake_entries_after(&app, 1).await,
            ["ws-01: did not answer after 0 s"]
        );
    }

    #[tokio::test]
    async fn requests_for_a_server_being_woken_join_that_wake() {
        let (udp, port) = packet_sink().await;
        let app = test_app_waking(quick(port, Duration::from_millis(800)));
        let (uid, cookie) = signed_in(&app, "jdoe");
        let id = waking_server(&app, uid, closed_port(), Some(MAC));
        let path = wake_path(id);
        let (a, b) = tokio::join!(
            call(&app, "POST", &path, Some(&cookie), None),
            call(&app, "POST", &path, Some(&cookie), None),
        );
        for (s, v) in [a, b] {
            assert_eq!(
                (s, v["state"].clone()),
                (StatusCode::OK, json!("no_answer"))
            );
        }
        assert_eq!(received(&udp, Duration::from_millis(300)).await.len(), 3);
        assert_eq!(wake_entries_after(&app, 1).await.len(), 1);
    }

    #[tokio::test]
    async fn a_wake_waits_without_holding_up_an_import() {
        let (udp, port) = packet_sink().await;
        let app = test_app_waking(quick(port, Duration::from_secs(3)));
        let (uid, cookie) = signed_in(&app, "jdoe");
        let id = waking_server(&app, uid, closed_port(), Some(MAC));
        let waking = {
            let app = Arc::clone(&app);
            tokio::spawn(
                async move { call(&app, "POST", &wake_path(id), Some(&cookie), None).await },
            )
        };
        // The first packet is out: the wake has passed its checks and is waiting.
        let mut buf = [0u8; 512];
        udp.recv(&mut buf).await.unwrap();
        let import = tokio::time::timeout(Duration::from_secs(1), app.gate.write())
            .await
            .expect("an import waited on a wake");
        tokio::time::timeout(Duration::from_secs(5), async {
            while app.wakes.places_and_flights() != (crate::wake::MAX_WAKE_FLIGHTS, 0) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the completed network wake retained its flight place");
        assert!(
            !waking.is_finished(),
            "the response preceded its Activity record"
        );
        drop(import);
        let response = tokio::time::timeout(Duration::from_secs(2), waking)
            .await
            .expect("the Activity record did not finish after the import")
            .unwrap();
        assert_eq!(response.1["state"], "no_answer");
        assert_eq!(wake_entries_after(&app, 1).await.len(), 1);
    }
}
