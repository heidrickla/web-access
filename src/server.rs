//! The accept loop, shared by the console and Windows service entry points, and the background
//! account checks.

use crate::app::App;
use crate::config::Config;
use crate::monitor::{Holders, Lease, Monitor, Watched};
use crate::pace::{Acks, EnableAcks, Ledger, Pace, Paced, Pacing, Watch};
use crate::socket::{self, FixedPermit, FixedSocketBudget, Slot, Socket, SOCKET_SEND_BUFFER_BYTES};
use crate::store::now;
use crate::web::{Peer, SignedIn};

use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, error, info, warn};

pub(crate) struct SlotAuthority {
    _private: (),
}

#[derive(Clone, Copy)]
pub(crate) struct ServingFixedAuthority {
    _private: (),
}
#[derive(Clone, Copy)]
pub(crate) struct StartupFixedAuthority {
    _private: (),
}
fn serving_fixed() -> ServingFixedAuthority {
    ServingFixedAuthority { _private: () }
}
fn startup_fixed() -> StartupFixedAuthority {
    StartupFixedAuthority { _private: () }
}

/// Serve until `shutdown` resolves, on a runtime of its own. The serving lock is taken before the
/// runtime is built and released after normal runtime shutdown; that shutdown waits for blocking
/// work still running, an import's swap among it, so that work is covered too. A startup deadline
/// failure may leave its one blocked acknowledgement worker, so that failure shuts the runtime
/// down without waiting for the worker. `ready` is called
/// once the listener is bound, so a service reports running only when it is.
pub fn serve_blocking(
    config_path: &str,
    fixed: &FixedSocketBudget,
    shutdown: impl Future<Output = ()>,
    ready: impl FnOnce(),
) -> Result<(), Box<dyn std::error::Error>> {
    info!(
        version = env!("CARGO_PKG_VERSION"),
        build = option_env!("WEB_ACCESS_BUILD").unwrap_or("unrecorded"),
        "web-access proxy starting"
    );
    // Read once: the directory locked is the directory served, whatever happens to the file.
    let cfg = Config::load(config_path)?;
    for key in &cfg.unknown {
        warn!(%key, path = %config_path, "config key is not one the proxy reads; check its spelling");
    }
    let lock = ServingLock::acquire(&cfg)?;
    let startup_worker = startup_worker();
    let runtime = tokio::runtime::Runtime::new()?;
    let outcome = runtime.block_on(async {
        install_crypto_provider()?;
        run(
            config_path,
            cfg,
            &lock,
            fixed,
            &startup_worker,
            shutdown,
            ready,
        )
        .await
    });
    shut_down_after(runtime, &outcome, &startup_worker);
    drop(lock);
    outcome
}

fn shut_down_after<T, E>(
    runtime: tokio::runtime::Runtime,
    outcome: &Result<T, E>,
    startup_worker: &Semaphore,
) {
    if outcome.is_err() && startup_worker.available_permits() == 0 {
        // The acknowledgement check precedes all serving work. Its deadline can leave one
        // synchronous setup or figure read running; waiting for it here would undo that deadline.
        runtime.shutdown_timeout(Duration::ZERO);
    } else {
        // A serving runtime must finish blocking work before the serving lock is released.
        drop(runtime);
    }
}

/// Proof that this process is the one serving a data directory.
pub struct ServingLock {
    _file: std::fs::File,
    data_dir: std::path::PathBuf,
}

impl ServingLock {
    pub fn acquire(cfg: &Config) -> Result<Self, Box<dyn std::error::Error>> {
        let data_dir = cfg.data_dir();
        Ok(Self {
            _file: serving_lock(&data_dir)?,
            data_dir,
        })
    }
}

/// Serve `cfg`, which must be the configuration `serving` was taken for.
async fn run(
    config_path: &str,
    cfg: Config,
    serving: &ServingLock,
    fixed: &FixedSocketBudget,
    startup_worker: &Arc<Semaphore>,
    shutdown: impl Future<Output = ()>,
    ready: impl FnOnce(),
) -> Result<(), Box<dyn std::error::Error>> {
    if cfg.data_dir() != serving.data_dir {
        return Err(format!(
            "the serving lock is for {}, not {}",
            serving.data_dir.display(),
            cfg.data_dir().display()
        )
        .into());
    }
    check_descriptors(cfg.max_connections)?;
    check_acks(fixed, startup_worker, Acks::enable_socket).await?;
    let listen = cfg.listen.clone();
    let certificate = cfg
        .https
        .as_ref()
        .map(crate::https::Certificate::open)
        .transpose()?;
    let acceptor = certificate
        .as_ref()
        .map(|c| TlsAcceptor::from(Arc::new(crate::https::server_config(Arc::clone(c)))));
    if let Some(c) = certificate {
        tokio::spawn(crate::https::watch(c));
    }
    let app = Arc::new(App::for_serving(cfg)?);
    plain_http(&app)?;
    let counts = app.store.counts()?;
    info!(
        users = counts.users,
        servers = counts.servers,
        database = %app.store.path().display(),
        credential_store = if app.vault.is_unlocked() { "unlocked" } else { "LOCKED" },
        "loaded {config_path}"
    );

    tokio::spawn(session_checks(Arc::clone(&app)));
    tokio::spawn(directory_checks(Arc::clone(&app), fixed.clone()));
    tokio::spawn(audit_retention(Arc::clone(&app)));
    if let Some(scan) = app.scan.clone() {
        tokio::spawn(scan_checks(Arc::clone(&app), scan));
    }

    let limits = Limits::new(app.cfg.max_connections);
    let router = crate::web::router(Arc::clone(&app));
    let listener = socket::listen(FixedPermit::acquire(fixed, serving_fixed())?, &listen)
        .await
        .map_err(|e| format!("listening on {listen}: {e}"))?;
    info!(%listen, https = acceptor.is_some(), max_connections = limits.max_connections, "listening");
    ready();
    accept_loop(listener, fixed.clone(), acceptor, router, limits, shutdown).await;
    Ok(())
}

/// Plain HTTP carries passwords in the clear, so the config has to ask for it.
fn plain_http(app: &App) -> Result<(), Box<dyn std::error::Error>> {
    if app.cfg.https.is_some() {
        return Ok(());
    }
    if app.cfg.allow_plain_http {
        info!("serving plain HTTP, as allow_plain_http asks");
        return Ok(());
    }
    if app.plain_http_is_asked_for()? {
        return Err("no [https] section, so passwords would cross the network unencrypted: run web-access-proxy setup, or set allow_plain_http = true if another web server in front of the proxy does HTTPS".into());
    }
    warn!("no [https] section: the listener serves PLAIN HTTP and passwords cross the network unencrypted. Run web-access-proxy setup to add a certificate, or set allow_plain_http = true if another web server in front of the proxy does HTTPS");
    Ok(())
}

/// One serving process per data directory. A second is refused before it touches the database, so
/// it cannot mistake the first one's export in progress for one that never finished.
fn serving_lock(data_dir: &std::path::Path) -> Result<std::fs::File, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join("serving.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(format!(
            "another web-access proxy is already serving {}",
            data_dir.display()
        )
        .into()),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// A client that has not finished its TLS handshake by now is dropped.
pub const TLS_HANDSHAKE: Duration = Duration::from_secs(10);

/// A request head must arrive whole within this, or the connection is closed. Hyper starts the
/// timer when it begins reading a head, which on a kept-alive connection is as soon as the previous
/// response is written, so it is also the longest a connection waits idle between requests.
pub const HEAD_DEADLINE: Duration = Duration::from_secs(10);

/// The longest a connection is served without a live sign-in: a handshake, a head, one request's
/// own deadline and one write window, 150 s, from accept. A request that shows a sign-in lifts it;
/// a request that does not, after one that did, starts it again. Progress does not renew it, and at
/// its end the connection is aborted, whatever it still has to send.
pub const ANONYMOUS_LEASE: Duration = Duration::from_secs(
    TLS_HANDSHAKE.as_secs()
        + HEAD_DEADLINE.as_secs()
        + crate::web::REQUEST_DEADLINE.as_secs()
        + crate::pace::WRITE_WINDOW.as_secs(),
);

#[derive(Debug, Clone)]
pub struct Limits {
    /// Connections served at once, each from accept until its monitor has seen the socket closed
    /// with nothing queued, or has aborted it, an established WebSocket session included. A
    /// connection over the limit is closed on accept.
    pub max_connections: usize,
    pub tls_handshake: Duration,
    /// `HEAD_DEADLINE`.
    pub head: Duration,
    /// `ANONYMOUS_LEASE`.
    pub anonymous_lease: Duration,
    /// The write floor and the close's deadline, `Pace::STANDARD`.
    pub pace: Pace,
    /// `SOCKET_SEND_BUFFER_BYTES`.
    pub send_buffer: usize,
    /// Counters a test reads; none in service.
    pub watch: Option<Arc<Watch>>,
    /// What turns each accepted connection's count of acknowledged bytes on, `Acks::enable`; a
    /// test may refuse.
    pub enable_acks: EnableAcks,
}

impl Limits {
    /// The service's limits, with `max_connections` from the config.
    pub fn new(max_connections: usize) -> Self {
        Self {
            max_connections,
            tls_handshake: TLS_HANDSHAKE,
            head: HEAD_DEADLINE,
            anonymous_lease: ANONYMOUS_LEASE,
            pace: Pace::STANDARD,
            send_buffer: SOCKET_SEND_BUFFER_BYTES,
            watch: None,
            enable_acks: Acks::enable_socket,
        }
    }
}

/// How long the accept loop waits after a fixed-budget refusal or accept error.
pub const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

pub async fn accept_loop(
    listener: impl socket::AcceptListener,
    fixed: FixedSocketBudget,
    acceptor: Option<TlsAcceptor>,
    router: Router,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) {
    let permits = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
    if let Some(w) = &limits.watch {
        w.set_slots(Arc::clone(&permits), limits.max_connections);
    }
    let failures = Arc::new(crate::https::HandshakeLog::default());
    // A flood of connections over the limit, of accept errors, or of connections whose count of
    // acknowledged bytes is refused, is one line a minute each.
    let over_limit = crate::https::HandshakeLog::default();
    let accept_errors = crate::https::HandshakeLog::default();
    let uncounted = crate::https::HandshakeLog::default();
    let mut fixed_refused = false;
    tokio::pin!(shutdown);
    loop {
        let transient = match FixedPermit::acquire(&fixed, serving_fixed()) {
            Ok(permit) => {
                fixed_refused = false;
                permit
            }
            Err(error) => {
                if !fixed_refused {
                    error!(%error, "accept socket has no fixed socket allowance; waiting to retry");
                    fixed_refused = true;
                }
                tokio::select! {
                    _ = &mut shutdown => {
                        info!("shutdown requested; no longer accepting connections");
                        return;
                    }
                    _ = tokio::time::sleep(ACCEPT_ERROR_PAUSE) => continue,
                }
            }
        };
        tokio::select! {
            _ = &mut shutdown => {
                info!("shutdown requested; no longer accepting connections");
                return;
            }
            accepted = listener.accept(transient) => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        if let Some(skipped) = accept_errors.admit(std::time::Instant::now()) {
                            error!(error = %e, earlier_unlogged = skipped, "accept failed");
                        }
                        // Out of file descriptors, accept fails at once until one is freed:
                        // without a pause the loop would spin.
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                        continue;
                    }
                };
                // Admission before any work is spawned: unauthenticated clients cannot hold more
                // than the limit, whatever they send or fail to send.
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    if let Some(skipped) = over_limit.admit(std::time::Instant::now()) {
                        warn!(%peer, earlier_unlogged = skipped, "connection limit reached; closing");
                    }
                    drop(stream);
                    continue;
                };
                let slot = Slot::new(permit, SlotAuthority { _private: () });
                let stream = match stream.admit(slot.clone()) {
                    Ok(stream) => stream,
                    Err(error) => {
                        error!(%peer, %error, "could not admit the connection");
                        continue;
                    }
                };
                if let Err(e) = stream.tune(limits.send_buffer) {
                    if let Some(skipped) = uncounted.admit(std::time::Instant::now()) {
                        error!(%peer, error = %e, earlier_unlogged = skipped,
                            "could not limit the send buffer; closing the connection");
                    }
                    continue;
                }
                // The client's acknowledged bytes are counted from before the first byte is
                // written, exactly, or the connection is not served: no floor runs on a figure
                // that can run ahead of the client.
                let acks = match (limits.enable_acks)(&stream) {
                    Ok(acks) => acks,
                    Err(e) => {
                        if let Some(skipped) = uncounted.admit(std::time::Instant::now()) {
                            error!(
                                %peer,
                                error = %e,
                                earlier_unlogged = skipped,
                                "acknowledged bytes cannot be counted on this connection; closing it"
                            );
                        }
                        drop(stream);
                        continue;
                    }
                };
                let (monitor, watched) = match Monitor::new(
                    &stream,
                    acks,
                    Some(tokio::time::Instant::now() + limits.anonymous_lease),
                    limits.pace,
                    limits.watch.clone(),
                    peer,
                ) {
                    Ok(m) => m,
                    Err(e) => {
                        warn!(%peer, error = %e, "could not watch the connection; closing it");
                        continue;
                    }
                };
                let Watched {
                    lease,
                    holders,
                    ledger,
                    hold,
                } = watched;
                let stream = Paced::monitored(
                    stream,
                    limits.pace,
                    limits.watch.clone(),
                    Arc::clone(&ledger),
                    hold,
                );
                let accepted = Accepted {
                    slot,
                    peer,
                    router: router.clone(),
                    limits: limits.clone(),
                    lease,
                    holders: holders.clone(),
                    ledger,
                };
                let acceptor = acceptor.clone();
                let failures = Arc::clone(&failures);
                let task = tokio::spawn(async move {
                    connection(stream, acceptor, accepted, &failures).await;
                });
                holders.add(task.abort_handle());
                tokio::spawn(monitor.run());
            }
        }
    }
}

/// The socket options every accepted connection gets: no-delay and keepalive as both relay legs
/// have, and a send buffer the kernel reports as `send_buffer` bytes, or less where Linux's
/// `net.core.wmem_max` caps it.
#[cfg(test)]
pub fn tune_accepted(stream: &tokio::net::TcpStream, send_buffer: usize) -> std::io::Result<()> {
    socket::limit_send_buffer(&socket2::SockRef::from(stream), send_buffer)?;
    socket::tune_tcp(stream);
    Ok(())
}

/// One accepted connection's place, router, limits, lease, the tasks holding its stream and its
/// stream's ledger, all shared with its monitor.
struct Accepted {
    slot: Slot,
    peer: SocketAddr,
    router: Router,
    limits: Limits,
    /// When the monitor closes the connection, whatever it is doing; none while lifted.
    lease: Arc<Lease>,
    holders: Holders,
    ledger: Arc<Ledger>,
}

/// The transport, then HTTP, on the monitored stream: below TLS, so every byte hyper, rustls and an
/// upgraded relay write passes it; above TLS the close keeps its deadline.
async fn connection(
    stream: Paced<Socket>,
    acceptor: Option<TlsAcceptor>,
    accepted: Accepted,
    failures: &crate::https::HandshakeLog,
) {
    let peer = accepted.peer;
    let pace = accepted.limits.pace;
    match acceptor {
        Some(acceptor) => {
            let handshake = accepted.limits.tls_handshake;
            match tokio::time::timeout(handshake, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => {
                    let ledger = Arc::clone(&accepted.ledger);
                    serve(Paced::closing(tls, pace, ledger), accepted).await;
                }
                // A browser that does not trust the certificate fails here, so this is worth
                // seeing, but a scanner can produce a stream of them.
                Ok(Err(e)) => match failures.admit(std::time::Instant::now()) {
                    Some(skipped) => {
                        info!(%peer, error = %e, earlier_unlogged = skipped, "TLS handshake failed");
                    }
                    None => debug!(%peer, error = %e, "TLS handshake failed"),
                },
                Err(_) => debug!(%peer, "TLS handshake timed out"),
            }
        }
        None => serve(stream, accepted).await,
    }
}

/// The most hyper reads into on one connection before it refuses a request's head, 64 KiB; a body is
/// read through the same buffer a piece at a time. The buffer grows by doubling and a read fills
/// what it has room for, so it holds at most twice this, 128 KiB. Hyper's own default is 408 KiB,
/// so 816 KiB, `max_connections` times over.
pub const CONNECTION_BUFFER_BYTES: usize = 64 * 1024;

/// HTTP/1.1 on one connection, with upgrades so the WebSocket can take it over. The lease follows
/// the latest request: lifted by one that shows a live sign-in, started again from one that does
/// not; the monitor closes the connection when it ends.
async fn serve<S>(stream: S, accepted: Accepted)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Accepted {
        slot,
        peer,
        router,
        limits,
        lease,
        holders,
        ledger: _,
    } = accepted;
    let marker = SignedIn::new(lease);
    let anonymous_lease = limits.anonymous_lease;
    let pacing = Pacing {
        pace: limits.pace,
        watch: limits.watch.clone(),
    };
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        // A lifted lease starts again from this request, unless it shows a sign-in.
        marker.request_began(anonymous_lease);
        req.extensions_mut().insert(Peer(peer));
        req.extensions_mut().insert(marker.clone());
        req.extensions_mut().insert(pacing.clone());
        req.extensions_mut().insert(holders.clone());
        req.extensions_mut().insert(slot.clone());
        router.clone().oneshot(req.map(axum::body::Body::new))
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.head)
        .max_buf_size(CONNECTION_BUFFER_BYTES)
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades();
    if let Err(e) = connection.await {
        debug!(%peer, error = %e, "connection ended with an error");
    }
}

/// Bytes the start-up check writes over loopback and must read back as acknowledged.
pub const ACKS_CHECK_BYTES: usize = 100_000;

/// The deadline for the whole start-up check, including loopback setup.
pub const ACKS_CHECK_DEADLINE: Duration = Duration::from_secs(5);
/// A timed-out system call retains the serving runtime's one startup worker until it returns.
fn startup_worker() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(1))
}

/// What the start-up check names when it fails.
#[cfg(windows)]
const ACKS_NEEDED: &str = "the proxy counts each client's acknowledged bytes through the \
    connection's extended statistics (SetPerTcpConnectionEStats), which Windows allows the \
    service's account, NT AUTHORITY\\LocalService, and an elevated process, and refuses to a \
    normal user; run it as the installed service, or elevated";
#[cfg(not(windows))]
const ACKS_NEEDED: &str = "the proxy counts each client's acknowledged bytes through TCP_INFO's \
    tcpi_bytes_acked, which needs Linux 4.1 or later";

/// Before serving, the count every connection's floor runs on is shown to work on this host: it is
/// turned on with `enable` for a loopback connection the proxy makes to itself, `ACKS_CHECK_BYTES`
/// are written and read at the other end, and the count must read back exactly that within
/// `ACKS_CHECK_DEADLINE`. A refusal, or any other figure, refuses to start, naming what is needed.
async fn check_acks(
    fixed: &FixedSocketBudget,
    worker: &Arc<Semaphore>,
    enable: EnableAcks,
) -> Result<(), String> {
    check_acks_with(
        fixed,
        worker,
        enable,
        socket::StartupTcp::connect,
        Socket::figures,
        ACKS_CHECK_DEADLINE,
    )
    .await
}

async fn check_acks_with(
    fixed: &FixedSocketBudget,
    startup_worker: &Arc<Semaphore>,
    enable: EnableAcks,
    connect: impl FnOnce(FixedPermit, SocketAddr) -> std::io::Result<socket::StartupTcp>
        + Send
        + 'static,
    read_acks: fn(&Socket, &Acks) -> Option<crate::pace::Figures>,
    budget: Duration,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let failed =
        |what: String| format!("the start-up check of acknowledged bytes: {what}; {ACKS_NEEDED}");
    let local = |e: std::io::Error| failed(format!("a loopback connection: {e}"));
    let deadline = tokio::time::Instant::now() + budget;
    let deadline_error = || failed(String::from("the five-second deadline expired"));
    let permit = tokio::time::timeout_at(deadline, Arc::clone(startup_worker).acquire_owned())
        .await
        .map_err(|_| deadline_error())?
        .map_err(|_| deadline_error())?;
    if tokio::time::Instant::now() >= deadline {
        return Err(deadline_error());
    }
    let handle = tokio::runtime::Handle::current();
    let fixed = fixed.clone();
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _entered = handle.enter();
        let (server, client) = socket::startup_loopback_pair(&fixed, startup_fixed(), connect)?;
        let acks = enable(&server)?;
        Ok::<_, std::io::Error>((server, client, acks))
    });
    let (mut server, mut client, mut acks) = tokio::time::timeout_at(deadline, worker)
        .await
        .map_err(|_| deadline_error())?
        .map_err(|e| failed(format!("acknowledgement setup worker: {e}")))?
        .map_err(local)?;
    if tokio::time::Instant::now() >= deadline {
        return Err(deadline_error());
    }
    let mut got = vec![0u8; ACKS_CHECK_BYTES];
    tokio::time::timeout_at(deadline, async {
        tokio::try_join!(
            server.write_all(&[7u8; ACKS_CHECK_BYTES]),
            client.read_exact(&mut got),
        )
    })
    .await
    .map_err(|_| deadline_error())?
    .map_err(local)?;
    if tokio::time::Instant::now() >= deadline {
        return Err(deadline_error());
    }
    let _client = client;
    let want = ACKS_CHECK_BYTES as u64;
    loop {
        let permit = tokio::time::timeout_at(deadline, Arc::clone(startup_worker).acquire_owned())
            .await
            .map_err(|_| deadline_error())?
            .map_err(|_| deadline_error())?;
        if tokio::time::Instant::now() >= deadline {
            return Err(deadline_error());
        }
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let read = read_acks(&server, &acks).map(|f| f.acknowledged);
            (server, acks, read)
        });
        let (returned, returned_acks, read) = tokio::time::timeout_at(deadline, worker)
            .await
            .map_err(|_| deadline_error())?
            .map_err(|e| failed(format!("acknowledgement readback worker: {e}")))?;
        server = returned;
        acks = returned_acks;
        if tokio::time::Instant::now() >= deadline {
            return Err(deadline_error());
        }
        match read {
            Some(n) if n == want => return Ok(()),
            Some(n) if n > want => {
                return Err(failed(format!(
                    "it read {n} acknowledged after {want} were sent"
                )))
            }
            _ => {
                let next = tokio::time::Instant::now() + Duration::from_millis(10);
                tokio::time::sleep_until(next.min(deadline)).await;
            }
        }
    }
}

/// Fixed service overhead: the listener, one transient accepted socket, the startup check's
/// loopback pair and listener, one periodic account-check socket, database, logs and runtime.
#[cfg_attr(not(unix), allow(dead_code))]
pub const FIXED_DESCRIPTORS: u64 = 64;

/// Application-owned descriptors: four per connection, two per bounded wake flight, and fixed
/// overhead. Each connection has a stream, a monitor duplicate and at most one outbound socket.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn descriptors_needed(max_connections: usize) -> u64 {
    (socket::SLOT_SOCKETS as u64 + 1) * max_connections as u64
        + FIXED_DESCRIPTORS
        + socket::FLIGHT_SOCKETS as u64 * crate::wake::MAX_WAKE_FLIGHTS as u64
}

/// The process's descriptor limit is raised to its hard limit, and serving is refused, naming
/// `max_connections`, when even that cannot cover what the setting needs.
#[cfg(unix)]
pub fn check_descriptors(max_connections: usize) -> Result<(), String> {
    let need = descriptors_needed(max_connections);
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the limits into the struct it is given and nothing else.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(format!(
            "reading the file descriptor limit: {}",
            std::io::Error::last_os_error()
        ));
    }
    if limit.rlim_cur < need && limit.rlim_cur < limit.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: limit.rlim_max,
            rlim_max: limit.rlim_max,
        };
        // SAFETY: setrlimit reads the struct it is given; raising the soft limit to the hard one
        // needs no privilege.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            info!(
                from = limit.rlim_cur,
                to = raised.rlim_cur,
                "file descriptor limit raised to its hard limit"
            );
            limit = raised;
        }
    }
    let have = limit.rlim_cur;
    if have < need {
        return Err(format!(
            "max_connections = {max_connections} needs {need} file descriptors (four for each \
             connection: its stream, its monitor's handle, an outbound connection and one to \
             spare; {FIXED_DESCRIPTORS} for fixed overhead and two for each of {} wake flights), but this process may open \
             {have} (RLIMIT_NOFILE, hard limit {}); raise the limit, for example LimitNOFILE= in \
             the service unit, or lower max_connections",
            crate::wake::MAX_WAKE_FLIGHTS,
            limit.rlim_max
        ));
    }
    Ok(())
}

/// Windows has no per-process limit on sockets: they are bounded by memory and ports.
#[cfg(not(unix))]
pub fn check_descriptors(_max_connections: usize) -> Result<(), String> {
    Ok(())
}

/// How often connections are checked against the sign-in they were opened under.
pub const SESSION_CHECK: Duration = Duration::from_secs(30);

/// Expired sessions go and connections whose sign-in has ended are closed, every 30 seconds. Its
/// own task, so a slow directory never delays it.
async fn session_checks(app: Arc<App>) {
    let mut tick = tokio::time::interval(SESSION_CHECK);
    loop {
        tick.tick().await;
        // Shared hold: no pass straddles an import.
        let _shared = app.gate.read().await;
        if let Err(e) = app.store.sessions_purge(now()) {
            warn!(error = %e, "session purge failed");
        }
        let orphans = end_orphaned_connections(&app);
        if orphans > 0 {
            info!(
                ended = orphans,
                "connections ended because their sign-in ended"
            );
        }
        let expired = crate::migrate::sweep_pending(&app, std::time::Instant::now());
        if expired > 0 {
            info!(expired, "uploaded imports never confirmed were dropped");
        }
    }
}

/// The scanner is shown the EICAR test file and a harmless one at start and every
/// `check_every_mins`. Files are refused while the last check failed or is stale.
async fn scan_checks(app: Arc<App>, scan: Arc<crate::scan::ScanService>) {
    let mut tick = tokio::time::interval(scan.check_every);
    loop {
        tick.tick().await;
        let was = scan.health();
        let h = scan.check().await;
        if h.ok && (was.checked_at.is_none() || !was.ok) {
            info!(scanner = %h.scanner, "file scanner check passed; files are scanned");
        } else if h.ok {
            debug!(scanner = %h.scanner, "file scanner check passed");
        } else {
            warn!(scanner = %h.scanner, detail = %h.detail, "file scanner check failed; files are refused");
        }
        if let Some((action, detail)) = crate::scan::transition(&was, &h) {
            app.store.audit("system", action, &detail);
        }
    }
}

const AUDIT_PRUNE_EVERY: Duration = Duration::from_secs(60 * 60);
const AUDIT_PRUNE_BATCH: i64 = 1000;

/// Activity log entries older than `audit_days` go, hourly, from the first tick at start.
async fn audit_retention(app: Arc<App>) {
    let mut tick = tokio::time::interval(AUDIT_PRUNE_EVERY);
    loop {
        tick.tick().await;
        let removed = prune_audit(&app).await;
        if removed > 0 {
            info!(
                removed,
                days = app.cfg.audit_days,
                "activity log entries past retention removed"
            );
        }
    }
}

/// One retention pass, a batch at a time with the gate held only per batch.
async fn prune_audit(app: &App) -> usize {
    let before = now() - i64::from(app.cfg.audit_days) * 86_400;
    let mut removed = 0;
    loop {
        let n = {
            let _shared = app.gate.read().await;
            match app.store.audit_prune(before, AUDIT_PRUNE_BATCH) {
                Ok(n) => n,
                Err(e) => {
                    warn!(error = %e, "activity log pruning failed");
                    return removed;
                }
            }
        };
        removed += n;
        if n < AUDIT_PRUNE_BATCH as usize {
            return removed;
        }
        tokio::task::yield_now().await;
    }
}

/// Accounts the directory no longer allows lose their sessions and connections.
async fn directory_checks(app: Arc<App>, fixed: FixedSocketBudget) {
    let every = Duration::from_secs(
        app.cfg
            .directory
            .as_ref()
            .map_or(600, |d| d.check_interval_secs)
            .max(30),
    );
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        let outcome = revocation_pass(&app, &fixed)
            .await
            .map_err(|e| e.to_string());
        match &outcome {
            Ok(None) => {}
            Ok(Some(pass)) => {
                if pass.revoked > 0 {
                    info!(revoked = pass.revoked, "revocation pass ended sessions");
                }
                if !pass.unread.is_empty() {
                    warn!(accounts = ?pass.unread, "these accounts could not be looked up and were not checked");
                }
            }
            Err(e) => warn!(error = %e, "revocation pass could not run; nothing was revoked"),
        }
        if let Some((action, detail)) = record_revocation(&app, &outcome, now()) {
            app.store.audit("system", action, &detail);
        }
    }
}

/// What one revocation pass did.
#[derive(Debug, Default)]
pub struct Pass {
    pub checked: usize,
    pub revoked: usize,
    /// Accounts whose lookup failed: not checked, not revoked.
    pub unread: Vec<String>,
}

/// Keep the health the Migration tab shows. Returns the activity-log entry for a change between
/// working and failing, so the log records each once rather than every pass.
fn record_revocation(
    app: &App,
    outcome: &Result<Option<Pass>, String>,
    at: i64,
) -> Option<(&'static str, String)> {
    let mut health = app.revocation.lock().unwrap_or_else(|p| p.into_inner());
    let was_failing = health.error.is_some();
    let pass = match outcome {
        Ok(None) => return None,
        Ok(Some(pass)) => pass,
        Err(e) => {
            health.last_run = Some(at);
            health.error = Some(e.clone());
            return (!was_failing).then(|| ("revocation.failing", e.clone()));
        }
    };
    health.last_run = Some(at);
    health.checked = pass.checked;
    health.unread.clone_from(&pass.unread);
    // Bound, then every lookup failed: nothing was checked, so the checks are not working.
    if pass.checked == 0 && !pass.unread.is_empty() {
        let e = format!(
            "none of the {} signed-in account(s) could be looked up",
            pass.unread.len()
        );
        health.error = Some(e.clone());
        return (!was_failing).then_some(("revocation.failing", e));
    }
    health.last_ok = Some(at);
    health.error = None;
    was_failing.then(|| ("revocation.restored", String::new()))
}

/// A connection lives only as long as the sign-in it was opened under: expired, signed out,
/// revoked, reset or deleted, the connection closes. A store error ends nothing.
pub fn end_orphaned_connections(app: &App) -> usize {
    let at = now();
    let stale: Vec<u64> = app
        .live
        .connections()
        .into_iter()
        .filter(
            |(_, user_id, hash)| match app.store.session_user(hash, at) {
                Ok(Some(u)) => u.id != *user_id,
                Ok(None) => true,
                Err(_) => false,
            },
        )
        .map(|(id, _, _)| id)
        .collect();
    app.live.end_ids(&stale)
}

/// Directory users to re-check: everyone holding a sign-in session, and everyone with a connection.
fn users_to_check(app: &App) -> Result<Vec<crate::store::User>, Box<dyn std::error::Error>> {
    let mut users = app.store.directory_users_with_sessions(now())?;
    let mut seen: std::collections::HashSet<i64> = users.iter().map(|u| u.id).collect();
    for id in app.live.user_ids() {
        if seen.insert(id) {
            if let Some(u) = app.store.user_by_id(id)?.filter(|u| !u.local) {
                users.push(u);
            }
        }
    }
    Ok(users)
}

fn revocation_reason(
    user: &crate::store::User,
    account: Option<&crate::directory::Account>,
) -> Option<&'static str> {
    match account {
        None => Some("the account no longer exists"),
        Some(a) if a.disabled => Some("the account is disabled"),
        Some(a) if a.expired => Some("the account has expired"),
        Some(a) if user.sid.as_deref().is_some_and(|s| s != a.sid) => {
            Some("the account's SID changed")
        }
        _ => None,
    }
}

/// Check those users against the directory. A directory that cannot be reached revokes nothing.
/// Who to check is read under a short hold and the directory is asked without the gate. What it
/// said is applied under a hold, only to the database it was asked about, and to each user as they
/// are by then.
/// None when no checks are configured: no directory, service account or readable password.
async fn revocation_pass(
    app: &App,
    fixed: &FixedSocketBudget,
) -> Result<Option<Pass>, Box<dyn std::error::Error>> {
    let Some(directory) = app.lookup_directory() else {
        return Ok(None);
    };
    let (generation, password, users) = {
        let _shared = app.gate.read().await;
        let Some(password) = app.directory_password()? else {
            return Ok(None);
        };
        (app.generation(), password, users_to_check(app)?)
    };
    if users.is_empty() {
        return Ok(Some(Pass::default()));
    }
    // By SID where the row has one, so an account renamed in the directory is still found.
    let names: Vec<(String, Option<String>)> = users
        .iter()
        .map(|u| {
            let sid = u.sid.clone().filter(|s| s.starts_with("S-"));
            (u.username.clone(), sid)
        })
        .collect();
    let found = directory.lookup_each(fixed, &password, &names).await?;
    apply_lookups(app, generation, &users, found)
        .await
        .map(Some)
}

/// Revoke by what the directory said, under a hold, only in the database it was asked about. An
/// account whose lookup failed is left alone.
async fn apply_lookups(
    app: &App,
    generation: u64,
    users: &[crate::store::User],
    found: Vec<(
        String,
        crate::directory::Result<Option<crate::directory::Account>>,
    )>,
) -> Result<Pass, Box<dyn std::error::Error>> {
    let _shared = app.gate.read().await;
    if app.generation() != generation {
        info!("an import replaced the database during the revocation pass; its results were discarded");
        return Ok(Pass::default());
    }
    let mut pass = Pass::default();
    for (checked, (name, looked_up)) in users.iter().zip(found) {
        let account = match looked_up {
            Ok(account) => account,
            Err(e) => {
                tracing::debug!(%name, error = %e, "account lookup failed");
                pass.unread.push(name);
                continue;
            }
        };
        pass.checked += 1;
        let Some(user) = app
            .store
            .user_by_id(checked.id)?
            .filter(|u| !u.local && u.username == checked.username)
        else {
            continue;
        };
        if let Some(reason) = revocation_reason(&user, account.as_ref()) {
            app.store.sessions_delete_user(user.id)?;
            let ended = app.live.end_user(user.id);
            app.store.audit(
                "system",
                "revoked",
                &format!("{}: {reason}; {ended} live session(s) ended", user.username),
            );
            pass.revoked += 1;
        }
    }
    Ok(pass)
}

/// Installed before any TLS config is built. A provider already installed is kept.
pub fn install_crypto_provider() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::CryptoProvider::install_default((*crate::tls::provider()).clone());
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        return Err("could not install the rustls crypto provider".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::tests::{signed_in, test_app};
    use rustls_pki_types::pem::PemObject;

    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(any(target_os = "linux", windows))]
    use tokio::sync::{Mutex, MutexGuard};

    fn hash_of(cookie: &str) -> Vec<u8> {
        crate::auth::token_hash(cookie.split_once('=').unwrap().1)
    }

    /// The start-up check passes on this host: the count turned on for a loopback connection
    /// reads back exactly the bytes written.
    #[tokio::test]
    async fn the_start_check_reads_back_what_was_written() {
        let checked = check_acks(
            &FixedSocketBudget::for_test(),
            &startup_worker(),
            Acks::enable_socket,
        )
        .await;
        println!("{checked:?}; {}", crate::pace::ack_source());
        checked.unwrap();
    }

    /// A host that refuses the count does not start, and says what it needs.
    #[tokio::test]
    async fn the_start_check_refuses_a_host_that_refuses_the_count() {
        let refused = check_acks(
            &FixedSocketBudget::for_test(),
            &startup_worker(),
            Acks::refuse,
        )
        .await
        .unwrap_err();
        println!("{refused}");
        assert!(refused.contains("refused by the test"), "{refused}");
        #[cfg(windows)]
        assert!(refused.contains("NT AUTHORITY\\LocalService"), "{refused}");
    }

    #[tokio::test]
    async fn the_start_check_returns_the_loopback_connect_error_at_once() {
        let before = std::time::Instant::now();
        let error = tokio::time::timeout(
            ACKS_CHECK_DEADLINE,
            check_acks_with(
                &FixedSocketBudget::for_test(),
                &startup_worker(),
                Acks::enable_socket,
                |_, _| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "test connect refused",
                    ))
                },
                Socket::figures,
                ACKS_CHECK_DEADLINE,
            ),
        )
        .await
        .expect("the check waited for an accept after connect failed")
        .unwrap_err();
        assert!(error.contains("test connect refused"), "{error}");
        assert!(before.elapsed() < Duration::from_secs(1));
    }

    #[cfg(any(target_os = "linux", windows))]
    const STARTUP_TEST_BUDGET: Duration = Duration::from_secs(1);

    #[cfg(any(target_os = "linux", windows))]
    fn pause_startup_worker(gate: &Mutex<()>, entered: &std::sync::atomic::AtomicUsize) {
        entered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        drop(gate.blocking_lock());
    }

    #[cfg(any(target_os = "linux", windows))]
    async fn expect_startup_deadline(
        check: impl Future<Output = Result<(), String>>,
        worker: &Semaphore,
        entered: &std::sync::atomic::AtomicUsize,
        release: MutexGuard<'_, ()>,
    ) {
        let started = std::time::Instant::now();
        let limit = Duration::from_millis(1500);
        let error = tokio::time::timeout(limit, check)
            .await
            .expect("startup did not time out while its worker was blocked")
            .unwrap_err();
        assert!(error.contains("deadline"), "{error}");
        let elapsed = started.elapsed();
        assert!(
            (STARTUP_TEST_BUDGET..limit).contains(&elapsed),
            "{elapsed:?}"
        );
        assert_eq!(entered.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(worker.available_permits(), 0);

        // The worker waits on this guard until the deadline, or until the test unwinds.
        drop(release);
        let _worker_done = tokio::time::timeout(Duration::from_secs(3), worker.acquire())
            .await
            .expect("the delayed startup worker did not return")
            .unwrap();
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn delayed_loopback_setup_fails_at_the_startup_deadline() {
        static GATE: Mutex<()> = Mutex::const_new(());
        static CONNECTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let worker = startup_worker();
        let release = GATE.lock().await;
        expect_startup_deadline(
            check_acks_with(
                &FixedSocketBudget::for_test(),
                &worker,
                Acks::enable_socket,
                |permit, addr| {
                    pause_startup_worker(&GATE, &CONNECTS);
                    socket::StartupTcp::connect(permit, addr)
                },
                Socket::figures,
                STARTUP_TEST_BUDGET,
            ),
            &worker,
            &CONNECTS,
            release,
        )
        .await;
    }

    /// A count that reads back anything but the bytes written does not start either.
    #[tokio::test]
    async fn the_start_check_refuses_a_count_that_reads_back_wrong() {
        let wrong = check_acks(
            &FixedSocketBudget::for_test(),
            &startup_worker(),
            Acks::enable_skewed,
        )
        .await
        .unwrap_err();
        println!("{wrong}");
        assert!(
            wrong.contains(&format!("it read {} acknowledged", ACKS_CHECK_BYTES + 1)),
            "{wrong}"
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn delayed_exact_readback_fails_at_the_startup_deadline() {
        static GATE: Mutex<()> = Mutex::const_new(());
        static READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn delayed(socket: &Socket, acks: &Acks) -> Option<crate::pace::Figures> {
            let exact = socket.figures(acks);
            assert_eq!(
                exact.as_ref().map(|f| f.acknowledged),
                Some(ACKS_CHECK_BYTES as u64)
            );
            pause_startup_worker(&GATE, &READS);
            exact
        }
        let worker = startup_worker();
        let release = GATE.lock().await;
        expect_startup_deadline(
            check_acks_with(
                &FixedSocketBudget::for_test(),
                &worker,
                Acks::enable_socket,
                socket::StartupTcp::connect,
                delayed,
                STARTUP_TEST_BUDGET,
            ),
            &worker,
            &READS,
            release,
        )
        .await;
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn delayed_synchronous_setup_fails_at_the_startup_deadline() {
        static GATE: Mutex<()> = Mutex::const_new(());
        static SETUPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn delayed(stream: &Socket) -> std::io::Result<Acks> {
            pause_startup_worker(&GATE, &SETUPS);
            Acks::enable_socket(stream)
        }
        let worker = startup_worker();
        let release = GATE.lock().await;
        expect_startup_deadline(
            check_acks_with(
                &FixedSocketBudget::for_test(),
                &worker,
                delayed,
                socket::StartupTcp::connect,
                Socket::figures,
                STARTUP_TEST_BUDGET,
            ),
            &worker,
            &SETUPS,
            release,
        )
        .await;
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn blocking_setup_obeys_the_published_five_second_deadline() {
        fn delayed(stream: &Socket) -> std::io::Result<Acks> {
            std::thread::sleep(ACKS_CHECK_DEADLINE + Duration::from_millis(400));
            Acks::enable_socket(stream)
        }
        let started = std::time::Instant::now();
        let worker = startup_worker();
        let error = check_acks(&FixedSocketBudget::for_test(), &worker, delayed)
            .await
            .unwrap_err();
        assert!(error.contains("deadline"), "{error}");
        assert!(
            started.elapsed() < ACKS_CHECK_DEADLINE + Duration::from_millis(200),
            "the synchronous setup held startup past its deadline"
        );
        let _worker_done = tokio::time::timeout(Duration::from_secs(2), worker.acquire())
            .await
            .expect("the timed-out startup worker did not return")
            .unwrap();
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn startup_failure_shuts_down_without_waiting_for_its_blocking_worker() {
        fn delayed(stream: &Socket) -> std::io::Result<Acks> {
            std::thread::sleep(ACKS_CHECK_DEADLINE + Duration::from_secs(2));
            Acks::enable_socket(stream)
        }
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let started = std::time::Instant::now();
        let worker = startup_worker();
        let outcome =
            runtime.block_on(check_acks(&FixedSocketBudget::for_test(), &worker, delayed));
        assert!(outcome.as_ref().unwrap_err().contains("deadline"));
        shut_down_after(runtime, &outcome, &worker);
        assert!(
            started.elapsed() < ACKS_CHECK_DEADLINE + Duration::from_millis(200),
            "runtime shutdown waited for the timed-out startup worker"
        );
        let release = tokio::runtime::Runtime::new().unwrap();
        let _worker_done = release.block_on(async {
            tokio::time::timeout(Duration::from_secs(3), worker.acquire())
                .await
                .expect("the timed-out worker did not finish")
                .unwrap()
        });
    }

    /// The installer runs the service as `NT AUTHORITY\LocalService`, the account Windows was
    /// measured to let enable each connection's count of acknowledged bytes; another account may
    /// be refused it, and the service would not start.
    #[test]
    fn the_installed_service_runs_as_local_service() {
        let wxs = include_str!("../installer/web-access-proxy.wxs");
        let at = wxs
            .find("<ServiceInstall ")
            .expect("the installer installs a service");
        let element = &wxs[at..at + wxs[at..].find('>').unwrap()];
        let accounts: Vec<&str> = element
            .split(" Account=\"")
            .skip(1)
            .map(|rest| &rest[..rest.find('"').unwrap()])
            .collect();
        assert_eq!(accounts, ["NT AUTHORITY\\LocalService"], "{element}");
        assert_eq!(wxs.matches("<ServiceInstall ").count(), 1);
        assert!(!element.contains("Password="), "{element}");
    }

    #[tokio::test]
    async fn an_account_that_could_not_be_looked_up_is_left_alone_and_the_rest_checked() {
        let app = test_app();
        let (_, alice) = signed_in(&app, "alice");
        let (_, bob) = signed_in(&app, "bob");
        let users = users_to_check(&app).unwrap();
        let found = users
            .iter()
            .map(|u| {
                let r = if u.username == "alice" {
                    Err(crate::directory::DirError::Protocol("timed out".into()))
                } else {
                    Ok(None)
                };
                (u.username.clone(), r)
            })
            .collect();
        let pass = apply_lookups(&app, app.generation(), &users, found)
            .await
            .unwrap();
        assert_eq!(pass.unread, vec!["alice".to_owned()]);
        assert_eq!((pass.checked, pass.revoked), (1, 1));
        assert!(app
            .store
            .session_user(&hash_of(&alice), now())
            .unwrap()
            .is_some());
        assert!(app
            .store
            .session_user(&hash_of(&bob), now())
            .unwrap()
            .is_none());
    }

    #[test]
    fn account_checks_failing_and_recovering_are_each_logged_once() {
        let app = test_app();
        let ok = || {
            Ok(Some(Pass {
                checked: 3,
                ..Pass::default()
            }))
        };
        assert_eq!(record_revocation(&app, &ok(), 10), None);
        let down: Result<Option<Pass>, String> = Err("dc unreachable".into());
        assert_eq!(
            record_revocation(&app, &down, 20),
            Some(("revocation.failing", "dc unreachable".into()))
        );
        assert_eq!(record_revocation(&app, &down, 30), None);
        {
            let h = app.revocation.lock().unwrap();
            assert_eq!((h.last_run, h.last_ok), (Some(30), Some(10)));
            assert!(h.error.is_some());
        }
        assert_eq!(
            record_revocation(&app, &ok(), 40),
            Some(("revocation.restored", String::new()))
        );
        {
            let h = app.revocation.lock().unwrap();
            assert_eq!((h.error.as_deref(), h.checked), (None, 3));
        }
        // Bound, then every lookup failed: nothing was checked, so that is a failing pass.
        let blind = Ok(Some(Pass {
            unread: vec!["jdoe".into(), "asmith".into()],
            ..Pass::default()
        }));
        let logged = record_revocation(&app, &blind, 50).expect("no failing entry");
        assert_eq!(logged.0, "revocation.failing");
        let h = app.revocation.lock().unwrap();
        assert_eq!(h.last_ok, Some(40));
        assert!(h.error.is_some());
        assert_eq!(h.unread.len(), 2);
    }

    #[tokio::test]
    async fn activity_past_retention_is_removed_and_the_rest_kept() {
        let app = test_app();
        let day = 86_400;
        let days = i64::from(app.cfg.audit_days);
        app.store.audit_many_at(now() - (days + 1) * day, 2500);
        app.store.audit_many_at(now() - (days - 1) * day, 3);
        let before = app.store.audit_list(10_000, None).unwrap().len();
        assert_eq!(prune_audit(&app).await, 2500);
        assert_eq!(
            app.store.audit_list(10_000, None).unwrap().len(),
            before - 2500
        );
        assert_eq!(prune_audit(&app).await, 0);
    }

    #[test]
    fn a_connection_whose_sign_in_ended_is_closed() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let hash = crate::auth::token_hash(cookie.split_once('=').unwrap().1);
        let (_, mut live) = app.live.register(uid, hash.clone(), 0);
        let (_, mut other) = app
            .live
            .register(uid, b"a session that never existed".to_vec(), 0);
        assert_eq!(end_orphaned_connections(&app), 1);
        assert!(other.try_recv().is_ok(), "no sign-in behind it");
        assert!(live.try_recv().is_err(), "its sign-in is live");
        app.store.session_delete(&hash).unwrap();
        assert_eq!(end_orphaned_connections(&app), 1);
        assert!(live.try_recv().is_ok(), "signed out, so closed");
    }

    #[test]
    fn users_with_a_connection_are_checked_even_without_a_sign_in_row() {
        let app = test_app();
        let uid = app.store.user_create("jdoe", None).unwrap();
        let local = app
            .store
            .local_account_set("devtest", "h", "local:1")
            .unwrap();
        let (_a, _ra) = app.live.register(uid, b"gone".to_vec(), 0);
        let (_b, _rb) = app.live.register(local, b"gone".to_vec(), 0);
        let ids: Vec<i64> = users_to_check(&app).unwrap().iter().map(|u| u.id).collect();
        assert_eq!(
            ids,
            vec![uid],
            "local accounts are never checked against the directory"
        );
    }

    async fn loopback() -> (tokio::net::TcpListener, SocketAddr) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        (l, a)
    }

    #[tokio::test]
    async fn accepting_resumes_when_a_fixed_socket_place_returns() {
        let (listener, addr) = loopback().await;
        let fixed = FixedSocketBudget::for_test();
        let held: Vec<_> = (0..socket::FIXED_SOCKET_ALLOWANCE)
            .map(|_| FixedPermit::test_acquire(&fixed).unwrap())
            .collect();
        let router = Router::new().route("/", axum::routing::get(|| async { "served" }));
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let serving = accept_loop(listener, fixed, None, router, Limits::new(1), async {
            let _ = shutdown.await;
        });
        tokio::pin!(serving);
        assert!(
            futures_util::poll!(&mut serving).is_pending(),
            "accept loop exited on refusal"
        );

        let exchange = async {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut reply = String::new();
            assert!(
                tokio::time::timeout(ACCEPT_ERROR_PAUSE * 2, client.read_to_string(&mut reply))
                    .await
                    .is_err(),
                "the loop served a client while all fixed places were held"
            );
            drop(held);
            client.read_to_string(&mut reply).await.unwrap();
            assert!(
                reply.starts_with("HTTP/1.1 200 OK") && reply.ends_with("served"),
                "{reply}"
            );
            stop.send(()).unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(serving, exchange);
        })
        .await
        .expect("accept loop did not serve again after a fixed place returned");
    }

    /// A PEM pair made for this test with openssl; it protects nothing.
    const TEST_CERT: &str = include_str!("../tests/fixtures/localhost-cert.pem");
    const TEST_KEY: &str = include_str!("../tests/fixtures/localhost-key.pem");

    fn test_acceptor() -> TlsAcceptor {
        let certs = CertificateDer::pem_slice_iter(TEST_CERT.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).unwrap();
        let cfg = crate::tls::server_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        TlsAcceptor::from(Arc::new(cfg))
    }

    /// Connect and send nothing: the server must hang up within the handshake deadline.
    #[tokio::test]
    async fn a_silent_tls_client_is_dropped_at_the_handshake_deadline() {
        let (listener, addr) = loopback().await;
        let limits = Limits {
            tls_handshake: Duration::from_millis(300),
            ..Limits::new(8)
        };
        let router = crate::web::router(test_app());
        tokio::spawn(accept_loop(
            listener,
            FixedSocketBudget::for_test(),
            Some(test_acceptor()),
            router,
            limits,
            std::future::pending(),
        ));
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "still open after the deadline: {read:?}"
        );
    }

    /// Connections over the limit are closed on accept, while those within it stay open.
    #[tokio::test]
    async fn connections_over_the_limit_are_closed_on_accept() {
        let (listener, addr) = loopback().await;
        let limits = Limits {
            tls_handshake: Duration::from_secs(30),
            ..Limits::new(2)
        };
        let router = crate::web::router(test_app());
        tokio::spawn(accept_loop(
            listener,
            FixedSocketBudget::for_test(),
            Some(test_acceptor()),
            router,
            limits,
            std::future::pending(),
        ));
        let _a = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _b = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "the third connection was not closed: {read:?}"
        );
        let mut a = _a;
        let still = tokio::time::timeout(Duration::from_millis(300), a.read(&mut buf)).await;
        assert!(still.is_err(), "a connection within the limit was closed");
    }

    /// Hyper buffers at most twice `CONNECTION_BUFFER_BYTES` on a connection: a request whose
    /// headers fit is answered, and one whose headers are past twice it is refused 431, where
    /// hyper's own default would have read 408 KiB of them.
    #[tokio::test]
    async fn a_connection_buffers_at_most_its_bytes() {
        let (listener, addr) = loopback().await;
        let limits = Limits {
            tls_handshake: Duration::from_secs(30),
            ..Limits::new(8)
        };
        let router = crate::web::router(test_app());
        tokio::spawn(accept_loop(
            listener,
            FixedSocketBudget::for_test(),
            None,
            router,
            limits,
            std::future::pending(),
        ));
        let status = |header_bytes: usize| async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            let request = format!(
                "GET /app.css HTTP/1.1\r\nHost: localhost\r\nX-Fill: {}\r\nConnection: close\r\n\r\n",
                "a".repeat(header_bytes)
            );
            // The server may answer before it has read everything sent.
            let _ = c.write_all(request.as_bytes()).await;
            let mut answer = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut answer)).await;
            String::from_utf8_lossy(&answer)
                .lines()
                .next()
                .unwrap_or("")
                .to_owned()
        };
        let fits = status(CONNECTION_BUFFER_BYTES / 2).await;
        let over = status(2 * CONNECTION_BUFFER_BYTES + 1024).await;
        println!("{} bytes of headers: {fits}", CONNECTION_BUFFER_BYTES / 2);
        println!(
            "{} bytes of headers: {over}",
            2 * CONNECTION_BUFFER_BYTES + 1024
        );
        assert!(fits.starts_with("HTTP/1.1 200"), "{fits}");
        assert!(over.starts_with("HTTP/1.1 431"), "{over}");
    }

    /// The log lines written while `body` runs on this thread, whole.
    async fn logged<F: Future<Output = ()>>(body: F) -> String {
        #[derive(Clone, Default)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        // tracing caches whether a call site is enabled once, for every thread. With one
        // dispatcher registered it asks the thread that first reaches the call site, which may be
        // another test's, with no subscriber, and the answer "never" would hide this thread's
        // lines. A second dispatcher makes it ask every registered one, this thread's included.
        let _second = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        let _default = tracing::subscriber::set_default(subscriber);
        body.await;
        let text = String::from_utf8_lossy(&lines.0.lock().unwrap()).into_owned();
        text
    }

    /// A flood of connections over the limit is one log line a minute, carrying the count of
    /// those it stands for, not a line each.
    #[tokio::test]
    async fn connections_over_the_limit_are_logged_once_a_minute() {
        let text = logged(async {
            let (listener, addr) = loopback().await;
            let limits = Limits {
                tls_handshake: Duration::from_secs(30),
                ..Limits::new(1)
            };
            let router = crate::web::router(test_app());
            tokio::spawn(accept_loop(
                listener,
                FixedSocketBudget::for_test(),
                Some(test_acceptor()),
                router,
                limits,
                std::future::pending(),
            ));
            let _held = tokio::net::TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            for _ in 0..50 {
                let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
                let mut buf = [0u8; 1];
                let _ = tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf)).await;
            }
        })
        .await;
        let lines = text.matches("connection limit reached").count();
        println!("50 connections over the limit: {lines} log lines");
        assert_eq!(lines, 1, "{text}");
    }

    /// A config file in a scratch data directory, as its path.
    fn scratch_config() -> String {
        let dir = std::env::temp_dir().join(format!(
            "web-access-test-{}",
            &crate::auth::random_token()[..12]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            format!(
                "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\nadmins = [\"boss\"]\nallow_local_accounts = true\nallow_plain_http = true\n[tls]\nverify = \"insecure\"\n",
                dir.to_string_lossy()
            ),
        )
        .unwrap();
        path.to_string_lossy().into_owned()
    }

    /// Ready is reported once the port is bound and not before: a port already taken fails the
    /// start with the address named, and never reports ready.
    #[test]
    fn ready_is_reported_only_once_the_port_is_bound() {
        let path = scratch_config();
        let ready = std::cell::Cell::new(false);
        serve_blocking(&path, &FixedSocketBudget::for_test(), async {}, || {
            ready.set(true)
        })
        .unwrap();
        assert!(ready.get(), "a bound listener was not reported ready");

        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap().to_string();
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("127.0.0.1:0", &addr);
        std::fs::write(&path, text).unwrap();
        let ready = std::cell::Cell::new(false);
        let err = serve_blocking(&path, &FixedSocketBudget::for_test(), async {}, || {
            ready.set(true)
        })
        .unwrap_err();
        assert!(!ready.get(), "a start that could not bind reported ready");
        assert!(
            err.to_string().contains(&addr),
            "the bind failure does not name {addr}: {err}"
        );
    }

    /// Plain HTTP is served only when the config asks for it. A proxy whose database is from
    /// before that setting goes on serving, so an upgrade does not take it down.
    #[test]
    fn plain_http_is_asked_for_except_by_a_proxy_from_before_the_setting() {
        let path = scratch_config();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("allow_plain_http = true\n", "")).unwrap();
        let start = || serve_blocking(&path, &FixedSocketBudget::for_test(), async {}, || {});
        // Refused at the first start, and again now that the database exists.
        for _ in 0..2 {
            let e = start().unwrap_err().to_string();
            assert!(e.contains("allow_plain_http"), "{e}");
        }
        let cfg = Config::load(&path).unwrap();
        let db = cfg.database_path();
        for name in ["web-access.db", "web-access.db-wal", "web-access.db-shm"] {
            let _ = std::fs::remove_file(db.with_file_name(name));
        }
        drop(crate::store::Store::open(&db).unwrap());
        start().expect("a proxy from before the setting stopped serving");
    }

    /// The service's start lifts a freeze an unfinished export left behind.
    #[tokio::test]
    async fn the_service_start_lifts_a_stranded_freeze() {
        let path = scratch_config();
        let app = App::new(Config::load(&path).unwrap()).unwrap();
        app.store
            .set_flag(crate::app::META_FREEZE_PENDING, true)
            .unwrap();
        app.store.set_flag(crate::app::META_FROZEN, true).unwrap();
        drop(app);
        let cfg = Config::load(&path).unwrap();
        let lock = ServingLock::acquire(&cfg).unwrap();
        run(
            &path,
            cfg,
            &lock,
            &FixedSocketBudget::for_test(),
            &startup_worker(),
            async {},
            || {},
        )
        .await
        .unwrap();
        let app = App::new(Config::load(&path).unwrap()).unwrap();
        assert!(
            !app.frozen(),
            "the service started with a stranded freeze in place"
        );
    }

    fn lock_for(path: &str) -> Result<ServingLock, Box<dyn std::error::Error>> {
        ServingLock::acquire(&Config::load(path).unwrap())
    }

    /// The directory served is the directory locked, whatever happens to the config file once the
    /// lock is taken, and a configuration the lock was not taken for is refused.
    #[tokio::test]
    async fn the_directory_served_is_the_directory_locked() {
        let path = scratch_config();
        let cfg = Config::load(&path).unwrap();
        let lock = ServingLock::acquire(&cfg).unwrap();
        // Another directory, with an export of its own in progress.
        let other = scratch_config();
        let b = App::new(Config::load(&other).unwrap()).unwrap();
        b.store
            .set_flag(crate::app::META_FREEZE_PENDING, true)
            .unwrap();
        b.store.set_flag(crate::app::META_FROZEN, true).unwrap();
        assert!(
            run(
                &other,
                Config::load(&other).unwrap(),
                &lock,
                &FixedSocketBudget::for_test(),
                &startup_worker(),
                async {},
                || {}
            )
            .await
            .is_err(),
            "a directory was served under another directory's lock"
        );
        // The config file now names the other directory.
        std::fs::copy(&other, &path).unwrap();
        run(
            &path,
            cfg,
            &lock,
            &FixedSocketBudget::for_test(),
            &startup_worker(),
            async {},
            || {},
        )
        .await
        .unwrap();
        assert!(b.frozen(), "a directory that was never locked was served");
    }

    /// A second serving process on the same data directory is refused before it changes anything:
    /// the first one's export in progress keeps its freeze.
    #[test]
    fn a_second_serving_process_changes_nothing() {
        let path = scratch_config();
        let app = App::new(Config::load(&path).unwrap()).unwrap();
        app.store
            .set_flag(crate::app::META_FREEZE_PENDING, true)
            .unwrap();
        app.store.set_flag(crate::app::META_FROZEN, true).unwrap();
        // The first process, mid-export.
        let first = lock_for(&path).unwrap();
        assert!(
            serve_blocking(&path, &FixedSocketBudget::for_test(), async {}, || {}).is_err(),
            "a second serving process started"
        );
        assert!(
            app.frozen(),
            "a second serving process lifted a freeze in progress"
        );
        assert!(app.store.flag(crate::app::META_FREEZE_PENDING).unwrap());
        drop(first);
        serve_blocking(&path, &FixedSocketBudget::for_test(), async {}, || {}).unwrap();
        assert!(
            !app.frozen(),
            "with the first process gone, the stranded freeze stayed"
        );
    }

    /// Blocking work still running when serving stops, an import's swap among it, keeps the
    /// serving lock until it is done.
    #[test]
    fn the_serving_lock_outlives_blocking_work_left_at_shutdown() {
        let path = scratch_config();
        let seen = Arc::new(std::sync::Mutex::new(None));
        let (path2, seen2) = (path.clone(), Arc::clone(&seen));
        serve_blocking(
            &path,
            &FixedSocketBudget::for_test(),
            async move {
                let (started, running) = tokio::sync::oneshot::channel();
                tokio::task::spawn_blocking(move || {
                    started.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(300));
                    *seen2.lock().unwrap() = Some(lock_for(&path2).is_err());
                });
                running.await.unwrap();
            },
            || {},
        )
        .unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            Some(true),
            "another process could start while the last one's blocking work was still running"
        );
        assert!(
            lock_for(&path).is_ok(),
            "the lock outlived the process's work"
        );
    }

    async fn closed(addr: SocketAddr, wait: Duration) -> bool {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1];
        matches!(
            tokio::time::timeout(wait, c.read(&mut buf)).await,
            Ok(Ok(0)) | Ok(Err(_))
        )
    }

    /// An upgraded WebSocket keeps its connection's place under max_connections until its session
    /// is established or it ends.
    #[tokio::test]
    async fn a_websocket_setting_up_keeps_its_place_under_the_limit() {
        let (listener, addr) = loopback().await;
        let app = test_app();
        let (_, cookie) = signed_in(&app, "jdoe");
        let limits = Limits {
            tls_handshake: Duration::from_secs(30),
            ..Limits::new(1)
        };
        let router = crate::web::router(Arc::clone(&app));
        tokio::spawn(accept_loop(
            listener,
            FixedSocketBudget::for_test(),
            None,
            router,
            limits,
            std::future::pending(),
        ));

        let mut ws = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: proxy.test\r\nOrigin: http://proxy.test\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: {cookie}\r\n\r\n"
        );
        ws.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut buf = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(2), ws.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "closed before answering the upgrade");
            head.extend_from_slice(&buf[..n]);
        }
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            closed(addr, Duration::from_secs(2)).await,
            "a pending WebSocket gave up its place"
        );

        drop(ws);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !closed(addr, Duration::from_millis(300)).await,
            "an ended WebSocket kept its place"
        );
    }
}
