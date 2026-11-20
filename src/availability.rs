//! Availability over live sockets on loopback: the write floor, the close's deadline, the head
//! deadline, the lease on anonymous connections, the socket send buffer and the descriptor check,
//! each through the real accept loop where the accept loop is what holds the resource.
//!
//! The clock starts once the proxy is seen in the state under test (a write waiting on a full
//! socket, a connection admitted), never at an earlier step, and release is shown by the slot
//! coming back and a following client being served. Short windows are injected through `Limits`;
//! `a_reader_at_twice_the_standard_floor_keeps_its_connection` runs `Pace::STANDARD` itself.

use crate::monitor::MONITOR_STEP;
use crate::pace::{Cut, Pace, Paced, Watch};
use crate::server::{accept_loop, tune_accepted, Limits};
use crate::web::tests::{signed_in, test_app};
use crate::web::Shared;
use futures_util::{SinkExt, StreamExt};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// The floor scaled down so a test takes seconds: 8 KiB a second, a close given one second.
const PACE: Pace = Pace {
    floor_bytes: 8 * 1024,
    window: Duration::from_secs(1),
    teardown: Duration::from_secs(1),
};
const HEAD: Duration = Duration::from_secs(1);
const LEASE: Duration = Duration::from_secs(3);
/// Allowance on top of each stated time for a loaded runner.
const SLACK: Duration = Duration::from_secs(3);
/// No test runs longer than this, whatever the proxy does.
const WATCHDOG: Duration = Duration::from_secs(120);
/// A slow or silent client's receive buffer, so its kernel holds little of what it is sent.
const CLIENT_RCVBUF: u32 = 4096;
/// 4,609,840 bytes, sent as it is when the request takes no gzip.
const WASM: &str = "/ironrdp_web_bg.wasm";

/// Runs a test under `WATCHDOG`, then says which count of acknowledged bytes its timings ran on.
async fn watchdog<F: std::future::Future<Output = ()>>(test: F) {
    tokio::time::timeout(WATCHDOG, test)
        .await
        .expect("the test outran its watchdog");
    println!("{}", crate::pace::ack_source());
}

/// A PEM pair made for the tests with openssl; it protects nothing.
pub(crate) fn test_acceptor() -> tokio_rustls::TlsAcceptor {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs = CertificateDer::pem_slice_iter(
        include_str!("../tests/fixtures/localhost-cert.pem").as_bytes(),
    )
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let key = PrivateKeyDer::from_pem_slice(
        include_str!("../tests/fixtures/localhost-key.pem").as_bytes(),
    )
    .unwrap();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

fn tls_connector() -> tokio_rustls::TlsConnector {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::proxy::insecure::AcceptAny))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Proxy {
    addr: SocketAddr,
    watch: Arc<Watch>,
    app: Shared,
    https: bool,
}

fn limits(max_connections: usize) -> Limits {
    Limits {
        head: HEAD,
        anonymous_lease: LEASE,
        pace: PACE,
        watch: Some(Arc::new(Watch::default())),
        ..Limits::new(max_connections)
    }
}

async fn start(https: bool, limits: Limits) -> Proxy {
    start_with(test_app(), https, limits).await
}

async fn start_with(app: Shared, https: bool, limits: Limits) -> Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let watch = limits.watch.clone().unwrap();
    let acceptor = https.then(test_acceptor);
    tokio::spawn(accept_loop(
        listener,
        acceptor,
        crate::web::router(Arc::clone(&app)),
        limits,
        std::future::pending(),
    ));
    Proxy {
        addr,
        watch,
        app,
        https,
    }
}

async fn tcp(addr: SocketAddr, rcvbuf: Option<u32>) -> std::io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    if let Some(bytes) = rcvbuf {
        socket.set_recv_buffer_size(bytes)?;
    }
    socket.connect(addr).await
}

/// A connection to the proxy, through TLS when it serves HTTPS.
async fn open(p: &Proxy, rcvbuf: Option<u32>) -> std::io::Result<Box<dyn Io>> {
    Ok(open_counted(p, rcvbuf).await?.0)
}

/// `open`, and the TCP socket's raw handle, for `received`.
async fn open_counted(p: &Proxy, rcvbuf: Option<u32>) -> std::io::Result<(Box<dyn Io>, u64)> {
    let t = tcp(p.addr, rcvbuf).await?;
    let raw = raw_handle(&t);
    if p.https {
        let name = ServerName::try_from("localhost").unwrap();
        Ok((Box::new(tls_connector().connect(name, t).await?), raw))
    } else {
        Ok((Box::new(t), raw))
    }
}

/// The floor's release for a client that has stopped taking bytes: what it acknowledged ahead,
/// at most the pace's cap, and one floor, at the floor rate, then the monitor step that sees it.
fn floor_release(pace: Pace, ahead: u64) -> Duration {
    let ahead = ahead.min(pace.credit_cap() as u64);
    let floors = (ahead + pace.floor_bytes as u64) as f64 / pace.floor_bytes as f64;
    pace.window.mul_f64(floors) + MONITOR_STEP
}

fn get(path: &str, close: bool) -> String {
    let connection = if close { "close" } else { "keep-alive" };
    format!("GET {path} HTTP/1.1\r\nHost: proxy.test\r\nConnection: {connection}\r\n\r\n")
}

/// Whether a new client gets `/theme.js` answered 200.
async fn served(p: &Proxy) -> bool {
    let attempt = async {
        let mut c = open(p, None).await?;
        c.write_all(get("/theme.js", true).as_bytes()).await?;
        let mut answer = Vec::new();
        let _ = c.read_to_end(&mut answer).await;
        Ok::<_, std::io::Error>(answer.starts_with(b"HTTP/1.1 200"))
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), attempt).await,
        Ok(Ok(true))
    )
}

/// One whole response, as status and body, from a connection that sent one request.
async fn response(c: &mut (impl AsyncRead + Unpin)) -> std::io::Result<(u16, Vec<u8>)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if c.read(&mut byte).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let status = text[9..12].parse().unwrap();
    let length = text
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    let mut body = vec![0u8; length];
    c.read_exact(&mut body).await?;
    Ok((status, body))
}

/// How long until the proxy closes `c`, reading whatever it sends; None if it is still open at
/// `limit`.
async fn closed_within(c: &mut (impl AsyncRead + Unpin), limit: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut buf = [0u8; 4096];
    let drained = tokio::time::timeout(limit, async {
        loop {
            match c.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    drained.ok().map(|()| started.elapsed())
}

/// The proxy holds the only slot for a client that stopped reading, asked at `asked` on the socket
/// `raw`, and gives it back once the client is a floor behind the floor rate, counted from its
/// request with what its kernel took carried, then serves the next client.
async fn release_after_backpressure(p: &Proxy, what: &str, asked: Instant, raw: u64) {
    assert!(
        p.watch
            .until(Duration::from_secs(20), |w| w.stalled() >= 1)
            .await,
        "{what}: the response never filled the socket"
    );
    let stalled = Instant::now();
    assert!(
        !served(p).await,
        "{what}: another client was served while the slot was held"
    );
    let took = received(raw);
    let bound = floor_release(PACE, took);
    let left = (asked + bound + SLACK).saturating_duration_since(Instant::now());
    assert!(
        p.watch.until(left, |w| w.ended() >= 1).await,
        "{what}: still held {:?} after its request, its kernel having taken {took} bytes (release {bound:?})",
        asked.elapsed()
    );
    println!(
        "{what}: released {:?} after its request, {:?} after backpressure began; its kernel took {took} bytes, so the floor's release is {bound:?}",
        asked.elapsed(),
        stalled.elapsed()
    );
    assert_eq!(
        p.watch.cut(),
        1,
        "{what}: the release was not the floor's cut"
    );
    assert_eq!(
        p.watch.slots(),
        Some((1, 1)),
        "{what}: the slot was not given back"
    );
    assert!(served(p).await, "{what}: the next client was not served");
}

async fn never_reading_on_a_large_response(https: bool) {
    let p = start(https, limits(1)).await;
    let (mut c, raw) = open_counted(&p, Some(CLIENT_RCVBUF)).await.unwrap();
    c.write_all(get(WASM, false).as_bytes()).await.unwrap();
    let asked = Instant::now();
    release_after_backpressure(&p, &format!("large response, https {https}"), asked, raw).await;
}

#[tokio::test]
async fn a_never_reading_client_on_a_large_response_is_cut_over_http() {
    watchdog(never_reading_on_a_large_response(false)).await;
}

#[tokio::test]
async fn a_never_reading_client_on_a_large_response_is_cut_over_https() {
    watchdog(never_reading_on_a_large_response(true)).await;
}

/// Small answers to requests sent ahead of reading, from a route with the whole middleware stack.
async fn never_reading_on_a_normal_route(https: bool) {
    let p = start(https, limits(1)).await;
    let (c, raw) = open_counted(&p, Some(CLIENT_RCVBUF)).await.unwrap();
    let (_unread, mut tx) = tokio::io::split(c);
    let requests = get("/api/sign-in-methods", false).repeat(4000);
    let asked = Instant::now();
    let writer = tokio::spawn(async move {
        let _ = tx.write_all(requests.as_bytes()).await;
        tx
    });
    release_after_backpressure(&p, &format!("normal route, https {https}"), asked, raw).await;
    writer.abort();
}

#[tokio::test]
async fn a_never_reading_client_on_a_normal_route_is_cut_over_http() {
    watchdog(never_reading_on_a_normal_route(false)).await;
}

#[tokio::test]
async fn a_never_reading_client_on_a_normal_route_is_cut_over_https() {
    watchdog(never_reading_on_a_normal_route(true)).await;
}

/// One slot with a lease longer than any test, so the lease cannot be what ends a connection.
fn unleased() -> Limits {
    Limits {
        anonymous_lease: WATCHDOG,
        ..limits(1)
    }
}

/// One slot at `pace`, unleased, so only the floor could end it.
fn steady(pace: Pace) -> Limits {
    Limits { pace, ..unleased() }
}

/// The success control on the same path: a client reading well above the floor through a
/// `rcvbuf` receive buffer keeps its connection through `windows` windows of backpressure. Returns
/// the longest its kernel went without taking a byte, by the kernel's own count.
async fn above_the_floor(
    https: bool,
    pace: Pace,
    rcvbuf: u32,
    read: usize,
    every: Duration,
    windows: u32,
) -> Duration {
    let p = start(https, steady(pace)).await;
    let (mut c, raw) = open_counted(&p, Some(rcvbuf)).await.unwrap();
    c.write_all(get(WASM, false).as_bytes()).await.unwrap();
    assert!(
        p.watch
            .until(Duration::from_secs(20), |w| w.stalled() >= 1)
            .await,
        "the response never filled the socket"
    );
    let started = Instant::now();
    let mut got = 0usize;
    let mut buf = vec![0u8; read];
    let mut tick = tokio::time::interval(every);
    let (mut taken, mut since, mut gap) = (received(raw), Instant::now(), Duration::ZERO);
    while started.elapsed() < pace.window * windows {
        tick.tick().await;
        let now = received(raw);
        if now != taken {
            (taken, since) = (now, Instant::now());
        }
        gap = gap.max(since.elapsed());
        let n = c.read(&mut buf).await.expect("the connection was cut");
        assert!(n > 0, "closed after {got} bytes, {:?}", started.elapsed());
        got += n;
    }
    let rate = got as f64 / started.elapsed().as_secs_f64();
    println!(
        "https {https}, receive buffer {rcvbuf}: read {got} bytes in {:?}, {rate:.0} bytes/s against a floor of {} bytes/s; its kernel went at most {gap:?} without taking a byte",
        started.elapsed(),
        pace.floor_bytes as f64 / pace.window.as_secs_f64()
    );
    assert_eq!(p.watch.cut(), 0);
    assert_eq!(p.watch.ended(), 0);
    gap
}

#[tokio::test]
async fn a_reader_above_the_floor_keeps_its_connection_over_http() {
    // 4 KiB every 125 ms is 32 KiB/s, four times the floor.
    watchdog(async {
        above_the_floor(
            false,
            PACE,
            CLIENT_RCVBUF,
            4096,
            Duration::from_millis(125),
            3,
        )
        .await;
    })
    .await;
}

#[tokio::test]
async fn a_reader_above_the_floor_keeps_its_connection_over_https() {
    watchdog(async {
        above_the_floor(
            true,
            PACE,
            CLIENT_RCVBUF,
            4096,
            Duration::from_millis(125),
            3,
        )
        .await;
    })
    .await;
}

/// A reader whose application paces its reads above the floor through a receive buffer that holds
/// several windows of its reading, as a rate-limited download does: its kernel acknowledges a
/// buffer at once, then nothing for more than a window until enough is read to open it again. Its
/// rate is above the floor, so it keeps its connection.
#[tokio::test]
async fn a_reader_above_the_floor_with_a_large_receive_buffer_keeps_its_connection() {
    // 2 KiB every 125 ms is 16 KiB/s, twice the floor; 64 KiB holds four windows of it.
    watchdog(async {
        let gap =
            above_the_floor(false, PACE, 64 * 1024, 2048, Duration::from_millis(125), 8).await;
        assert!(
            gap > PACE.window,
            "the kernel took bytes at least once a window ({gap:?}), so this tested nothing"
        );
    })
    .await;
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn a_pipelined_reader_at_one_and_a_quarter_times_the_floor_keeps_its_lease() {
    use axum::routing::get as route;
    use tokio::sync::Notify;

    const FLOOR: Pace = Pace {
        window: Duration::from_secs(1),
        ..Pace::STANDARD
    };
    const UNTIL: Duration = Duration::from_secs(17);

    watchdog(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let watch = Arc::new(Watch::default());
        let first_len = Arc::new(AtomicUsize::new(0));
        let continue_pipeline = Arc::new(Notify::new());
        let router = axum::Router::new()
            .route("/calibrate", route(|| async { vec![7_u8; 768 * 1024] }))
            .route("/first", route({
                let first_len = first_len.clone();
                move || async move { vec![7_u8; first_len.load(Ordering::SeqCst)] }
            }))
            .route("/next", route({
                let continue_pipeline = continue_pipeline.clone();
                move || async move {
                    continue_pipeline.notified().await;
                    vec![7_u8; 768 * 1024]
                }
            }));
        tokio::spawn(accept_loop(listener, None, router, Limits {
            pace: FLOOR,
            head: WATCHDOG,
            anonymous_lease: UNTIL,
            watch: Some(watch.clone()),
            ..Limits::new(1)
        }, std::future::pending()));

        // Measure the unread loopback window. Consume one window in a read, so the rest of the
        // first response drains into the receive buffer and nearly fills it again.
        let mut cal = tcp(addr, Some(64 * 1024)).await.unwrap();
        cal.write_all(get("/calibrate", false).as_bytes()).await.unwrap();
        assert!(watch.until(Duration::from_secs(2), |w| w.last_sample().1 > 0).await);
        tokio::time::sleep(MONITOR_STEP * 2).await;
        let (capacity, _) = watch.last_sample();
        assert!(capacity > 32 * 1024, "calibration window {capacity}");
        let batch = capacity as usize;
        let every = Duration::from_secs_f64(batch as f64 / (FLOOR.floor_bytes as f64 * 1.25));
        first_len.store(2 * batch - 32 * 1024, Ordering::SeqCst);
        crate::socket::abortive_close(&cal).unwrap();
        drop(cal);
        assert!(watch.until(Duration::from_secs(3), |w| w.slots() == Some((1, 1))).await);

        watch.sampled(0, 0);

        let mut reader = tcp(addr, Some(64 * 1024)).await.unwrap();
        let started = Instant::now();
        let requests = get("/first", false) + &get("/next", false);
        reader.write_all(requests.as_bytes()).await.unwrap();
        let pipeline = async {
            assert!(watch.until(Duration::from_secs(2), |w| w.last_sample().1 > 0).await);
            assert!(watch.until(every + MONITOR_STEP * 4, |w| {
                let (acknowledged, queued) = w.last_sample();
                queued == 0 && acknowledged >= first_len.load(Ordering::SeqCst) as u64
            }).await, "the first response never drained: {:?}", watch.last_sample());
            let (acknowledged, _) = watch.last_sample();
            println!("first response drained at {:?} after {acknowledged} ACKed (receive window {capacity})", started.elapsed());
            continue_pipeline.notify_one();
            assert!(watch.until(Duration::from_secs(2), |w| w.last_sample().1 > 0).await);
        };
        let paced = async {
            assert!(watch.until(Duration::from_secs(2), |w| w.last_sample().1 > 0).await);
            let mut reads = tokio::time::interval(every);
            let mut buf = vec![0; batch];
            let mut batches = 0;
            loop {
                reads.tick().await;
                if reader.read_exact(&mut buf).await.is_err() {
                    return batches;
                }
                batches += 1;
            }
        };
        let lease = async {
            assert!(watch.until(UNTIL + SLACK, |w| w.ended() >= 2).await);
            let elapsed = started.elapsed();
            println!("paced reader released after {elapsed:?}, cuts {}, last ACK/queue {:?}", watch.cut(), watch.last_sample());
            assert!(elapsed >= UNTIL - MONITOR_STEP, "reader lost its lease early at {elapsed:?}");
            assert_eq!(watch.cut(), 0);
            let extra = if cfg!(windows) { crate::socket::WRITE_CHUNK_BYTES } else { 0 };
            let cap = crate::socket::SOCKET_SEND_BUFFER_BYTES + extra;
            assert!(watch.last_sample().1 <= cap as u64, "queued bytes exceeded {cap}");
        };
        let (_, batches, ()) = tokio::join!(pipeline, paced, lease);
        assert!(batches >= 2, "only {batches} paced reads completed");
    }).await;
}

/// A client that takes a burst before its queue is first sampled, then stops reading. The count
/// runs from the last sample that found the queue empty, so the burst is carried, up to the cap:
/// it takes more than the cap here, so it is released at the credit bound, (cap + floor) / the
/// floor rate after its burst, 9 s at the test pace, and not within a window.
#[tokio::test]
async fn a_burst_before_the_queue_is_sampled_is_carried_to_the_credit_bound() {
    watchdog(async {
        let p = start(false, unleased()).await;
        let mut c = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
        c.write_all(get(WASM, false).as_bytes()).await.unwrap();
        let asked = Instant::now();
        let mut burst = vec![0u8; PACE.credit_cap() + PACE.floor_bytes];
        c.read_exact(&mut burst).await.unwrap();
        let stopped = Instant::now();
        let credit_bound = floor_release(PACE, u64::MAX) - MONITOR_STEP;
        // The count may have begun a monitor step before the request, and the burst took time.
        let earliest = credit_bound - Duration::from_millis(500);
        let early = p.watch.until(earliest, |w| w.ended() >= 1).await;
        let held = stopped.elapsed();
        let ended = early
            || p
                .watch
                .until(
                    (credit_bound + MONITOR_STEP + SLACK).saturating_sub(held),
                    |w| w.ended() >= 1,
                )
                .await;
        println!(
            "a burst of {} bytes in {:?}: released {ended} {:?} after it; the credit bound is {credit_bound:?}",
            burst.len(),
            stopped - asked,
            stopped.elapsed()
        );
        assert!(
            !early,
            "released {held:?} after its burst, before the credit bound of {credit_bound:?}: the burst was not carried"
        );
        assert!(ended, "kept {:?} after its burst", stopped.elapsed());
        assert_eq!(p.watch.cut(), 1, "the release was not the floor's cut");
        assert!(served(&p).await, "the next client was not served");
        drop(c);
    })
    .await;
}

/// A client that reads far above the floor, then stops: what it took ahead is carried only up to
/// the cap, so it is released within (cap + floor) / the floor rate, a monitor step and slack of
/// stopping, however much it took.
#[tokio::test]
async fn a_client_that_stops_after_reading_far_above_the_floor_is_released_within_the_credit_bound()
{
    watchdog(async {
        let p = start(false, unleased()).await;
        let mut c = tcp(p.addr, Some(64 * 1024)).await.unwrap();
        c.write_all(get(WASM, false).as_bytes()).await.unwrap();
        let started = Instant::now();
        // 128 KiB every 100 ms: 1.25 MiB/s, 160 times the floor, for two windows.
        let mut buf = vec![0u8; 128 * 1024];
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        let mut got = 0usize;
        while started.elapsed() < PACE.window * 2 {
            tick.tick().await;
            c.read_exact(&mut buf)
                .await
                .expect("cut while reading far above the floor");
            got += buf.len();
        }
        let stopped = Instant::now();
        let bound = floor_release(PACE, u64::MAX);
        let ended = p.watch.until(bound + SLACK, |w| w.ended() >= 1).await;
        println!(
            "read {got} bytes in {:?}, then stopped: released {ended} {:?} after (bound {bound:?} and slack)",
            stopped - started,
            stopped.elapsed()
        );
        assert!(
            ended,
            "kept {:?} after it stopped, having read {got} bytes",
            stopped.elapsed()
        );
        assert_eq!(p.watch.cut(), 1, "the release was not the floor's cut");
        assert!(served(&p).await, "the next client was not served");
        drop(c);
    })
    .await;
}

/// The service's own figures: 16 KiB in 10 s, read at twice that, through two and a half windows.
#[tokio::test]
async fn a_reader_at_twice_the_standard_floor_keeps_its_connection() {
    // 1 KiB every 312 ms is 3.2 KiB/s; the floor is 1.6 KiB/s.
    watchdog(async {
        let pace = Pace::STANDARD;
        let p = start(false, steady(pace)).await;
        let mut c = open(&p, Some(CLIENT_RCVBUF)).await.unwrap();
        c.write_all(get(WASM, false).as_bytes()).await.unwrap();
        assert!(
            p.watch
                .until(Duration::from_secs(20), |w| w.stalled() >= 1)
                .await
        );
        let started = Instant::now();
        let mut got = 0usize;
        let mut buf = vec![0u8; 1024];
        let mut tick = tokio::time::interval(Duration::from_millis(312));
        while started.elapsed() < pace.window * 5 / 2 {
            tick.tick().await;
            let n = c.read(&mut buf).await.expect("the connection was cut");
            assert!(n > 0, "closed after {got} bytes, {:?}", started.elapsed());
            got += n;
        }
        println!(
            "read {got} bytes in {:?} at the standard floor's pace",
            started.elapsed()
        );
        assert_eq!(p.watch.cut(), 0);
        assert_eq!(p.watch.ended(), 0, "the proxy let the connection go");
    })
    .await;
}

/// The stack the accept loop builds for HTTPS, on one accepted socket, with the handshake done,
/// and the client's end.
async fn tls_pair(
    pace: Pace,
) -> (
    Paced<tokio_rustls::server::TlsStream<Paced<crate::socket::Socket>>>,
    tokio_rustls::client::TlsStream<TcpStream>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let raw = tcp(addr, Some(CLIENT_RCVBUF)).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    // Keep the queue small enough to fill, above the kernel's minimum.
    tune_accepted(&accepted, 8 * 1024).unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let (server, client) = tokio::join!(
        test_acceptor().accept(Paced::new(
            crate::socket::Socket::new(accepted, crate::socket::Slot::default()),
            pace,
            None
        )),
        tls_connector().connect(name, raw)
    );
    (
        Paced::closing(server.unwrap(), pace, Arc::default()),
        client.unwrap(),
    )
}

/// A client that never reads the close: the bytes and close_notify rustls holds are never taken,
/// and the close ends at the floor's window instead of waiting for ever.
#[tokio::test]
async fn a_close_a_client_never_reads_ends_within_a_window() {
    watchdog(async {
        let (mut server, _client) = tls_pair(PACE).await;
        let n = server.write(&[7u8; 60 * 1024]).await.unwrap();
        let started = Instant::now();
        let e = server
            .shutdown()
            .await
            .expect_err("the close finished unread");
        println!(
            "{n} bytes queued; close ended after {:?}: {e}",
            started.elapsed()
        );
        assert!(Cut::of(&e).is_some(), "not the guard's cut: {e}");
        assert!(started.elapsed() <= PACE.window + SLACK);
    })
    .await;
}

/// The close's terminal deadline: a client reading the close well above the floor is still cut at
/// the deadline, where waiting for it would take about seven seconds.
#[tokio::test]
async fn a_close_ends_at_its_deadline_even_for_a_reader_above_the_floor() {
    watchdog(async {
        let pace = Pace {
            floor_bytes: 1024,
            ..PACE
        };
        let (mut server, mut client) = tls_pair(pace).await;
        let n = server.write(&[7u8; 60 * 1024]).await.unwrap();
        // 2 KiB every 250 ms: 8 KiB/s, eight times this floor.
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            let mut got = 0usize;
            loop {
                tick.tick().await;
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => return got,
                    Ok(k) => got += k,
                }
            }
        });
        let started = Instant::now();
        let outcome = server.shutdown().await;
        let took = started.elapsed();
        drop(server);
        let got = reader.await.unwrap();
        println!(
            "{n} bytes queued; close ended after {took:?} with {outcome:?}; the client read {got}"
        );
        let e = outcome.expect_err("the close finished: no deadline held it");
        assert_eq!(Cut::of(&e), Some(&Cut::Teardown(pace.teardown)), "{e}");
        assert!(took <= pace.teardown + SLACK);
    })
    .await;
}

/// The RDP server's side of a relay: answers the X.224 request, does TLS, then sends without end.
struct FakeServer {
    port: u16,
    /// Bytes written before the relay's side closed, once it has.
    closed: tokio::sync::oneshot::Receiver<usize>,
}

/// An X.224 Connection Confirm selecting TLS.
pub(crate) const CONFIRM: [u8; 19] = [
    3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0,
];
/// An X.224 Connection Request with no cookie and no negotiation.
pub(crate) const REQUEST: [u8; 11] = [3, 0, 0, 11, 6, 0xE0, 0, 0, 0, 0, 0];

async fn fake_server() -> FakeServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done, closed) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut request = [0u8; REQUEST.len()];
        s.read_exact(&mut request).await.unwrap();
        s.write_all(&CONFIRM).await.unwrap();
        let mut tls = test_acceptor().accept(s).await.unwrap();
        let chunk = vec![5u8; 16 * 1024];
        let mut sent = 0usize;
        while tls.write_all(&chunk).await.is_ok() && tls.flush().await.is_ok() {
            sent += chunk.len();
        }
        let _ = done.send(sent);
    });
    FakeServer { port, closed }
}

/// A proxy whose relay moves bytes as they come: the fake server's are not RDP, which the file
/// scan's framing would refuse. Both relays write to the browser through the same stream.
async fn relay_proxy() -> Proxy {
    let app =
        crate::web::tests::build_app([9; 32], "testhost", "", true, "[scan]\nscanner = \"off\"\n");
    start_with(Arc::new(app), false, limits(1)).await
}

/// A signed-in browser's WebSocket through the proxy to `server`, past the RDCleanPath exchange.
async fn relay(p: &Proxy, port: u16) -> WebSocketStream<TcpStream> {
    let (uid, cookie) = signed_in(&p.app, "jdoe");
    let spec = crate::store::ServerSpec {
        port,
        ..crate::store::ServerSpec::new("rdp-01", "127.0.0.1")
    };
    let id = p.app.store.server_create(&spec).unwrap();
    p.app.store.set_assignments(uid, &[id]).unwrap();
    let ticket = p.app.tickets.issue(uid, id);
    let mut c = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
    let upgrade = format!(
        "GET /ws HTTP/1.1\r\nHost: proxy.test\r\nOrigin: http://proxy.test\r\n\
         Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: {cookie}\r\n\r\n"
    );
    c.write_all(upgrade.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(
            c.read(&mut byte).await.unwrap(),
            1,
            "closed before the upgrade"
        );
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    let mut ws = WebSocketStream::from_raw_socket(c, Role::Client, None).await;
    let pdu = ironrdp_rdcleanpath::RDCleanPathPdu::new_request(
        REQUEST.to_vec(),
        id.to_string(),
        ticket,
        None,
    )
    .unwrap();
    ws.send(Message::Binary(pdu.to_der().unwrap()))
        .await
        .unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .expect("no RDCleanPath answer")
        .unwrap()
        .unwrap();
    let Message::Binary(der) = answer else {
        panic!("{answer:?}")
    };
    let pdu = ironrdp_rdcleanpath::RDCleanPathPdu::from_der(&der).unwrap();
    assert!(pdu.error.is_none(), "the relay was refused: {pdu:?}");
    ws
}

/// An established relay whose browser stops reading ends once the browser is a floor behind the
/// floor rate, counted from when it stopped with what its kernel took carried, and the RDP
/// server's connection goes with it.
#[tokio::test]
async fn a_relay_whose_browser_stops_reading_is_ended() {
    watchdog(async {
        let p = relay_proxy().await;
        let server = fake_server().await;
        let ws = relay(&p, server.port).await;
        let stopped = Instant::now();
        let raw = raw_handle(ws.get_ref());
        assert_eq!(p.app.live.count(), 1);
        assert!(
            p.watch
                .until(Duration::from_secs(20), |w| w.stalled() >= 1)
                .await,
            "the relay never filled the browser's socket"
        );
        let stalled = Instant::now();
        let took = received(raw);
        let bound = floor_release(PACE, took);
        let left = (stopped + bound + SLACK).saturating_duration_since(Instant::now());
        let sent = tokio::time::timeout(left, server.closed)
            .await
            .expect("the relay outlived its browser's backpressure")
            .unwrap();
        println!(
            "relay ended {:?} after the browser stopped, {:?} after backpressure began; its kernel took {took} bytes (the floor's release {bound:?}); the server had sent {sent} bytes",
            stopped.elapsed(),
            stalled.elapsed()
        );
        assert_eq!(p.watch.cut(), 1);
        assert!(
            p.watch.until(SLACK, |w| w.ended() >= 1).await && p.app.live.count() == 0,
            "the session's entry was not removed"
        );
        assert_eq!(p.watch.slots(), Some((1, 1)));
        assert!(served(&p).await);
        drop(ws);
    })
    .await;
}

/// The success control: a browser reading the relay above the floor keeps it through three
/// windows.
#[tokio::test]
async fn a_relay_whose_browser_reads_above_the_floor_is_kept() {
    watchdog(async {
        let p = relay_proxy().await;
        let mut server = fake_server().await;
        let mut ws = relay(&p, server.port).await;
        assert!(
            p.watch
                .until(Duration::from_secs(20), |w| w.stalled() >= 1)
                .await
        );
        let started = Instant::now();
        let mut got = 0usize;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        // A 16 KiB message every 500 ms: 32 KiB/s, four times the floor.
        while started.elapsed() < PACE.window * 3 {
            tick.tick().await;
            match ws.next().await {
                Some(Ok(m)) => got += m.len(),
                other => panic!("the relay ended after {got} bytes: {other:?}"),
            }
        }
        println!("browser read {got} bytes in {:?}", started.elapsed());
        assert_eq!(p.watch.cut(), 0);
        assert_eq!(p.app.live.count(), 1);
        assert!(
            server.closed.try_recv().is_err(),
            "the server's side closed"
        );
    })
    .await;
}

/// The RDP server's side of a relay that takes what the browser sends: `read` bytes every `every`,
/// or, given none, nothing until `drain` fires, then everything to the end. Its receive buffer is
/// small, as the browser's is, so a slow read is seen in the acknowledgements at once.
struct SinkServer {
    port: u16,
    drain: tokio::sync::oneshot::Sender<()>,
    /// Bytes read before the relay's side closed, once it has.
    closed: tokio::sync::oneshot::Receiver<usize>,
}

async fn sink_server(pace: Option<(usize, Duration)>) -> SinkServer {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(CLIENT_RCVBUF).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (drain, drained) = tokio::sync::oneshot::channel();
    let (done, closed) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut request = [0u8; REQUEST.len()];
        s.read_exact(&mut request).await.unwrap();
        s.write_all(&CONFIRM).await.unwrap();
        let mut tls = test_acceptor().accept(s).await.unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        let mut tick = match pace {
            Some((_, every)) => tokio::time::interval(every),
            None => {
                let _ = drained.await;
                tokio::time::interval(Duration::from_millis(1))
            }
        };
        let read = pace.map_or(buf.len(), |(read, _)| read);
        loop {
            tick.tick().await;
            match tls.read(&mut buf[..read]).await {
                Ok(0) | Err(_) => break,
                Ok(k) => got += k,
            }
        }
        let _ = done.send(got);
    });
    SinkServer {
        port,
        drain,
        closed,
    }
}

/// A browser sending 16 KiB messages without pause on `tx`, counting what was sent.
fn sending(
    mut tx: futures_util::stream::SplitSink<WebSocketStream<TcpStream>, Message>,
) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let sent = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&sent);
    let task = tokio::spawn(async move {
        let chunk = vec![3u8; 16 * 1024];
        while tx.send(Message::binary(chunk.clone())).await.is_ok() {
            counter.fetch_add(chunk.len(), Ordering::SeqCst);
        }
    });
    (sent, task)
}

/// An established relay whose RDP server stops reading while the browser keeps sending: the guard
/// on the leg to the server cuts it within a window, the session ends, and both sockets close.
#[tokio::test]
async fn a_relay_whose_server_stops_reading_is_ended() {
    watchdog(async {
        let p = relay_proxy().await;
        let server = sink_server(None).await;
        let ws = relay(&p, server.port).await;
        let (tx, mut rx) = ws.split();
        let (sent, sender) = sending(tx);
        // Backpressure on the server's leg: its guard waiting, or, without one, the browser's
        // sends standing still for half a second.
        let (begun, mut last) = (Instant::now(), (0, Instant::now()));
        loop {
            assert!(
                begun.elapsed() < Duration::from_secs(20),
                "the relay never filled the server's socket"
            );
            let now = sent.load(Ordering::SeqCst);
            if p.watch.stalled() >= 1 || p.watch.cut() >= 1 || sender.is_finished() {
                break;
            }
            if now != last.0 {
                last = (now, Instant::now());
            } else if now > 0 && last.1.elapsed() >= Duration::from_millis(500) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let stalled = Instant::now();
        let ended = tokio::time::timeout(PACE.window + SLACK, async {
            while let Some(Ok(_)) = rx.next().await {}
        })
        .await;
        println!(
            "relay ended {:?} after backpressure began, the browser having sent {} bytes",
            stalled.elapsed(),
            sent.load(Ordering::SeqCst)
        );
        assert!(
            ended.is_ok(),
            "the relay outlived its server's backpressure"
        );
        assert_eq!(p.watch.cut(), 1, "the relay did not end at the guard's cut");
        let gone = tokio::time::timeout(SLACK, async {
            while p.app.live.count() != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(gone.is_ok(), "the session's entry was not removed");
        server.drain.send(()).unwrap();
        let read = tokio::time::timeout(SLACK, server.closed)
            .await
            .expect("the proxy kept the server's connection open")
            .unwrap();
        println!("the server read {read} bytes, then the close");
        // The browser's connection keeps its slot until its monitor has closed it.
        assert!(
            p.watch.until(SLACK, |w| w.ended() >= 1).await,
            "the browser's connection was not closed"
        );
        assert_eq!(p.watch.slots(), Some((1, 1)));
        assert!(served(&p).await);
        sender.abort();
    })
    .await;
}

/// The success control: a server reading the relay above the floor keeps it through three
/// windows while the browser sends without pause.
#[tokio::test]
async fn a_relay_whose_server_reads_above_the_floor_is_kept() {
    watchdog(async {
        let p = relay_proxy().await;
        // 4 KiB every 125 ms: 32 KiB/s, four times the floor.
        let mut server = sink_server(Some((4096, Duration::from_millis(125)))).await;
        let ws = relay(&p, server.port).await;
        let (tx, mut rx) = ws.split();
        let (sent, sender) = sending(tx);
        assert!(
            p.watch
                .until(Duration::from_secs(20), |w| w.stalled() >= 1)
                .await,
            "the relay never filled the server's socket"
        );
        let (started, before) = (Instant::now(), sent.load(Ordering::SeqCst));
        let early = tokio::time::timeout(PACE.window * 3, rx.next()).await;
        println!(
            "the browser sent {} bytes in {:?} of backpressure",
            sent.load(Ordering::SeqCst) - before,
            started.elapsed()
        );
        assert!(early.is_err(), "the relay ended: {early:?}");
        assert_eq!(p.watch.cut(), 0);
        assert_eq!(p.app.live.count(), 1);
        assert!(
            server.closed.try_recv().is_err(),
            "the server's side closed"
        );
        sender.abort();
    })
    .await;
}

/// An accepted socket and its monitor, with a controlled point for closing both handles.
#[cfg(any(target_os = "linux", windows))]
pub(crate) async fn browser_slot() -> (
    Arc<tokio::sync::Semaphore>,
    crate::socket::Slot,
    impl std::future::Future<Output = ()>,
) {
    use crate::monitor::Monitor;
    use crate::pace::Acks;
    use crate::socket::{Slot, Socket};

    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    let slot = Slot::new(Arc::clone(&slots).try_acquire_owned().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (browser, peer) = listener.accept().await.unwrap();
    let acks = Acks::enable(&browser).unwrap();
    let (monitor, watched) =
        Monitor::new(&browser, acks, slot.clone(), None, PACE, None, peer).unwrap();
    let browser = Socket::new(browser, slot.clone());
    let close_browser = async move {
        crate::socket::abortive_close(&client).unwrap();
        drop(client);
        drop(browser);
        drop(watched);
        tokio::time::timeout(Duration::from_secs(3), monitor.run())
            .await
            .unwrap();
    };
    (slots, slot, close_browser)
}

/// Return a slot after a sample sees the writer gone with data still waiting on loopback.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn a_drained_connection_returns_its_slot_within_the_published_bound() {
    use crate::monitor::Monitor;
    use crate::pace::Acks;
    use crate::socket::Slot;
    use tokio::sync::Semaphore;

    watchdog(async {
        let row = include_str!("../docs/bounds.md")
            .lines()
            .find(|line| line.starts_with("| connection permits ("))
            .unwrap();
        let seconds = row.split_once("`max_connections` / ").unwrap().1;
        let sampling =
            Duration::from_secs_f64(seconds.split_once(" s").unwrap().0.parse().unwrap());
        // Allow for loopback ACKs (including delayed ACK) and timer scheduling.
        let bound = sampling + Duration::from_millis(100);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = tcp(listener.local_addr().unwrap(), Some(CLIENT_RCVBUF))
            .await
            .unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        server.set_nodelay(true).unwrap();
        let acks = Acks::enable(&server).unwrap();

        let slots = Arc::new(Semaphore::new(1));
        let permit = Slot::new(Arc::clone(&slots).try_acquire_owned().unwrap());
        let (monitor, watched) = Monitor::new(
            &server,
            acks,
            permit.clone(),
            None,
            Pace::STANDARD,
            None,
            peer,
        )
        .unwrap();
        let mut server = Paced::monitored(
            crate::socket::Socket::new(server, permit),
            Pace::STANDARD,
            None,
            watched.ledger,
            watched.hold,
        );
        let payload = vec![7; 32 * 1024];
        server.write_all(&payload).await.unwrap();
        assert!(server.send_buffer_and_queue().1 > 0);
        let monitor = monitor.run();
        tokio::pin!(monitor);
        assert!(futures_util::poll!(monitor.as_mut()).is_pending());
        drop(server);
        // Let the holder-release sample run while the receive window still holds up the queue.
        assert!(futures_util::poll!(monitor.as_mut()).is_pending());

        let mut read = vec![0; payload.len()];
        client.read_exact(&mut read).await.unwrap();
        let last_read = Instant::now();
        assert_eq!(read, payload);
        assert_eq!(slots.available_permits(), 0);
        tokio::time::timeout(Duration::from_secs(2), monitor)
            .await
            .unwrap();
        let returned = last_read.elapsed();
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        println!("loopback slot returned in {returned:?}; bound with test allowance {bound:?}");
        assert!(
            returned <= bound,
            "slot returned in {returned:?}, past {bound:?}"
        );
    })
    .await;
}

/// An established relay session keeps its connection's slot for its whole life, so with
/// `max_connections` = 1 a second session and an anonymous client are closed on accept, and what
/// the kernel holds on the proxy's browser-side sockets stays within one send buffer.
#[tokio::test]
async fn an_established_session_keeps_its_slot() {
    watchdog(async {
        let app = crate::web::tests::build_app(
            [9; 32],
            "testhost",
            "",
            true,
            "[scan]\nscanner = \"off\"\n",
        );
        let p = start_with(
            Arc::new(app),
            false,
            Limits {
                pace: Pace::STANDARD,
                anonymous_lease: Duration::from_secs(1000),
                ..limits(1)
            },
        )
        .await;
        let server = fake_server().await;
        let ws = relay(&p, server.port).await;
        let mut ports = vec![ws.get_ref().local_addr().unwrap().port()];
        assert!(
            p.watch
                .until(Duration::from_secs(20), |w| w.stalled() >= 1)
                .await,
            "the relay never filled the browser's socket"
        );
        assert_eq!(p.app.live.count(), 1);
        assert_eq!(
            p.watch.slots(),
            Some((0, 1)),
            "the established session gave its slot back"
        );
        // A second session's upgrade and an anonymous request: both closed unanswered.
        let second = fake_server().await;
        for (what, request) in [
            ("a second session", String::from("GET /ws HTTP/1.1\r\nHost: proxy.test\r\n\r\n")),
            ("an anonymous client", get(WASM, false)),
        ] {
            let mut c = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
            ports.push(c.local_addr().unwrap().port());
            let _ = c.write_all(request.as_bytes()).await;
            let mut answer = Vec::new();
            let read = tokio::time::timeout(SLACK, c.read_to_end(&mut answer)).await;
            assert!(read.is_ok(), "{what} was kept open past the limit");
            assert!(answer.is_empty(), "{what} was answered past the limit");
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        let rows = kernel_rows(p.addr.port(), &ports);
        let total: usize = rows.iter().map(|r| r.2).sum();
        let buffer = kernel_send_buffer().await;
        println!(
            "slots {:?}, live sessions {}; the proxy's browser-side sockets {rows:?}, {total} bytes queued against one send buffer of {buffer}",
            p.watch.slots(),
            p.app.live.count()
        );
        let holding = rows.iter().filter(|r| HOLDING.contains(&r.1.as_str())).count();
        assert_eq!(holding, 1, "{rows:?}");
        assert!(total <= buffer, "{total} queued past one send buffer, {buffer}");
        assert_eq!(p.watch.slots(), Some((0, 1)));
        drop((ws, second));
    })
    .await;
}

/// Signed-in requests every 100 ms, faster than a `MONITOR_STEP`, each moving the lease, from a
/// client that reads none of the answers: the monitor samples on its own clock all the same, and
/// cuts the client within a step of falling a floor behind, counted from when its kernel stopped
/// taking bytes, with what it took carried. The window is long enough that the step is the
/// standard 250 ms.
#[tokio::test]
async fn a_client_asking_faster_than_a_step_is_still_cut_a_floor_behind() {
    const STEPPED: Pace = Pace {
        floor_bytes: 8 * 1024,
        window: Duration::from_millis(2500),
        teardown: Duration::from_secs(1),
    };
    assert_eq!(MONITOR_STEP.min(STEPPED.window / 10), MONITOR_STEP);
    watchdog(async {
        let app = test_app();
        let (_, cookie) = signed_in(&app, "jdoe");
        let p = start_with(
            app,
            false,
            Limits {
                pace: STEPPED,
                ..limits(1)
            },
        )
        .await;
        let mut c = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
        let raw = raw_handle(&c);
        let request =
            format!("GET /api/me HTTP/1.1\r\nHost: proxy.test\r\nCookie: {cookie}\r\n\r\n");
        let started = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        // The most the client's kernel took, and when it first had.
        let (mut took, mut full) = (0u64, started);
        let mut asked = 0usize;
        while started.elapsed() < Duration::from_secs(20) && p.watch.cut() == 0 {
            tick.tick().await;
            if c.write_all(request.as_bytes()).await.is_err() {
                break;
            }
            asked += 1;
            let now = received(raw);
            if now > took {
                (took, full) = (now, Instant::now());
            }
        }
        let cut = p.watch.until(SLACK, |w| w.cut() >= 1).await;
        let at = started.elapsed();
        let bound = (full - started) + floor_release(STEPPED, took) + SLACK;
        println!(
            "{asked} signed-in requests at 100 ms: cut {cut} at {at:?}; the client's kernel took {took} bytes by {:?}, so the bound is {bound:?}",
            full - started
        );
        assert!(cut, "not cut in {at:?} of requests faster than a step");
        assert!(at <= bound, "cut at {at:?}, past {bound:?}");
        assert_eq!(p.watch.cut(), 1);
        assert!(p.watch.until(SLACK, |w| w.ended() >= 1).await);
        assert!(served(&p).await, "the next client was not served");
    })
    .await;
}

/// A connection whose count of acknowledged bytes cannot be turned on is closed unserved, never
/// judged on another figure, and its slot comes straight back: three in a row through one slot.
#[tokio::test]
async fn a_connection_whose_count_is_refused_is_closed_unserved() {
    watchdog(async {
        let p = start(
            false,
            Limits {
                enable_acks: crate::pace::Acks::refuse,
                ..limits(1)
            },
        )
        .await;
        for i in 0..3 {
            let mut c = tcp(p.addr, None).await.unwrap();
            let _ = c.write_all(get("/theme.js", true).as_bytes()).await;
            let mut answer = Vec::new();
            let read = tokio::time::timeout(SLACK, c.read_to_end(&mut answer)).await;
            assert!(read.is_ok(), "connection {i} was kept open");
            assert!(
                answer.is_empty(),
                "connection {i} was served: {}",
                String::from_utf8_lossy(&answer)
            );
        }
        assert_eq!(p.watch.slots(), Some((1, 1)));
        assert_eq!(p.watch.ended(), 0, "a monitor ran for a refused connection");
    })
    .await;
}

/// The slot is back and the next client served once the first is closed.
async fn released(p: &Proxy, what: &str) {
    assert!(
        p.watch.until(SLACK, |w| w.ended() >= 1).await,
        "{what}: the connection's task did not end"
    );
    assert_eq!(
        p.watch.slots(),
        Some((1, 1)),
        "{what}: the slot was not given back"
    );
    assert!(served(p).await, "{what}: the next client was not served");
}

async fn silent_head(https: bool) {
    let p = start(https, unleased()).await;
    let mut c = open(&p, None).await.unwrap();
    let took = closed_within(&mut c, HEAD + SLACK).await;
    println!("silent head, https {https}: closed after {took:?}");
    assert!(took.is_some(), "a silent client kept its slot");
    released(&p, "silent head").await;
}

#[tokio::test]
async fn a_silent_head_is_cut_at_the_head_deadline_over_http() {
    watchdog(silent_head(false)).await;
}

#[tokio::test]
async fn a_silent_head_is_cut_at_the_head_deadline_over_https() {
    watchdog(silent_head(true)).await;
}

/// A head sent a byte every 100 ms, never finished.
#[tokio::test]
async fn a_slow_head_is_cut_at_the_head_deadline() {
    watchdog(async {
        let p = start(false, unleased()).await;
        let c = open(&p, None).await.unwrap();
        let (mut rx, mut tx) = tokio::io::split(c);
        let trickle = tokio::spawn(async move {
            let _ = tx
                .write_all(b"GET /theme.js HTTP/1.1\r\nHost: proxy.test\r\n")
                .await;
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tick.tick().await;
                if tx.write_all(b"X").await.is_err() {
                    return;
                }
            }
        });
        let took = closed_within(&mut rx, HEAD + SLACK).await;
        println!("slow head: closed after {took:?}");
        assert!(took.is_some(), "a head sent a byte at a time kept its slot");
        trickle.abort();
        released(&p, "slow head").await;
    })
    .await;
}

/// After one answer, a kept-alive connection that sends nothing is closed at the head deadline.
#[tokio::test]
async fn a_kept_alive_connection_that_sends_nothing_is_cut_at_the_head_deadline() {
    watchdog(async {
        let p = start(false, unleased()).await;
        let mut c = open(&p, None).await.unwrap();
        c.write_all(get("/theme.js", false).as_bytes())
            .await
            .unwrap();
        let (status, _) = response(&mut c).await.unwrap();
        assert_eq!(status, 200);
        let took = closed_within(&mut c, HEAD + SLACK).await;
        println!("idle keep-alive: closed after {took:?}");
        assert!(
            took.is_some(),
            "an idle kept-alive connection kept its slot"
        );
        released(&p, "idle keep-alive").await;
    })
    .await;
}

/// A request every 300 ms, each answered and read: no deadline but the lease ends it.
async fn busy(
    c: &mut (impl AsyncRead + AsyncWrite + Unpin),
    path: &str,
    cookie: Option<&str>,
    for_: Duration,
) -> Option<Duration> {
    let started = Instant::now();
    let request = match cookie {
        Some(cookie) => {
            format!("GET {path} HTTP/1.1\r\nHost: proxy.test\r\nCookie: {cookie}\r\n\r\n")
        }
        None => get(path, false),
    };
    let mut tick = tokio::time::interval(Duration::from_millis(300));
    while started.elapsed() < for_ {
        tick.tick().await;
        if c.write_all(request.as_bytes()).await.is_err() {
            return Some(started.elapsed());
        }
        match response(c).await {
            Ok((200, _)) => {}
            Ok((status, _)) => panic!("{path} answered {status}"),
            Err(_) => return Some(started.elapsed()),
        }
    }
    None
}

#[tokio::test]
async fn an_anonymous_connection_is_closed_at_its_lease_however_busy() {
    watchdog(async {
        let p = start(false, limits(1)).await;
        let mut c = open(&p, None).await.unwrap();
        let ended = busy(&mut c, "/theme.js", None, LEASE + SLACK).await;
        println!("anonymous, a request every 300 ms: closed after {ended:?}");
        let ended = ended.expect("the lease did not end a busy anonymous connection");
        assert!(
            ended >= LEASE - Duration::from_millis(500),
            "closed early, {ended:?}"
        );
        released(&p, "lease").await;
    })
    .await;
}

/// The success control: a connection whose requests carry a live sign-in has no lease.
#[tokio::test]
async fn a_signed_in_connection_outlives_the_lease() {
    watchdog(async {
        let app = test_app();
        let (_, cookie) = signed_in(&app, "jdoe");
        let p = start_with(app, false, limits(1)).await;
        let mut c = open(&p, None).await.unwrap();
        let ended = busy(&mut c, "/api/me", Some(&cookie), LEASE * 2).await;
        assert_eq!(
            ended, None,
            "a signed-in connection was closed at the lease"
        );
        assert_eq!(p.watch.ended(), 0);
    })
    .await;
}

/// The floor scaled so a reader under it falls a floor behind within a test: 16 KiB per 2 s, so
/// 8 KiB/s with a floor of 16 KiB.
const UNDER: Pace = Pace {
    floor_bytes: 16 * 1024,
    window: Duration::from_secs(2),
    teardown: Duration::from_secs(1),
};

/// A reader under the floor: `per_tenth` bytes of a large answer every 100 ms, read from the
/// socket itself, below TLS, since that is what the monitor measures (a TLS client takes whole
/// 16 KiB records from it), through a 2 KiB receive buffer. Its own kernel's count of what it
/// received is at least what the proxy saw acknowledged, and the proxy's count began no later than
/// the answer's first byte, with the handshake's bytes behind it, so the test knows when the client
/// is surely a floor behind the floor rate. It must be cut within a monitor step of that.
async fn under_the_floor(https: bool, per_tenth: usize) {
    let p = start(https, steady(UNDER)).await;
    let mut c = tcp(p.addr, Some(2048)).await.unwrap();
    let raw = raw_handle(&c);
    let request = get(WASM, false);
    let before;
    if https {
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = tls_connector().connect(name, c).await.unwrap();
        // Samples with the handshake taken and nothing queued, so the count starts after it.
        tokio::time::sleep(MONITOR_STEP * 2).await;
        before = received(raw);
        tls.write_all(request.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        c = tls.into_inner().0;
    } else {
        before = received(raw);
        c.write_all(request.as_bytes()).await.unwrap();
    }
    let asked = Instant::now();
    let rate = UNDER.floor_bytes as f64 / UNDER.window.as_secs_f64();
    // When the answer's first byte was seen, and when the client was surely a floor behind.
    let (mut first, mut behind) = (None::<Instant>, None::<Instant>);
    let (mut buf, mut read) = (vec![0u8; per_tenth], 0usize);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let cut = loop {
        tick.tick().await;
        let now = Instant::now();
        let took = received(raw).saturating_sub(before);
        if took > 0 && first.is_none() {
            first = Some(now);
        }
        if let (Some(from), None) = (first, behind) {
            let most = took as f64 - rate * (now - from).as_secs_f64();
            if most < -(UNDER.floor_bytes as f64) {
                behind = Some(now);
            }
        }
        if p.watch.cut() >= 1 {
            break Some(now);
        }
        if behind.is_some_and(|b| now > b + MONITOR_STEP + SLACK) || asked.elapsed() > WATCHDOG / 2
        {
            break None;
        }
        if c.read_exact(&mut buf).await.is_ok() {
            read += per_tenth;
        }
    };
    let at = |t: Option<Instant>| t.map(|t| t - asked);
    println!(
        "{} B/s against a floor rate of {rate} B/s, https {https}: read {read}, its kernel took {} bytes; a floor behind at {:?}, cut at {:?} after its request",
        per_tenth * 10,
        received(raw).saturating_sub(before),
        at(behind),
        at(cut)
    );
    let cut = cut.expect("a reader a floor behind the floor rate kept its connection");
    if let Some(behind) = behind {
        assert!(
            cut <= behind + MONITOR_STEP + SLACK,
            "cut {:?} after it was a floor behind",
            cut - behind
        );
    }
    released(&p, "under the floor").await;
}

#[tokio::test]
async fn a_reader_at_90_percent_of_the_floor_is_cut_within_a_step_of_a_floor_behind_over_http() {
    watchdog(under_the_floor(false, 737)).await;
}

#[tokio::test]
async fn a_reader_at_90_percent_of_the_floor_is_cut_within_a_step_of_a_floor_behind_over_https() {
    watchdog(under_the_floor(true, 737)).await;
}

#[tokio::test]
async fn a_reader_at_75_percent_of_the_floor_is_cut_within_a_step_of_a_floor_behind() {
    watchdog(under_the_floor(false, 614)).await;
}

/// The proxy's side of each connection from the proxy's port to one of `clients`: the client's
/// port, the TCP state, and the bytes queued to send where the kernel shows them.
#[cfg(target_os = "linux")]
fn kernel_rows(proxy_port: u16, clients: &[u16]) -> Vec<(u16, String, usize)> {
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let port = |field: &str| u16::from_str_radix(field.rsplit(':').next().unwrap(), 16).unwrap();
    // The kernel's numbering of TCP states.
    fn state(code: &str) -> &str {
        match code {
            "01" => "ESTABLISHED",
            "04" => "FIN_WAIT_1",
            "05" => "FIN_WAIT_2",
            "06" => "TIME_WAIT",
            "07" => "CLOSE",
            "08" => "CLOSE_WAIT",
            "09" => "LAST_ACK",
            "0B" => "CLOSING",
            other => other,
        }
    }
    table
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| port(f[1]) == proxy_port && clients.contains(&port(f[2])))
        .map(|f| {
            let tx = usize::from_str_radix(f[4].split(':').next().unwrap(), 16).unwrap();
            (port(f[2]), state(f[3]).to_owned(), tx)
        })
        .collect()
}

/// On Windows the table gives states only: the queue is read as zero, and a socket still holding
/// bytes for its client shows as ESTABLISHED, FIN_WAIT_1, CLOSING or LAST_ACK.
#[cfg(windows)]
fn kernel_rows(proxy_port: u16, clients: &[u16]) -> Vec<(u16, String, usize)> {
    let out = std::process::Command::new("netstat")
        .args(["-an", "-p", "tcp"])
        .output()
        .unwrap();
    let local = format!("127.0.0.1:{proxy_port}");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 || f[1] != local {
                return None;
            }
            let remote: u16 = f[2].rsplit(':').next()?.parse().ok()?;
            clients
                .contains(&remote)
                .then(|| (remote, f[3].to_owned(), 0))
        })
        .collect()
}

/// States in which the proxy's socket may still hold bytes for the client.
const HOLDING: [&str; 5] = [
    "ESTABLISHED",
    "FIN_WAIT_1",
    "CLOSING",
    "LAST_ACK",
    "CLOSE_WAIT",
];

/// What the kernel reserves for one accepted socket's send buffer, read back.
async fn kernel_send_buffer() -> usize {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    tune_accepted(&accepted, crate::socket::SOCKET_SEND_BUFFER_BYTES).unwrap();
    socket2::SockRef::from(&accepted)
        .send_buffer_size()
        .unwrap()
}

/// A hundred clients through one slot, each sending a request and reading nothing: half are cut
/// by the floor mid-answer, half are answered whole and closed. Once each slot is free, what the
/// kernel holds for the clients let go is within the send buffer times max_connections and one
/// slot's slack, and none of their sockets still holds bytes for them.
#[tokio::test]
async fn a_hundred_unread_answers_leave_the_kernel_within_the_send_buffer_bound() {
    const QUICK: Pace = Pace {
        floor_bytes: 8 * 1024,
        window: Duration::from_millis(200),
        teardown: Duration::from_millis(200),
    };
    watchdog(async {
        let p = start(
            false,
            Limits {
                pace: QUICK,
                ..unleased()
            },
        )
        .await;
        let bound = kernel_send_buffer().await * 2;
        let (mut clients, mut ports) = (Vec::new(), Vec::new());
        let mut worst = 0usize;
        for i in 0..100 {
            let mut c = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
            ports.push(c.local_addr().unwrap().port());
            let request = match i % 2 {
                0 => get(WASM, false),
                _ => get("/app.js", true),
            };
            c.write_all(request.as_bytes()).await.unwrap();
            clients.push(c);
            assert!(
                p.watch
                    .until(Duration::from_secs(10), |w| w.ended() > i)
                    .await,
                "connection {i} kept its slot"
            );
            if i % 10 == 9 {
                let rows = kernel_rows(p.addr.port(), &ports);
                let queued: usize = rows.iter().map(|r| r.2).sum();
                worst = worst.max(queued);
                let holding: Vec<_> = rows
                    .iter()
                    .filter(|r| r.2 > 0 || HOLDING.contains(&r.1.as_str()))
                    .collect();
                assert!(
                    queued <= bound,
                    "after {} connections the kernel holds {queued} bytes, over {bound}",
                    i + 1
                );
                assert!(
                    holding.is_empty(),
                    "after {} connections, sockets let go still hold bytes: {holding:?}",
                    i + 1
                );
            }
        }
        println!(
            "100 connections through one slot: cut {}, at most {worst} bytes queued for them once each slot was free (bound {bound})",
            p.watch.cut()
        );
        assert!(served(&p).await);
        drop(clients);
    })
    .await;
}

/// The service's own figures: a client with a full receive buffer that never reads a 70 KiB
/// answer, but asks for a 404 every 5 s, so the HTTP cycle never waits on a write or idles for a
/// head deadline. The bytes in the kernel's queue are judged all the same: it is cut within a
/// monitor step of falling a floor behind the floor rate, counted from its request with what its
/// kernel took carried, (taken + 16 KiB) / 1,638.4 B/s.
#[tokio::test]
async fn a_client_that_never_reads_but_keeps_asking_is_cut_a_floor_behind() {
    watchdog(async {
        let p = start(
            false,
            Limits {
                watch: Some(Arc::new(Watch::default())),
                ..Limits::new(1)
            },
        )
        .await;
        let mut c = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
        let me = c.local_addr().unwrap().port();
        let raw = raw_handle(&c);
        c.write_all(get("/ironrdp_web.js", false).as_bytes())
            .await
            .unwrap();
        let asked = Instant::now();
        let trickle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if c.write_all(get("/nope", false).as_bytes()).await.is_err() {
                    return;
                }
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        let rows = kernel_rows(p.addr.port(), &[me]);
        let took = received(raw);
        let bound = floor_release(Pace::STANDARD, took);
        let left = (asked + bound + SLACK).saturating_duration_since(Instant::now());
        let ended = p.watch.until(left, |w| w.ended() >= 1).await;
        trickle.abort();
        println!(
            "trickling client: proxy side at 1 s {rows:?}; its kernel took {took} bytes; released {ended} at {:?} after its request (the floor's release {bound:?}), cut {}",
            asked.elapsed(),
            p.watch.cut()
        );
        assert!(
            ended,
            "kept its slot {:?} after its request, the floor's release being {bound:?}",
            asked.elapsed()
        );
        assert_eq!(p.watch.cut(), 1, "the release was not the floor's cut");
        assert!(served(&p).await, "the next client was not served");
    })
    .await;
}

/// The lease is absolute: a client reading the large answer at three times the floor is still
/// reading it at the lease, and the connection is aborted there, its slot back within slack.
#[tokio::test]
async fn a_reader_above_the_floor_is_aborted_at_the_lease() {
    watchdog(async {
        let p = start(false, limits(1)).await;
        let mut c = tcp(p.addr, Some(16 * 1024)).await.unwrap();
        let accepted = Instant::now();
        c.write_all(get(WASM, false).as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 2400];
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        let mut got = 0usize;
        let outcome = loop {
            tick.tick().await;
            match c.read(&mut buf).await {
                Ok(0) => break "a graceful close".to_owned(),
                Ok(n) => got += n,
                Err(e) => break e.to_string(),
            }
            if accepted.elapsed() > LEASE * 10 {
                break "still open".to_owned();
            }
        };
        let closed = accepted.elapsed();
        let back = p.watch.until(SLACK, |w| w.ended() >= 1).await;
        println!(
            "reader at 24 KiB/s, lease {LEASE:?}: {outcome} at {closed:?} after {got} bytes; slot back {back} at {:?}; cut {}",
            accepted.elapsed(),
            p.watch.cut()
        );
        assert!(
            closed <= LEASE + SLACK,
            "open {closed:?} after accept, its lease being {LEASE:?}"
        );
        assert_ne!(outcome, "a graceful close", "the lease did not abort it");
        assert_eq!(p.watch.cut(), 0, "the close was the floor's, not the lease's");
        assert!(back && accepted.elapsed() <= LEASE + SLACK, "the slot came back late");
        assert_eq!(p.watch.slots(), Some((1, 1)));
    })
    .await;
}

/// A router with a 200 KiB answer and a route whose handler panics, through the real accept loop.
async fn start_panicking(limits: Limits) -> Proxy {
    use axum::routing::get as route;
    let router = axum::Router::new()
        .route("/big", route(|| async { vec![b'x'; 200 * 1024] }))
        .route(
            "/panic",
            route(|| async {
                if std::hint::black_box(true) {
                    panic!("an injected panic in the connection's task");
                }
                "unreached"
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let watch = limits.watch.clone().unwrap();
    tokio::spawn(accept_loop(
        listener,
        None,
        router,
        limits,
        std::future::pending(),
    ));
    Proxy {
        addr,
        watch,
        app: test_app(),
        https: false,
    }
}

/// Eight clients through one slot each ask for 200 KiB, read nothing, then hit a route that
/// panics, so the task serving the connection dies with the answer in the kernel's queue. The
/// monitor still holds the slot until the queue is gone: once each slot is free, the kernel holds
/// no more than the send buffer times max_connections for the clients let go, and none of their
/// sockets holds bytes.
#[tokio::test]
async fn a_panic_in_the_connection_task_leaves_no_queue_outside_a_slot() {
    watchdog(async {
        let p = start_panicking(unleased()).await;
        let bound = kernel_send_buffer().await;
        let (mut clients, mut ports) = (Vec::new(), Vec::new());
        for i in 0..8 {
            let mut c = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
            ports.push(c.local_addr().unwrap().port());
            let raw = raw_handle(&c);
            c.write_all(get("/big", false).as_bytes()).await.unwrap();
            let asked = Instant::now();
            tokio::time::sleep(Duration::from_millis(300)).await;
            c.write_all(get("/panic", false).as_bytes()).await.unwrap();
            // The slot itself, not the count of ended connections: a task that panics never
            // reports its end. The floor releases it once the client is a floor behind, counted
            // from its request with what its kernel took carried.
            while p.watch.slots() != Some((1, 1))
                && asked.elapsed() < floor_release(PACE, received(raw)) + SLACK
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(p.watch.slots(), Some((1, 1)), "connection {i} kept its slot");
            clients.push(c);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rows = kernel_rows(p.addr.port(), &ports);
        let queued: usize = rows.iter().map(|r| r.2).sum();
        let holding: Vec<_> = rows
            .iter()
            .filter(|r| r.2 > 0 || HOLDING.contains(&r.1.as_str()))
            .collect();
        println!(
            "8 panicking connections through one slot: cut {}; the kernel holds {queued} bytes for them (bound {bound}); {rows:?}",
            p.watch.cut()
        );
        assert!(queued <= bound, "{queued} bytes queued outside a slot");
        assert!(holding.is_empty(), "sockets let go still hold bytes: {holding:?}");
        assert_eq!(p.watch.slots(), Some((1, 1)));
        drop(clients);
    })
    .await;
}

/// The success control for the close: a client reading at twice the floor gets the whole answer,
/// then a graceful close, after the kernel's queue has drained.
async fn drained(https: bool) {
    const FINE: Pace = Pace {
        floor_bytes: 64 * 1024,
        window: Duration::from_secs(1),
        teardown: Duration::from_secs(1),
    };
    let p = start(
        https,
        Limits {
            pace: FINE,
            ..unleased()
        },
    )
    .await;
    let t = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
    let port = t.local_addr().unwrap().port();
    let mut c: Box<dyn Io> = if https {
        let name = ServerName::try_from("localhost").unwrap();
        Box::new(tls_connector().connect(name, t).await.unwrap())
    } else {
        Box::new(t)
    };
    c.write_all(get("/notices.html", true).as_bytes())
        .await
        .unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 12 * 1024];
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // 12 KiB every 100 ms: 120 KiB/s, near twice the floor.
    let end: std::io::Result<()> = 'read: loop {
        tick.tick().await;
        let mut filled = 0;
        while filled < buf.len() {
            match c.read(&mut buf[filled..]).await {
                Ok(0) => {
                    got.extend_from_slice(&buf[..filled]);
                    break 'read Ok(());
                }
                Ok(n) => filled += n,
                Err(e) => {
                    got.extend_from_slice(&buf[..filled]);
                    break 'read Err(e);
                }
            }
        }
        got.extend_from_slice(&buf);
    };
    let text = String::from_utf8_lossy(&got[..got.len().min(2048)]).to_string();
    let head_end = got
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("no head")
        + 4;
    let length: usize = text
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(|v| v.trim().parse().unwrap())
        })
        .expect("no length");
    println!(
        "https {https}: read {} of {} body bytes in {:?}, then {end:?}; cut {}",
        got.len() - head_end,
        length,
        started.elapsed(),
        p.watch.cut()
    );
    assert_eq!(got.len() - head_end, length, "the answer was not whole");
    assert!(end.is_ok(), "the close was not graceful: {end:?}");
    assert_eq!(p.watch.cut(), 0);
    assert!(p.watch.until(SLACK, |w| w.ended() >= 1).await);
    // The FIN left behind once the slot is free: the client keeps its end open, so the proxy's
    // socket waits in FIN_WAIT_2 holding nothing.
    let rows = kernel_rows(p.addr.port(), &[port]);
    println!("after the graceful close, with the slot free: {rows:?}");
    assert!(
        rows.iter()
            .all(|r| r.2 == 0 && !HOLDING.contains(&r.1.as_str())),
        "{rows:?}"
    );
}

#[tokio::test]
async fn a_reader_above_the_floor_gets_the_whole_answer_and_a_graceful_close_over_http() {
    watchdog(drained(false)).await;
}

#[tokio::test]
async fn a_reader_above_the_floor_gets_the_whole_answer_and_a_graceful_close_over_https() {
    watchdog(drained(true)).await;
}

/// The lease follows the latest request: after signed-in requests, an anonymous one starts it
/// again, and the connection is closed one lease after it however busy.
#[tokio::test]
async fn an_anonymous_request_after_a_signed_in_one_restarts_the_lease() {
    watchdog(async {
        let app = test_app();
        let (_, cookie) = signed_in(&app, "jdoe");
        let p = start_with(app, false, limits(1)).await;
        let mut c = open(&p, None).await.unwrap();
        let ended = busy(&mut c, "/api/me", Some(&cookie), LEASE * 2).await;
        assert_eq!(ended, None, "a signed-in connection was closed");
        let ended = busy(&mut c, "/theme.js", None, LEASE + SLACK).await;
        println!("anonymous requests after signed-in ones: closed after {ended:?}");
        let ended = ended.expect("the lease did not start again");
        assert!(
            ended >= LEASE - Duration::from_millis(500) && ended <= LEASE + Duration::from_secs(1),
            "closed {ended:?} after the first anonymous request, the lease being {LEASE:?}"
        );
        released(&p, "lease restarted").await;
    })
    .await;
}

/// The kernel's counters for the socket `raw`, as printed by `lossy_link_measurement`.
#[cfg(windows)]
fn raw_counters(raw: u64) -> String {
    use windows_sys::Win32::Networking::WinSock::{TCP_INFO_v0, WSAIoctl, SIO_TCP_INFO};
    let version: u32 = 0;
    let mut info = TCP_INFO_v0::default();
    let mut returned = 0u32;
    // SAFETY: as in `pace::figures`: a 4-byte version in, a TCP_INFO_v0 of the size given out.
    let rc = unsafe {
        WSAIoctl(
            raw as usize,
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
    format!(
        "rc {rc} BytesOut {} BytesRetrans {} BytesInFlight {} acknowledged {} TimeoutEpisodes {} FastRetrans {} DupAcksIn {} BytesReordered {} SndWnd {}",
        info.BytesOut,
        info.BytesRetrans,
        info.BytesInFlight,
        info.BytesOut
            .saturating_sub(u64::from(info.BytesRetrans) + u64::from(info.BytesInFlight)),
        info.TimeoutEpisodes,
        info.FastRetrans,
        info.DupAcksIn,
        info.BytesReordered,
        info.SndWnd
    )
}

#[cfg(target_os = "linux")]
fn raw_counters(raw: u64) -> String {
    // SAFETY: as in `pace::figures`: tcp_info is plain data, written up to its size.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            raw as i32,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            std::ptr::from_mut(&mut info).cast(),
            &mut len,
        )
    };
    format!(
        "rc {rc} bytes_sent {} bytes_retrans {} bytes_acked {} unacked_segments {} total_retrans_segments {}",
        info.tcpi_bytes_sent,
        info.tcpi_bytes_retrans,
        info.tcpi_bytes_acked,
        info.tcpi_unacked,
        info.tcpi_total_retrans
    )
}

#[cfg(windows)]
fn raw_handle(s: &TcpStream) -> u64 {
    use std::os::windows::io::AsRawSocket;
    s.as_raw_socket()
}

#[cfg(target_os = "linux")]
fn raw_handle(s: &TcpStream) -> u64 {
    use std::os::fd::AsRawFd;
    s.as_raw_fd() as u64
}

/// What a client's kernel has received from the proxy on the socket `raw`, by its own count: at
/// least what the proxy's kernel has seen it acknowledge.
#[cfg(windows)]
fn received(raw: u64) -> u64 {
    use windows_sys::Win32::Networking::WinSock::{TCP_INFO_v0, WSAIoctl, SIO_TCP_INFO};
    let version: u32 = 0;
    let mut info = TCP_INFO_v0::default();
    let mut returned = 0u32;
    // SAFETY: as in `pace::figures`: a 4-byte version in, a TCP_INFO_v0 of the size given out.
    let rc = unsafe {
        WSAIoctl(
            raw as usize,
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
    assert_eq!(rc, 0, "SIO_TCP_INFO on the client's socket");
    info.BytesIn
}

#[cfg(target_os = "linux")]
fn received(raw: u64) -> u64 {
    // SAFETY: as in `pace::figures`: tcp_info is plain data, written up to its size.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `info`, which is that large.
    let rc = unsafe {
        libc::getsockopt(
            raw as i32,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            std::ptr::from_mut(&mut info).cast(),
            &mut len,
        )
    };
    let needed = std::mem::offset_of!(libc::tcp_info, tcpi_bytes_received) + 8;
    assert!(
        rc == 0 && len as usize >= needed,
        "TCP_INFO on the client's socket"
    );
    info.tcpi_bytes_received
}

/// A measurement across a real link, not run by default: connects to the reader at
/// `WEB_ACCESS_LOSSY_PEER`, writes as fast as the socket takes it for `WEB_ACCESS_LOSSY_SECS`
/// (default 90) through the stream and monitor an accepted connection has, at the standard pace
/// and with no lease, and prints the kernel's counters each second. The reader reads above the
/// floor, so the monitor must not cut it, whatever the link loses.
#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
#[ignore = "needs a reader across a lossy link"]
async fn lossy_link_measurement() {
    use crate::monitor::Monitor;
    let peer: SocketAddr = std::env::var("WEB_ACCESS_LOSSY_PEER")
        .expect("WEB_ACCESS_LOSSY_PEER")
        .parse()
        .unwrap();
    let secs = std::env::var("WEB_ACCESS_LOSSY_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(90);
    let stream = TcpStream::connect(peer).await.unwrap();
    tune_accepted(&stream, crate::socket::SOCKET_SEND_BUFFER_BYTES).unwrap();
    let raw = raw_handle(&stream);
    let watch = Arc::new(Watch::default());
    let (monitor, watched) = Monitor::new(
        &stream,
        crate::pace::Acks::enable(&stream).unwrap(),
        crate::socket::Slot::default(),
        None,
        Pace::STANDARD,
        Some(Arc::clone(&watch)),
        peer,
    )
    .unwrap();
    let (ledger, holders) = (Arc::clone(&watched.ledger), watched.holders.clone());
    let mut paced = Paced::monitored(
        crate::socket::Socket::new(stream, crate::socket::Slot::default()),
        Pace::STANDARD,
        Some(Arc::clone(&watch)),
        Arc::clone(&ledger),
        watched.hold,
    );
    let writer = tokio::spawn(async move {
        let chunk = vec![7u8; 16 * 1024];
        loop {
            if let Err(e) = paced.write_all(&chunk).await {
                return e.to_string();
            }
        }
    });
    holders.add(writer.abort_handle());
    let monitor = tokio::spawn(monitor.run());
    let started = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    while started.elapsed() < Duration::from_secs(secs) && !monitor.is_finished() {
        tick.tick().await;
        println!(
            "LOSSY t={:>3}s written {} {}",
            started.elapsed().as_secs(),
            ledger.written(),
            raw_counters(raw)
        );
    }
    let ended = monitor.is_finished();
    println!(
        "LOSSY end at {:?}: monitor ended {ended}, cuts {}, writer finished {}",
        started.elapsed(),
        watch.cut(),
        writer.is_finished()
    );
    writer.abort();
    drop(watched.lease);
    assert!(
        !ended && watch.cut() == 0,
        "a reader above the floor was cut"
    );
}

/// The send buffer every accepted socket is given, read back: changed from what the socket was
/// accepted with, and at most the published figure.
#[tokio::test]
async fn an_accepted_socket_has_its_send_buffer_set() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let before = socket2::SockRef::from(&accepted)
        .send_buffer_size()
        .unwrap();
    tune_accepted(&accepted, crate::socket::SOCKET_SEND_BUFFER_BYTES).unwrap();
    let after = socket2::SockRef::from(&accepted)
        .send_buffer_size()
        .unwrap();
    println!(
        "send buffer: {before} bytes as accepted, {after} once set to {}",
        crate::socket::SOCKET_SEND_BUFFER_BYTES
    );
    // What the kernel reports is the published figure, or less where Linux's net.core.wmem_max
    // caps what is set.
    assert_ne!(after, before, "the send buffer was left as accepted");
    assert!(after <= crate::socket::SOCKET_SEND_BUFFER_BYTES, "{after}");
}

/// What the kernel holds for a client that never reads, measured in the kernel's own table for
/// the proxy's side of the connection, apart from the setting.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_never_reading_client_holds_at_most_the_send_buffer_in_the_kernel() {
    watchdog(async {
        let p = start(
            false,
            Limits {
                pace: Pace::STANDARD,
                ..limits(1)
            },
        )
        .await;
        let mut c = tcp(p.addr, Some(CLIENT_RCVBUF)).await.unwrap();
        let client_port = c.local_addr().unwrap().port();
        c.write_all(get(WASM, false).as_bytes()).await.unwrap();
        assert!(
            p.watch
                .until(Duration::from_secs(20), |w| w.stalled() >= 1)
                .await
        );
        // Let what the socket took drain into the kernel's queues.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
        let port =
            |field: &str| u16::from_str_radix(field.rsplit(':').next().unwrap(), 16).unwrap();
        let queued = table
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .find(|f| port(f[1]) == p.addr.port() && port(f[2]) == client_port)
            .map(|f| usize::from_str_radix(f[4].split(':').next().unwrap(), 16).unwrap())
            .expect("the proxy's side of the connection is not in /proc/net/tcp");
        let reported = kernel_send_buffer().await;
        println!(
            "the kernel holds {queued} bytes queued for the client (send buffer reported as {reported})"
        );
        assert!(
            queued <= reported && reported <= crate::socket::SOCKET_SEND_BUFFER_BYTES,
            "{queued} queued, {reported} reported"
        );
        drop(c);
    })
    .await;
}

/// A config in a scratch data directory with `max_connections`, as its path.
#[cfg(unix)]
fn scratch_config(max_connections: usize) -> String {
    let dir = std::env::temp_dir().join(format!(
        "web-access-test-{}",
        &crate::auth::random_token()[..12]
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    std::fs::write(
        &path,
        format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\nadmins = [\"boss\"]\nallow_local_accounts = true\nmax_connections = {max_connections}\n[tls]\nverify = \"insecure\"\n",
            dir.to_string_lossy()
        ),
    )
    .unwrap();
    path.to_string_lossy().into_owned()
}

/// Under a hard limit of 512 descriptors, `max_connections = 1024` (4,224 needed) is refused with
/// the setting named, and 64 (320 needed) starts. Each runs in a child of this test binary, since a
/// lowered hard limit cannot be raised again.
#[cfg(unix)]
#[test]
fn a_descriptor_limit_below_what_max_connections_needs_refuses_to_start() {
    const CHILD: &str = "WEB_ACCESS_DESCRIPTOR_CHILD";
    const NAME: &str =
        "availability::a_descriptor_limit_below_what_max_connections_needs_refuses_to_start";
    if let Ok(max) = std::env::var(CHILD) {
        let path = scratch_config(max.parse().unwrap());
        match crate::server::serve_blocking(&path, async {}, || {}) {
            Ok(()) => println!("CHILD started"),
            Err(e) => println!("CHILD refused: {e}"),
        }
        return;
    }
    for (max, refused) in [(1024, true), (64, false)] {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg("ulimit -n 512 && exec \"$0\" \"$@\"")
            .arg(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, max.to_string())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        // The harness prints the test's name ahead of its output, on the same line.
        let line = text
            .lines()
            .find_map(|l| l.find("CHILD ").map(|at| &l[at..]))
            .unwrap_or_else(|| panic!("the child said nothing: {text}"));
        println!("max_connections = {max} under 512 descriptors: {line}");
        if refused {
            assert!(line.starts_with("CHILD refused"), "{line}");
            assert!(line.contains("max_connections = 1024"), "{line}");
            assert!(line.contains("4224"), "{line}");
        } else {
            assert_eq!(line, "CHILD started");
        }
    }
}
