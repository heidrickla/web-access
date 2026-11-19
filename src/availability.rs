//! Availability over live sockets on loopback: the write floor, the close's deadline, the head
//! deadline, the lease on anonymous connections, the socket send buffer and the descriptor check,
//! each through the real accept loop where the accept loop is what holds the resource.
//!
//! The clock starts once the proxy is seen in the state under test (a write waiting on a full
//! socket, a connection admitted), never at an earlier step, and release is shown by the slot
//! coming back and a following client being served. Short windows are injected through `Limits`;
//! `a_reader_at_twice_the_standard_floor_keeps_its_connection` runs `Pace::STANDARD` itself.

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

async fn watchdog<F: std::future::Future<Output = ()>>(test: F) {
    tokio::time::timeout(WATCHDOG, test)
        .await
        .expect("the test outran its watchdog");
}

/// A PEM pair made for the tests with openssl; it protects nothing.
fn test_acceptor() -> tokio_rustls::TlsAcceptor {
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
    let t = tcp(p.addr, rcvbuf).await?;
    if p.https {
        let name = ServerName::try_from("localhost").unwrap();
        Ok(Box::new(tls_connector().connect(name, t).await?))
    } else {
        Ok(Box::new(t))
    }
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

/// The proxy holds the only slot for a client that stopped reading, gives it back within a window
/// of backpressure, and serves the next client.
async fn release_after_backpressure(p: &Proxy, what: &str) {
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
    assert!(
        p.watch.until(PACE.window + SLACK, |w| w.ended() >= 1).await,
        "{what}: still held {:?} after backpressure began",
        stalled.elapsed()
    );
    let took = stalled.elapsed();
    println!("{what}: released {took:?} after backpressure began");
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
    let mut c = open(&p, Some(CLIENT_RCVBUF)).await.unwrap();
    c.write_all(get(WASM, false).as_bytes()).await.unwrap();
    release_after_backpressure(&p, &format!("large response, https {https}")).await;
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
    let c = open(&p, Some(CLIENT_RCVBUF)).await.unwrap();
    let (_unread, mut tx) = tokio::io::split(c);
    let requests = get("/api/sign-in-methods", false).repeat(4000);
    let writer = tokio::spawn(async move {
        let _ = tx.write_all(requests.as_bytes()).await;
        tx
    });
    release_after_backpressure(&p, &format!("normal route, https {https}")).await;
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

/// The success control on the same path: a client reading well above the floor keeps its
/// connection through three windows of backpressure.
async fn above_the_floor(https: bool, pace: Pace, read: usize, every: Duration, windows: u32) {
    let p = start(https, steady(pace)).await;
    let mut c = open(&p, Some(CLIENT_RCVBUF)).await.unwrap();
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
    while started.elapsed() < pace.window * windows {
        tick.tick().await;
        let n = c.read(&mut buf).await.expect("the connection was cut");
        assert!(n > 0, "closed after {got} bytes, {:?}", started.elapsed());
        got += n;
    }
    let rate = got as f64 / started.elapsed().as_secs_f64();
    println!(
        "https {https}: read {got} bytes in {:?}, {rate:.0} bytes/s against a floor of {} bytes/s",
        started.elapsed(),
        pace.floor_bytes as f64 / pace.window.as_secs_f64()
    );
    assert_eq!(p.watch.cut(), 0);
    assert_eq!(p.watch.ended(), 0);
}

#[tokio::test]
async fn a_reader_above_the_floor_keeps_its_connection_over_http() {
    // 4 KiB every 125 ms is 32 KiB/s, four times the floor.
    watchdog(above_the_floor(
        false,
        PACE,
        4096,
        Duration::from_millis(125),
        3,
    ))
    .await;
}

#[tokio::test]
async fn a_reader_above_the_floor_keeps_its_connection_over_https() {
    watchdog(above_the_floor(
        true,
        PACE,
        4096,
        Duration::from_millis(125),
        3,
    ))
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
    send_buffer: usize,
) -> (
    Paced<tokio_rustls::server::TlsStream<Paced<TcpStream>>>,
    tokio_rustls::client::TlsStream<TcpStream>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let raw = tcp(addr, Some(CLIENT_RCVBUF)).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    tune_accepted(&accepted, send_buffer);
    let name = ServerName::try_from("localhost").unwrap();
    let (server, client) = tokio::join!(
        test_acceptor().accept(Paced::new(accepted, pace, None)),
        tls_connector().connect(name, raw)
    );
    (Paced::closing(server.unwrap(), pace), client.unwrap())
}

/// A client that never reads the close: the bytes and close_notify rustls holds are never taken,
/// and the close ends at the floor's window instead of waiting for ever.
#[tokio::test]
async fn a_close_a_client_never_reads_ends_within_a_window() {
    watchdog(async {
        let (mut server, _client) = tls_pair(PACE, 4096).await;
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
        let (mut server, mut client) = tls_pair(pace, 4096).await;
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
const CONFIRM: [u8; 19] = [
    3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0,
];
/// An X.224 Connection Request with no cookie and no negotiation.
const REQUEST: [u8; 11] = [3, 0, 0, 11, 6, 0xE0, 0, 0, 0, 0, 0];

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

/// An established relay whose browser stops reading ends within a window of backpressure, and
/// the RDP server's connection goes with it.
#[tokio::test]
async fn a_relay_whose_browser_stops_reading_is_ended() {
    watchdog(async {
        let p = relay_proxy().await;
        let server = fake_server().await;
        let ws = relay(&p, server.port).await;
        assert_eq!(p.app.live.count(), 1);
        assert!(
            p.watch
                .until(Duration::from_secs(20), |w| w.stalled() >= 1)
                .await,
            "the relay never filled the browser's socket"
        );
        let stalled = Instant::now();
        let sent = tokio::time::timeout(PACE.window + SLACK, server.closed)
            .await
            .expect("the relay outlived its browser's backpressure")
            .unwrap();
        println!(
            "relay ended {:?} after backpressure began; the server had sent {sent} bytes",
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

/// The send buffer every accepted socket is given, read back: changed from what the socket was
/// accepted with, and at most twice the figure, which is what Linux reports for it.
#[tokio::test]
async fn an_accepted_socket_has_its_send_buffer_set() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let before = socket2::SockRef::from(&accepted)
        .send_buffer_size()
        .unwrap();
    tune_accepted(&accepted, crate::server::SOCKET_SEND_BUFFER_BYTES);
    let after = socket2::SockRef::from(&accepted)
        .send_buffer_size()
        .unwrap();
    println!(
        "send buffer: {before} bytes as accepted, {after} once set to {}",
        crate::server::SOCKET_SEND_BUFFER_BYTES
    );
    // Linux doubles what is set, after capping it at net.core.wmem_max; Windows reports it as set.
    assert_ne!(after, before, "the send buffer was left as accepted");
    assert!(
        after <= 2 * crate::server::SOCKET_SEND_BUFFER_BYTES,
        "{after}"
    );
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
        println!(
            "the kernel holds {queued} bytes queued for the client (send buffer set to {})",
            crate::server::SOCKET_SEND_BUFFER_BYTES
        );
        assert!(
            queued <= 2 * crate::server::SOCKET_SEND_BUFFER_BYTES,
            "{queued}"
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

/// Under a hard limit of 512 descriptors, `max_connections = 1024` (4,160 needed) is refused with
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
            assert!(line.contains("4160"), "{line}");
        } else {
            assert_eq!(line, "CHILD started");
        }
    }
}
