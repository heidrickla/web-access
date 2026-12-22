//! The session: admission, the RDCleanPath handshake, then bytes.
//!
//! The proxy performs the X.224 exchange and the TLS handshake on the client's behalf, hands back
//! the server's certificate chain so the CLIENT can judge who it reached, and then moves bytes
//! until one side stops. With file scanning on (`scan`), it reads the clipboard channel and holds
//! files until they are scanned; every other byte it moves as it arrived.
//!
//! The connection is registered in the live registry at upgrade, before anything is read, so it can
//! be ended at every stage: while the client has not yet sent its request, during admission, while
//! the server is being reached, and once bytes flow.

use crate::app::App;
use crate::config::{Tls, VerifyMode};
use crate::pace::{Paced, Pacing};
use crate::policy::{resolve, Denied, PolicyError};
use crate::resolve::resolve_one;
use crate::socket::{Slot, Socket};
use crate::store::{now, Server, ServerCert, User};

use futures_util::{SinkExt, StreamExt};
use ironrdp_pdu::nego::{ConnectionConfirm, SecurityProtocol};
use ironrdp_rdcleanpath::{RDCleanPath, RDCleanPathPdu};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{info, warn};

/// A TPKT header is four bytes and carries the total length of the unit in bytes 2..4, big endian.
/// The X.224 connection confirm is one such unit and must be read whole before TLS begins.
const TPKT_HEADER: usize = 4;
const TPKT_MAX: usize = 65535;

/// Deadlines for setting a session up. Once bytes flow there is none: a desktop can sit idle.
const FIRST_MESSAGE: Duration = Duration::from_secs(30);
const NAME_RESOLUTION: Duration = Duration::from_secs(10);
const SERVER_CONNECT: Duration = Duration::from_secs(10);
const SERVER_HANDSHAKE: Duration = Duration::from_secs(20);

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// Boxed: tungstenite's error is large enough to bloat every `Result` that carries this type.
    #[error("websocket: {0}")]
    WebSocket(Box<tokio_tungstenite::tungstenite::Error>),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("the first message was not an RDCleanPath request")]
    NotARequest,
    #[error("refused")]
    Refused,
    #[error("tls: {0}")]
    Tls(String),
    #[error("timed out {0}")]
    Timeout(&'static str),
    #[error("the server refused the security protocols the client asked for")]
    Negotiation,
    #[error("clipboard: {0}")]
    Clipboard(String),
}

impl From<tokio_tungstenite::tungstenite::Error> for SessionError {
    fn from(e: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(e))
    }
}

/// Why admission refused a connection. Logged; the client sees one refusal shape for all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    TicketUnknown,
    TicketOtherUser,
    SignInEnded,
    NoSuchServer,
    NotAssigned,
    WrongServer,
    Store,
    Superseded,
}

impl Refusal {
    fn detail(self) -> &'static str {
        match self {
            Refusal::Superseded => "the database was replaced after the connection opened",
            Refusal::TicketUnknown => "connect ticket unknown, spent or expired",
            Refusal::TicketOtherUser => "connect ticket belongs to another user",
            Refusal::SignInEnded => "the sign-in session has ended",
            Refusal::NoSuchServer => "no such server",
            Refusal::NotAssigned => "not assigned to this user",
            Refusal::WrongServer => "ticket was minted for a different server",
            Refusal::Store => "store error during admission",
        }
    }
}

/// One RDP session for a signed-in user.
pub struct Session<'a> {
    pub slot: Slot,
    pub app: &'a App,
    pub user: &'a User,
    /// The sign-in session the WebSocket was opened under, re-checked at admission.
    pub token_hash: &'a [u8],
    pub peer: SocketAddr,
    /// This connection's entry in the live registry, made at upgrade.
    pub live_id: u64,
    /// The browser connection's pace, which the leg to the server is held to as well.
    pub pacing: Pacing,
}

/// How RDP servers' certificates are checked: the CA bundle, and for each server the certificate
/// an administrator trusted for it alone.
pub struct TlsSetup {
    /// Under `verify = "ca"` alone.
    ca: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    pub mode: VerifyMode,
}

/// Where a handshake leaves the certificate it refused.
pub type Refused = Arc<std::sync::Mutex<Option<Vec<u8>>>>;

impl TlsSetup {
    /// The TLS client for one server, given the SHA-256 of the certificate trusted for it alone.
    pub fn connector(
        &self,
        pinned: Option<[u8; 32]>,
    ) -> Result<(TlsConnector, Refused), SessionError> {
        let refused = Refused::default();
        let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> = match self.mode {
            VerifyMode::Ca | VerifyMode::Approve => Arc::new(trust::CaOrPinned {
                ca: self.ca.clone(),
                pinned,
                refused: Arc::clone(&refused),
            }),
            VerifyMode::Insecure => Arc::new(insecure::AcceptAny),
        };
        let config = crate::tls::client_builder()
            .map_err(|e| SessionError::Tls(format!("TLS provider: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok((TlsConnector::from(Arc::new(config)), refused))
    }
}

impl Session<'_> {
    /// Run until either side stops or `ended` fires: revocation, sign-out, the assignment or server
    /// removed, or an import. Whatever happens, the registry entry is removed.
    pub async fn run<S>(
        &self,
        ws: WebSocketStream<S>,
        ended: oneshot::Receiver<()>,
    ) -> Result<(), SessionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let outcome = tokio::select! {
            r = self.serve(ws) => r,
            _ = ended => {
                info!(peer = %self.peer, subject = %self.user.username, "connection ended by revocation, sign-out, unassignment or import");
                Ok(())
            }
        };
        if let Some(e) = self.app.live.remove(self.live_id) {
            record_end(self.app, &e).await;
        }
        info!(peer = %self.peer, subject = %self.user.username, "connection closed");
        outcome
    }

    /// Record the opening in the database the connection was admitted from, and read the
    /// certificate an administrator trusted for this server alone, as its SHA-256. Refused, and
    /// nothing written, when an import has replaced that database since admission.
    async fn record_open(
        &self,
        target: &Server,
        addr: SocketAddr,
    ) -> Result<Option<[u8; 32]>, Refusal> {
        let _shared = self.app.gate.read().await;
        if self.app.live.generation_of(self.live_id) != Some(self.app.generation()) {
            return Err(Refusal::Superseded);
        }
        // Unreadable, the server is checked against the CA bundle alone: it can only refuse more.
        let pinned = match self.app.store.server_cert(target.id) {
            Ok(Some(ServerCert {
                pinned: Some(der), ..
            })) => Some(crate::certs::sha256(&der)),
            Ok(_) => None,
            Err(e) => {
                warn!(target = %target.name, error = %e, "could not read the certificate trusted for this server");
                None
            }
        };
        self.app.store.audit(
            &self.user.username,
            "session.open",
            &format!("{} ({} -> {addr})", target.name, target.host),
        );
        Ok(pinned)
    }

    /// Keep the certificate the server presented and the handshake refused, so an administrator
    /// can read it and trust it for this server. Nothing is kept in a database an import replaced.
    async fn keep_refused(&self, target: &Server, der: &[u8]) {
        let sha256 = crate::certs::fingerprint(&crate::certs::sha256(der));
        let (peer, subject) = (self.peer, self.user.username.as_str());
        if !crate::certs::usable(der) {
            warn!(%peer, %subject, target = %target.name, %sha256,
                "the server's certificate was refused and cannot be trusted by its digest: it is not an X.509 v3 certificate");
            return;
        }
        let _shared = self.app.gate.read().await;
        if self.app.live.generation_of(self.live_id) != Some(self.app.generation()) {
            return;
        }
        match self
            .app
            .store
            .server_cert_seen(target.id, &target.host, target.port, der)
        {
            Ok(()) => warn!(%peer, %subject, target = %target.name, %sha256,
                "the server's certificate is not trusted; an administrator can trust it for this server"),
            Err(e) => warn!(%peer, %subject, target = %target.name, %sha256, error = %e,
                "could not keep the refused certificate"),
        }
    }

    /// The admission decision, under the import gate so it cannot straddle a database swap. The
    /// connection was registered before this, so a revocation at any later moment still reaches it.
    pub async fn admit(&self, target_id: &str, proxy_auth: &str) -> Result<Server, Refusal> {
        let _gate = self.app.gate.read().await;
        // Identities read before an import mean nothing after it.
        if self.app.live.generation_of(self.live_id) != Some(self.app.generation()) {
            return Err(Refusal::Superseded);
        }
        // THE DESTINATION FIELD CARRIES A SERVER ID, NOT AN ADDRESS. The ticket must have been
        // minted for this user and this server, and is spent here whatever happens next.
        let ticket = match self.app.tickets.redeem(proxy_auth) {
            Some(t) if t.user_id == self.user.id => t,
            Some(_) => return Err(Refusal::TicketOtherUser),
            None => return Err(Refusal::TicketUnknown),
        };
        self.app.live.set_server(self.live_id, ticket.server_id);
        // The sign-in the WebSocket was opened under must still be live, or a ticket minted before
        // a revocation or a sign-out would still connect.
        match self.app.store.session_user(self.token_hash, now()) {
            Ok(Some(u)) if u.id == self.user.id => {}
            Ok(_) => return Err(Refusal::SignInEnded),
            Err(_) => return Err(Refusal::Store),
        }
        let target = match resolve(&self.app.store, self.user.id, target_id) {
            Ok(t) if t.id == ticket.server_id => t,
            Ok(_) => return Err(Refusal::WrongServer),
            Err(PolicyError::Denied(Denied::NoSuchTarget)) => return Err(Refusal::NoSuchServer),
            Err(PolicyError::Denied(Denied::NotPermitted)) => return Err(Refusal::NotAssigned),
            Err(PolicyError::Store(_)) => return Err(Refusal::Store),
        };
        // The rows the session's end is recorded against, told apart from later rows that reuse
        // their ids.
        let rows = match self.app.store.incarnations(self.user.id, target.id) {
            Ok(Some(rows)) => rows,
            Ok(None) => return Err(Refusal::NoSuchServer),
            Err(_) => return Err(Refusal::Store),
        };
        self.app.live.set_incarnations(self.live_id, rows);
        Ok(target)
    }

    async fn serve<S>(&self, mut ws: WebSocketStream<S>) -> Result<(), SessionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let peer = self.peer;
        let subject = self.user.username.as_str();

        // 1. The client's RDCleanPath request, within a deadline.
        let first = match timeout(FIRST_MESSAGE, first_binary(&mut ws)).await {
            Ok(Ok(Some(b))) => b,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(SessionError::Timeout("waiting for the client's request")),
        };
        let pdu = RDCleanPathPdu::from_der(&first).map_err(|_| SessionError::NotARequest)?;
        let (target_id, proxy_auth, x224) =
            match pdu.into_enum().map_err(|_| SessionError::NotARequest)? {
                RDCleanPath::Request {
                    destination,
                    proxy_auth,
                    x224_connection_request,
                    ..
                } => (destination, proxy_auth, x224_connection_request),
                RDCleanPath::Response { .. }
                | RDCleanPath::GeneralErr(_)
                | RDCleanPath::NegotiationErr { .. } => return Err(SessionError::NotARequest),
            };

        // 2. Admission.
        let target = match self.admit(&target_id, &proxy_auth).await {
            Ok(t) => t,
            Err(r) => {
                warn!(%peer, %subject, target = %target_id, detail = r.detail(), "refused");
                return self.refuse(ws).await;
            }
        };

        // From here the user is admitted to this server, so a failure is told as it is.
        let addr = match timeout(NAME_RESOLUTION, resolve_one(&target.host, target.port)).await {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => {
                warn!(%peer, %subject, target = %target.name, error = %e, "resolution failed, failing closed");
                let pdu = match e {
                    crate::resolve::ResolveError::Ambiguous { .. } => {
                        RDCleanPathPdu::new_general_error()
                    }
                    _ => RDCleanPathPdu::new_wsa_error(WSAHOST_NOT_FOUND),
                };
                return self.fail(ws, pdu, SessionError::Refused).await;
            }
            Err(_) => {
                warn!(%peer, %subject, target = %target.name, "resolution timed out, failing closed");
                let pdu = RDCleanPathPdu::new_wsa_error(WSAHOST_NOT_FOUND);
                return self
                    .fail(
                        ws,
                        pdu,
                        SessionError::Timeout("resolving the server's name"),
                    )
                    .await;
            }
        };

        let pinned = match self.record_open(&target, addr).await {
            Ok(pinned) => pinned,
            Err(r) => {
                warn!(%peer, %subject, target = %target.name, detail = r.detail(), "refused");
                return self.refuse(ws).await;
            }
        };
        // Name AND address, together, because they are the two halves of "which machine was this".
        info!(
            %peer, %subject, target = %target.name,
            host = %target.host, %addr, verify = ?self.app.target_tls.mode,
            pinned = pinned.is_some(), "opening session"
        );

        // 3 and 4. X.224 in the clear, then TLS. A network failure goes back to the client as its
        //    Windows socket error and a certificate refusal as its TLS alert, so the page can say
        //    "server unreachable" instead of asking for a password again.
        let (tls, confirm) = match self.reach(addr, x224.as_bytes(), &target, pinned).await {
            Ok(reached) => reached,
            Err(unreached) => {
                let (pdu, e) = *unreached;
                warn!(%peer, %subject, target = %target.name, %addr, error = %e, "could not reach the server");
                return self.fail(ws, pdu, e).await;
            }
        };

        // What the server chose decides how the stream after the handshake is framed.
        let hybrid_ex = match selected_protocol(&confirm) {
            Some(p) if p.contains(SecurityProtocol::HYBRID_EX) => true,
            Some(p) if p.intersects(SecurityProtocol::SSL | SecurityProtocol::HYBRID) => false,
            other if self.app.scan.is_some() => {
                warn!(%peer, %subject, target = %target.name, protocol = ?other,
                    "the server chose a security protocol the file scan cannot frame; refused");
                return self.refuse(ws).await;
            }
            _ => false,
        };

        let chain: Vec<Vec<u8>> = tls
            .get_ref()
            .1
            .peer_certificates()
            .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
            .unwrap_or_default();

        let response = RDCleanPathPdu::new_response(addr.ip().to_string(), confirm, chain)
            .map_err(|e| SessionError::Tls(e.to_string()))?;
        ws.send(Message::Binary(
            response
                .to_der()
                .map_err(|e| SessionError::Tls(e.to_string()))?,
        ))
        .await?;

        // 5. Bytes, both ways, until someone stops.
        self.app.live.set_established(self.live_id);
        match self.app.scan.clone() {
            None => Self::relay_raw(ws, tls).await,
            Some(scan) => {
                self.relay_scanned(ws, tls, hybrid_ex, scan, &target.name)
                    .await
            }
        }
    }

    /// With file scanning on: both directions framed, clipboard PDUs to the scan, every other unit
    /// through one ordered writer per side. All of it is part of the session's future, so ending
    /// the session ends every part.
    async fn relay_scanned<S, T>(
        &self,
        ws: WebSocketStream<S>,
        tls: T,
        hybrid_ex: bool,
        scan: Arc<crate::scan::ScanService>,
        server: &str,
    ) -> Result<(), SessionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        T: AsyncRead + AsyncWrite + Unpin,
    {
        use crate::scan::clip::{Clip, Context, Input, Output};
        use crate::scan::framing::{Framer, Unit};
        use crate::scan::route::{Route, Routed};
        use tokio::sync::mpsc;

        let clipboard = |e: &dyn std::fmt::Display| SessionError::Clipboard(e.to_string());
        let (mut ws_tx, mut ws_rx) = ws.split();
        let (mut srv_rx, mut srv_tx) = tokio::io::split(tls);
        let route = Arc::new(std::sync::Mutex::new(Route::default()));
        let (server_tx, mut server_rx) = mpsc::channel::<Vec<u8>>(64);
        let (client_tx, mut client_rx) = mpsc::channel::<Vec<u8>>(64);
        let (clip_tx, clip_rx) = mpsc::channel::<Input>(64);

        let app = self.app;
        let user_id = self.user.id;
        let username = self.user.username.clone();
        let server_name = server.to_owned();
        let settings_store = &app.store;
        let health = Arc::clone(&scan);
        let ctx = Context {
            scanner: Arc::clone(&scan.scanner),
            scan_timeout: scan.timeout,
            staging: Arc::clone(&scan.staging),
            healthy: Arc::new(move || health.healthy()),
            max_file_bytes: {
                let limit = crate::settings::read(settings_store)
                    .ok()
                    .and_then(|s| s.max_file_bytes());
                Arc::new(move || limit)
            },
            report: {
                let notices = &app.notices;
                let store = &app.store;
                Arc::new(move |r| {
                    let (text, bad) = crate::scan::notice_text(&r, &server_name);
                    notices.push(user_id, text, bad);
                    for (action, detail) in crate::scan::audit_lines(&r, &server_name) {
                        store.audit(&username, action, &detail);
                    }
                })
            },
        };
        let clip = Clip::new(ctx, Arc::clone(&route), clip_tx.clone());

        let write_server = async {
            while let Some(b) = server_rx.recv().await {
                srv_tx.write_all(&b).await?;
                srv_tx.flush().await?;
            }
            Ok::<_, SessionError>(())
        };
        let write_client = async {
            while let Some(b) = client_rx.recv().await {
                ws_tx.send(Message::Binary(b)).await?;
            }
            Ok::<_, SessionError>(())
        };
        // One reader per side: whole units, in the order they arrived, to the writer of the other
        // side, except the clipboard channel's, which go to the scan.
        let forward = |units: Vec<Unit>, from_client: bool| {
            let route = Arc::clone(&route);
            let to = if from_client {
                server_tx.clone()
            } else {
                client_tx.clone()
            };
            let clip_tx = clip_tx.clone();
            async move {
                let mut pass = Vec::new();
                for unit in units {
                    let routed = match &unit {
                        Unit::Tpkt(b) => {
                            let mut r = route.lock().unwrap_or_else(|p| p.into_inner());
                            if from_client {
                                r.read_client(b)
                            } else {
                                r.read_server(b)
                            }
                            .map_err(|e| clipboard(&e))?
                        }
                        _ => Routed::Pass,
                    };
                    match routed {
                        Routed::Pass => pass.extend_from_slice(unit.bytes()),
                        Routed::Replace(b) => pass.extend_from_slice(&b),
                        Routed::Clip(None) => {}
                        Routed::Clip(Some(whole)) => {
                            let input = if from_client {
                                Input::FromClient(whole)
                            } else {
                                Input::FromServer(whole)
                            };
                            if clip_tx.send(input).await.is_err() {
                                return Ok(false);
                            }
                        }
                    }
                }
                Ok::<_, SessionError>(pass.is_empty() || to.send(pass).await.is_ok())
            }
        };
        let read_client = async {
            let mut framer = Framer::new(false, hybrid_ex);
            while let Some(msg) = ws_rx.next().await {
                match msg? {
                    Message::Binary(b) => {
                        let units = framer.push(&b).map_err(|e| clipboard(&e))?;
                        if !forward(units, true).await? {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            Ok::<_, SessionError>(())
        };
        let read_server = async {
            let mut framer = Framer::new(true, hybrid_ex);
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = srv_rx.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let units = framer.push(&buf[..n]).map_err(|e| clipboard(&e))?;
                if !forward(units, false).await? {
                    break;
                }
            }
            Ok::<_, SessionError>(())
        };
        let scanning = {
            let server_tx = server_tx.clone();
            let client_tx = client_tx.clone();
            async move {
                clip.run(clip_rx, move |o| {
                    let server_tx = server_tx.clone();
                    let client_tx = client_tx.clone();
                    async move {
                        match o {
                            Output::ToServer(b) => server_tx.send(b).await.is_ok(),
                            Output::ToClient(b) => client_tx.send(b).await.is_ok(),
                        }
                    }
                })
                .await
                .map_err(|e| clipboard(&e))
            }
        };
        tokio::select! {
            r = read_client => r,
            r = read_server => r,
            r = write_server => r,
            r = write_client => r,
            r = scanning => r,
        }
    }

    /// With file scanning off: bytes, both ways, until someone stops. Nothing here understands RDP.
    async fn relay_raw<S>(ws: WebSocketStream<S>, tls: ServerTls) -> Result<(), SessionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut ws_tx, mut ws_rx) = ws.split();
        let (mut srv_rx, mut srv_tx) = tokio::io::split(tls);

        let to_server = async {
            while let Some(msg) = ws_rx.next().await {
                match msg? {
                    Message::Binary(b) => {
                        srv_tx.write_all(&b).await?;
                        // The TLS layer may hold part of a record until flushed.
                        srv_tx.flush().await?;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            Ok::<_, SessionError>(())
        };

        let to_client = async {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = srv_rx.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                ws_tx.send(Message::Binary(buf[..n].to_vec())).await?;
            }
            Ok::<_, SessionError>(())
        };

        tokio::select! {
            r = to_server => r,
            r = to_client => r,
        }
    }

    /// X.224, exactly as the client sent it, then TLS performed here so the client does not have
    /// to: RDCleanPath exists to remove this second encapsulation, and the chain goes back to the
    /// client so it can still judge identity. On failure, the error PDU the client should get.
    async fn reach(
        &self,
        addr: SocketAddr,
        x224: &[u8],
        target: &Server,
        pinned: Option<[u8; 32]>,
    ) -> Result<(ServerTls, Vec<u8>), Unreached> {
        let timed_out = |what| {
            Box::new((
                RDCleanPathPdu::new_wsa_error(WSAETIMEDOUT),
                SessionError::Timeout(what),
            ))
        };
        let tcp = match timeout(SERVER_CONNECT, self.slot.connect(addr)).await {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(e)) => return Err(Box::new((wsa_error(&e), e.into()))),
            Err(_) => return Err(timed_out("connecting to the server")),
        };
        if let Err(e) = tcp.tune(crate::socket::SOCKET_SEND_BUFFER_BYTES) {
            warn!(%addr, error = %e, "could not tune server connection");
            return Err(Box::new((RDCleanPathPdu::new_general_error(), e.into())));
        }
        // The leg's count of acknowledged bytes, on before its first byte; a host that refuses it
        // ends the session rather than guard the leg on another figure.
        if let Err(e) = tcp.enable_acks() {
            warn!(%addr, error = %e, "acknowledged bytes cannot be counted on the server's connection; refused");
            return Err(Box::new((RDCleanPathPdu::new_general_error(), e.into())));
        }
        // The same write guard as the browser's leg: a server that stops reading ends the relay.
        let mut tcp = Paced::new(tcp, self.pacing.pace, self.pacing.watch.clone());
        let confirm = match timeout(SERVER_HANDSHAKE, async {
            tcp.write_all(x224).await?;
            read_tpkt(&mut tcp).await
        })
        .await
        {
            Ok(Ok(confirm)) => confirm,
            Ok(Err(e)) => return Err(Box::new((wsa_error(&e), e.into()))),
            Err(_) => return Err(timed_out("waiting for the server's X.224 confirm")),
        };
        // The server's own answer goes back, so the client can say which protocol it wanted.
        if negotiation_failed(&confirm) {
            let pdu = RDCleanPathPdu::new_negotiation_error(confirm)
                .unwrap_or_else(|_| RDCleanPathPdu::new_general_error());
            return Err(Box::new((pdu, SessionError::Negotiation)));
        }
        let general =
            |e: String| Box::new((RDCleanPathPdu::new_general_error(), SessionError::Tls(e)));
        let server_name = rustls_pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| general(e.to_string()))?;
        let (connector, refused) = self
            .app
            .target_tls
            .connector(pinned)
            .map_err(|e| general(e.to_string()))?;
        match timeout(SERVER_HANDSHAKE, connector.connect(server_name, tcp)).await {
            Ok(Ok(tls)) => Ok((tls, confirm)),
            Ok(Err(e)) => {
                let kept = refused.lock().unwrap_or_else(|p| p.into_inner()).take();
                if let Some(der) = kept {
                    self.keep_refused(target, &der).await;
                }
                Err(Box::new((
                    tls_failure(&e),
                    SessionError::Tls(e.to_string()),
                )))
            }
            Err(_) => Err(timed_out("in the TLS handshake with the server")),
        }
    }

    /// One refusal shape for every denial, so the client learns nothing from which one it hit.
    async fn refuse<S>(&self, ws: WebSocketStream<S>) -> Result<(), SessionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.fail(
            ws,
            RDCleanPathPdu::new_general_error(),
            SessionError::Refused,
        )
        .await
    }

    /// Tell the client why, close, and end with `error`.
    async fn fail<S>(
        &self,
        mut ws: WebSocketStream<S>,
        pdu: RDCleanPathPdu,
        error: SessionError,
    ) -> Result<(), SessionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if let Ok(der) = pdu.to_der() {
            let _ = ws.send(Message::Binary(der)).await;
        }
        let _ = ws.close(None).await;
        Err(error)
    }
}

type ServerTls = tokio_rustls::client::TlsStream<Paced<Socket>>;

/// The security protocol the server's X.224 Connection Confirm selected.
fn selected_protocol(confirm: &[u8]) -> Option<SecurityProtocol> {
    match ironrdp_core::decode::<ironrdp_pdu::x224::X224<ConnectionConfirm>>(confirm) {
        Ok(ironrdp_pdu::x224::X224(ConnectionConfirm::Response { protocol, .. })) => Some(protocol),
        _ => None,
    }
}
/// Why a server could not be reached: the PDU for the client and the error for the log.
type Unreached = Box<(RDCleanPathPdu, SessionError)>;

/// Windows socket error codes, which RDCleanPath carries and the browser client names.
const WSAETIMEDOUT: u16 = 10060;
const WSAECONNREFUSED: u16 = 10061;
const WSAEHOSTUNREACH: u16 = 10065;
const WSAENETUNREACH: u16 = 10051;
const WSAECONNRESET: u16 = 10054;
const WSAECONNABORTED: u16 = 10053;
const WSAHOST_NOT_FOUND: u16 = 11001;

/// The Windows socket error for a failure reaching a server; a general error for one that has no
/// socket meaning.
fn wsa_error(e: &std::io::Error) -> RDCleanPathPdu {
    use std::io::ErrorKind;
    let code = match e.kind() {
        ErrorKind::ConnectionRefused => WSAECONNREFUSED,
        ErrorKind::TimedOut => WSAETIMEDOUT,
        ErrorKind::HostUnreachable => WSAEHOSTUNREACH,
        ErrorKind::NetworkUnreachable => WSAENETUNREACH,
        ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof => WSAECONNRESET,
        ErrorKind::ConnectionAborted => WSAECONNABORTED,
        _ => return RDCleanPathPdu::new_general_error(),
    };
    RDCleanPathPdu::new_wsa_error(code)
}

/// Whether an X.224 Connection Confirm carries RDP_NEG_FAILURE: after the TPKT header (4 bytes)
/// and the fixed part of the CC TPDU (7 bytes, code 0xD0), the negotiation type byte is 0x03.
fn negotiation_failed(confirm: &[u8]) -> bool {
    confirm.get(5).is_some_and(|code| code & 0xF0 == 0xD0) && confirm.get(11) == Some(&0x03)
}

/// A failed TLS handshake: its alert when TLS refused it, its socket error when the connection
/// itself failed (reset, or closed mid-handshake).
fn tls_failure(e: &std::io::Error) -> RDCleanPathPdu {
    let refused_by_tls = e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>());
    if refused_by_tls {
        RDCleanPathPdu::new_tls_error(tls_alert(e))
    } else {
        wsa_error(e)
    }
}

/// The TLS alert that names why the server's certificate or handshake was refused.
fn tls_alert(e: &std::io::Error) -> u8 {
    use rustls::CertificateError as C;
    const HANDSHAKE_FAILURE: u8 = 40;
    const BAD_CERTIFICATE: u8 = 42;
    const CERTIFICATE_REVOKED: u8 = 44;
    const CERTIFICATE_EXPIRED: u8 = 45;
    const UNKNOWN_CA: u8 = 48;
    match e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(c)) => match c {
            C::Expired
            | C::ExpiredContext { .. }
            | C::NotValidYet
            | C::NotValidYetContext { .. } => CERTIFICATE_EXPIRED,
            C::UnknownIssuer => UNKNOWN_CA,
            C::Revoked => CERTIFICATE_REVOKED,
            _ => BAD_CERTIFICATE,
        },
        Some(rustls::Error::AlertReceived(alert)) => u8::from(*alert),
        _ => HANDSHAKE_FAILURE,
    }
}

/// Record that an established session ended, for the list's Reconnect marker. Closing the TCP
/// connection is a DISCONNECT to Windows, not a sign-out: the desktop stays. Skipped when an import
/// has replaced the database since the connection opened: its ids now name other rows.
pub async fn record_end(app: &App, e: &crate::live::Ended) {
    let (true, Some(server_id), Some((user_row, server_row))) =
        (e.established, e.server_id, e.incarnations)
    else {
        return;
    };
    let _shared = app.gate.read().await;
    if e.generation != app.generation() {
        return;
    }
    if let Err(err) = app
        .store
        .session_ended(e.user_id, user_row, server_id, server_row, now())
    {
        warn!(error = %err, "could not record the session end");
    }
}

/// The first binary message, answering pings. None if the client closed first.
async fn first_binary<S>(ws: &mut WebSocketStream<S>) -> Result<Option<Vec<u8>>, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match ws.next().await {
            Some(Ok(Message::Binary(b))) => return Ok(Some(b)),
            Some(Ok(Message::Ping(p))) => ws.send(Message::Pong(p)).await?,
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(e.into()),
            None => return Ok(None),
        }
    }
}

/// Read one whole TPKT unit. A short read here would hand a truncated X.224 confirm to the client.
async fn read_tpkt<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, std::io::Error> {
    let mut head = [0u8; TPKT_HEADER];
    stream.read_exact(&mut head).await?;
    let length = u16::from_be_bytes([head[2], head[3]]) as usize;
    if !(TPKT_HEADER..=TPKT_MAX).contains(&length) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("implausible TPKT length {length}"),
        ));
    }
    let mut unit = vec![0u8; length];
    unit[..TPKT_HEADER].copy_from_slice(&head);
    stream.read_exact(&mut unit[TPKT_HEADER..]).await?;
    Ok(unit)
}

/// Build the TLS client side from config.
pub fn tls_setup(cfg: &Tls) -> Result<TlsSetup, SessionError> {
    // Built once here, so a provider that cannot be used stops the start rather than a connection.
    crate::tls::client_builder().map_err(|e| SessionError::Tls(format!("TLS provider: {e}")))?;
    let ca = match cfg.verify {
        VerifyMode::Ca => {
            let path = cfg
                .ca_bundle
                .as_ref()
                .ok_or_else(|| SessionError::Tls("ca_bundle required".into()))?;
            let pem = std::fs::read(path)
                .map_err(|e| SessionError::Tls(format!("tls.ca_bundle: reading {path}: {e}")))?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|e| SessionError::Tls(format!("{path}: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| SessionError::Tls(format!("{path}: {e}")))?;
            }
            // Without a root every server would be refused, which reads as every server down.
            if roots.is_empty() {
                return Err(SessionError::Tls(format!(
                    "tls.ca_bundle: {path} holds no certificate"
                )));
            }
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                crate::tls::provider(),
            )
            .build()
            .map_err(|e| SessionError::Tls(format!("tls.ca_bundle: {path}: {e}")))?;
            Some(verifier)
        }
        VerifyMode::Approve => None,
        VerifyMode::Insecure => {
            warn!("tls.verify = insecure: the target's certificate is NOT checked, so name resolution is the only thing deciding which machine this reaches");
            None
        }
    };
    Ok(TlsSetup {
        ca,
        mode: cfg.verify,
    })
}

/// Accepts one certificate and no other.
pub(crate) fn only(leaf: &[u8]) -> Arc<dyn rustls::client::danger::ServerCertVerifier> {
    Arc::new(trust::CaOrPinned {
        ca: None,
        pinned: Some(crate::certs::sha256(leaf)),
        refused: Refused::default(),
    })
}

pub(crate) mod trust {
    //! The CA bundle, if there is one, and failing it the one certificate trusted for this server.
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::WebPkiServerVerifier;
    use rustls::crypto::{
        verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms,
    };
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
    use std::sync::Arc;

    #[derive(Debug)]
    pub struct CaOrPinned {
        pub ca: Option<Arc<WebPkiServerVerifier>>,
        /// The SHA-256 of the certificate an administrator trusted for this server.
        pub pinned: Option<[u8; 32]>,
        /// The certificate refused, for the administrator to read.
        pub refused: super::Refused,
    }

    impl ServerCertVerifier for CaOrPinned {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            let by_ca = match &self.ca {
                Some(ca) => {
                    ca.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
                }
                None => Err(CertificateError::UnknownIssuer.into()),
            };
            match by_ca {
                Ok(verified) => Ok(verified),
                // A revocation is the issuer's word against this certificate; no pin overrides it.
                Err(e @ Error::InvalidCertificate(CertificateError::Revoked)) => Err(e),
                // Exactly the certificate trusted for this server: its name and dates were read by
                // the administrator who trusted it. The handshake's signature is still checked
                // against its key below.
                Err(Error::InvalidCertificate(_))
                    if self.pinned == Some(crate::certs::sha256(end_entity)) =>
                {
                    Ok(ServerCertVerified::assertion())
                }
                Err(e @ Error::InvalidCertificate(_)) => {
                    *self.refused.lock().unwrap_or_else(|p| p.into_inner()) =
                        Some(end_entity.as_ref().to_vec());
                    Err(e)
                }
                Err(e) => Err(e),
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls12_signature(message, cert, dss, &algorithms())
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature(message, cert, dss, &algorithms())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            algorithms().supported_schemes()
        }
    }

    fn algorithms() -> WebPkiSupportedAlgorithms {
        crate::tls::provider().signature_verification_algorithms
    }
}

pub(crate) mod insecure {
    //! Kept in its own module so it is greppable and obvious in review.
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    pub struct AcceptAny;

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            crate::tls::provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ServerSpec;
    use crate::web::tests::{signed_in, test_app};

    mod scanned {
        use super::*;
        use crate::scan::route::tests::{
            connect_initial, connect_response, connected, send_indication, send_request, units,
            OTHER, QUIET,
        };
        use crate::scan::route::{Route, Routed};
        use crate::scan::scanner::{Scanner, Verdict};
        use ironrdp_cliprdr::pdu::{
            ClipboardFormat, ClipboardFormatId, ClipboardFormatName, ClipboardPdu,
            FileContentsResponse, FileDescriptor, FormatDataResponse, FormatList,
            FormatListResponse, PackedFileList,
        };
        use ironrdp_core::IntoOwned;
        use tokio::io::DuplexStream;
        use tokio_tungstenite::tungstenite::protocol::Role;

        const FGD: u32 = 0xc0a1;

        struct ByName;
        impl Scanner for ByName {
            fn describe(&self) -> String {
                "by name".into()
            }
            fn scan(&self, name: &str, _: &[u8]) -> Verdict {
                if name.starts_with("bad") {
                    Verdict::Detected
                } else {
                    Verdict::Clean
                }
            }
        }

        /// The browser and the RDP server as the relay sees them, each reading what reached it.
        struct Ends {
            browser: WebSocketStream<DuplexStream>,
            server: DuplexStream,
            /// What the browser wrote on the clipboard channel, and what the server read on it.
            at_browser: Route,
            at_server: Route,
        }

        impl Ends {
            async fn browser_sends(&mut self, bytes: Vec<u8>) {
                self.browser.send(Message::Binary(bytes)).await.unwrap();
            }

            async fn server_sends(&mut self, bytes: &[u8]) {
                self.server.write_all(bytes).await.unwrap();
            }

            /// Exactly `n` bytes, as the server reads them.
            async fn server_reads(&mut self, n: usize) -> Vec<u8> {
                let mut b = vec![0; n];
                timeout(Duration::from_secs(5), self.server.read_exact(&mut b))
                    .await
                    .expect("nothing reached the server")
                    .unwrap();
                b
            }

            async fn browser_reads(&mut self) -> Vec<u8> {
                loop {
                    let m = timeout(Duration::from_secs(5), self.browser.next())
                        .await
                        .expect("nothing reached the browser")
                        .unwrap()
                        .unwrap();
                    if let Message::Binary(b) = m {
                        return b.to_vec();
                    }
                }
            }

            /// The next clipboard PDU the browser is sent.
            async fn browser_clip(&mut self) -> Vec<u8> {
                loop {
                    let b = self.browser_reads().await;
                    for u in units(&b, true) {
                        if let Routed::Clip(Some(w)) = self.at_browser.read_server(&u).unwrap() {
                            return w.pdu;
                        }
                    }
                }
            }

            /// Whether the server has been sent anything on the clipboard channel in `wait`.
            async fn server_clip(&mut self, wait: Duration) -> Option<Vec<u8>> {
                let mut buf = vec![0; 1 << 16];
                let n = timeout(wait, self.server.read(&mut buf))
                    .await
                    .ok()?
                    .unwrap();
                units(&buf[..n], false).into_iter().find_map(|u| {
                    match self.at_server.read_client(&u).unwrap() {
                        Routed::Clip(Some(w)) => Some(w.pdu),
                        _ => None,
                    }
                })
            }

            async fn browser_clip_sends(&mut self, pdu: ClipboardPdu<'static>) {
                let bytes = connected().to_server(pdu).unwrap();
                self.browser_sends(bytes).await;
            }
        }

        fn decoded(bytes: &[u8]) -> ClipboardPdu<'_> {
            ironrdp_core::decode::<ClipboardPdu<'_>>(bytes).unwrap()
        }

        /// The browser and server connected through the scanned relay, past the connection
        /// sequence, with every byte of it checked on the way.
        async fn through_the_relay(ends: &mut Ends) {
            // CredSSP before the first TPKT: DER, relayed as it came.
            let der = vec![0x30, 0x03, 0x02, 0x01, 0x06];
            ends.browser_sends(der.clone()).await;
            assert_eq!(ends.server_reads(der.len()).await, der);
            ends.server_sends(&der).await;
            assert_eq!(ends.browser_reads().await, der);

            // The Connect Initial reaches the server with only the clipboard's compression off.
            let ci = connect_initial();
            ends.browser_sends(ci.clone()).await;
            let got = ends.server_reads(ci.len()).await;
            let name = b"cliprdr\0";
            let at = got.windows(name.len()).position(|w| w == name).unwrap() + name.len();
            let options = u32::from_le_bytes(got[at..at + 4].try_into().unwrap());
            assert_eq!(options & 0x00C0_0000, 0, "compression left on");
            let differ: Vec<usize> = (0..ci.len()).filter(|&i| ci[i] != got[i]).collect();
            assert!(
                differ.iter().all(|&i| (at..at + 4).contains(&i)),
                "{differ:?}"
            );

            let cr = connect_response();
            ends.server_sends(&cr).await;
            assert_eq!(ends.browser_reads().await, cr);

            // Another channel's data passes byte for byte, both ways.
            let req = send_request(OTHER, &QUIET);
            ends.browser_sends(req.clone()).await;
            assert_eq!(ends.server_reads(req.len()).await, req);
            let ind = send_indication(OTHER, &QUIET);
            ends.server_sends(&ind).await;
            assert_eq!(ends.browser_reads().await, ind);
        }

        fn file_offer() -> ClipboardPdu<'static> {
            let formats = [ClipboardFormat::new(ClipboardFormatId::new(FGD))
                .with_name(ClipboardFormatName::new("FileGroupDescriptorW"))];
            ClipboardPdu::FormatList(FormatList::new_unicode(&formats, true).unwrap())
        }

        /// The browser offers one file and answers every request the proxy makes for it.
        async fn upload(ends: &mut Ends, name: &str, body: &[u8]) {
            ends.browser_clip_sends(file_offer()).await;
            let mut listed = false;
            loop {
                let pdu = ends.browser_clip().await;
                match decoded(&pdu) {
                    ClipboardPdu::FormatListResponse(FormatListResponse::Ok) => {}
                    ClipboardPdu::FormatDataRequest(r) => {
                        assert_eq!(r.format, ClipboardFormatId::new(FGD));
                        assert!(
                            ends.server_clip(Duration::from_millis(200)).await.is_none(),
                            "the offer reached the server before it was scanned"
                        );
                        let list = PackedFileList {
                            files: vec![FileDescriptor::new(name).with_file_size(body.len() as u64)],
                        };
                        let d = FormatDataResponse::new_file_list(&list)
                            .unwrap()
                            .into_owned();
                        ends.browser_clip_sends(ClipboardPdu::FormatDataResponse(d))
                            .await;
                        listed = true;
                    }
                    ClipboardPdu::FileContentsRequest(r) => {
                        assert!(listed);
                        let start = r.position as usize;
                        let end = (start + r.requested_size as usize).min(body.len());
                        ends.browser_clip_sends(ClipboardPdu::FileContentsResponse(
                            FileContentsResponse::new_data_response(
                                r.stream_id,
                                body[start..end].to_vec(),
                            ),
                        ))
                        .await;
                        if end == body.len() {
                            return;
                        }
                    }
                    other => panic!("unexpected {}", other.message_name()),
                }
            }
        }

        async fn relayed(check: impl AsyncFnOnce(&mut Ends, &App, i64)) {
            let app = test_app();
            let (uid, cookie) = signed_in(&app, "jdoe");
            let user = app.store.user_by_id(uid).unwrap().unwrap();
            let hash = hash_of(&cookie);
            let (b, p) = tokio::io::duplex(1 << 20);
            let ws = WebSocketStream::from_raw_socket(p, Role::Server, None).await;
            let browser = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
            let (to_server, server) = tokio::io::duplex(1 << 20);
            let scan = crate::scan::ScanService::for_test(Arc::new(ByName));
            let session = Session {
                slot: Slot::default(),
                app: &app,
                user: &user,
                token_hash: &hash,
                peer: "127.0.0.1:1".parse().unwrap(),
                live_id: 0,
                pacing: Pacing::default(),
            };
            let mut ends = Ends {
                browser,
                server,
                at_browser: connected(),
                at_server: connected(),
            };
            let relay = session.relay_scanned(ws, to_server, false, scan, "hist-01");
            let test = async {
                through_the_relay(&mut ends).await;
                check(&mut ends, &app, uid).await;
                ends.browser.close(None).await.unwrap();
            };
            let (r, ()) = tokio::join!(relay, test);
            r.unwrap();
        }

        #[tokio::test]
        async fn a_clean_upload_reaches_the_server_only_after_its_scan() {
            relayed(async |ends: &mut Ends, app: &App, uid: i64| {
                upload(ends, "notes.txt", b"hello").await;
                let pdu = ends
                    .server_clip(Duration::from_secs(5))
                    .await
                    .expect("never offered");
                assert!(matches!(decoded(&pdu), ClipboardPdu::FormatList(_)));
                let (notices, _) = app.notices.since(uid, 0);
                assert!(
                    notices.iter().any(|n| n.text.contains("notes.txt passed")),
                    "{notices:?}"
                );
                let audit = app
                    .store
                    .audit_search(10, None, Some("file.upload"))
                    .unwrap();
                assert!(audit
                    .iter()
                    .any(|a| a.detail.contains("notes.txt (5 bytes), hist-01: passed")));
            })
            .await;
        }

        #[tokio::test]
        async fn malware_never_reaches_the_server() {
            relayed(async |ends: &mut Ends, app: &App, uid: i64| {
                upload(ends, "bad.exe", b"MZ....").await;
                // The server is told the clipboard holds nothing, and never sees the file's formats.
                let pdu = ends
                    .server_clip(Duration::from_secs(5))
                    .await
                    .expect("server not told");
                let ClipboardPdu::FormatList(l) = decoded(&pdu) else {
                    panic!("the server was sent something other than an empty list");
                };
                assert!(l.get_formats(true).unwrap().is_empty());
                assert!(ends.server_clip(Duration::from_millis(300)).await.is_none());
                let (notices, _) = app.notices.since(uid, 0);
                assert!(
                    notices.iter().any(|n| n.bad && n.text.contains("bad.exe")),
                    "{notices:?}"
                );
            })
            .await;
        }
    }

    #[tokio::test]
    async fn a_tpkt_unit_is_read_whole() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // TPKT: version 3, reserved 0, length 7, then three payload bytes.
            s.write_all(&[0x03, 0x00, 0x00, 0x07, 0xaa, 0xbb, 0xcc])
                .await
                .unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let unit = read_tpkt(&mut client).await.unwrap();
        assert_eq!(unit, vec![0x03, 0x00, 0x00, 0x07, 0xaa, 0xbb, 0xcc]);
    }

    #[tokio::test]
    async fn an_implausible_length_is_refused_rather_than_allocated() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(&[0x03, 0x00, 0x00, 0x02]).await.unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        assert!(read_tpkt(&mut client).await.is_err());
    }

    /// A server reached by the name the test certificates carry.
    fn localhost() -> Server {
        Server {
            id: 0,
            name: "localhost".into(),
            host: "localhost".into(),
            port: 3389,
            group_id: None,
            domain: None,
            wake: None,
        }
    }

    /// The token hash behind a `signed_in` cookie.
    pub(super) fn hash_of(cookie: &str) -> Vec<u8> {
        crate::auth::token_hash(cookie.split_once('=').unwrap().1)
    }

    #[tokio::test]
    async fn admission_accepts_a_live_sign_in_with_its_ticket() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let s = app
            .store
            .server_create(&ServerSpec::new("hist-01", "hist-01.example"))
            .unwrap();
        app.store.set_assignments(uid, &[s]).unwrap();
        let user = app.store.user_by_id(uid).unwrap().unwrap();
        let hash = hash_of(&cookie);
        let (live_id, _ended) = app.live.register(uid, hash.clone(), 0);
        let session = Session {
            slot: Slot::default(),
            app: &app,
            user: &user,
            token_hash: &hash,
            peer: "127.0.0.1:1".parse().unwrap(),
            live_id,
            pacing: Pacing::default(),
        };
        let ticket = app.tickets.issue(uid, s);
        assert_eq!(session.admit(&s.to_string(), &ticket).await.unwrap().id, s);
    }

    /// A ticket minted before a revocation or sign-out must not connect afterwards.
    #[tokio::test]
    async fn admission_refuses_once_the_sign_in_has_ended() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let s = app
            .store
            .server_create(&ServerSpec::new("hist-01", "hist-01.example"))
            .unwrap();
        app.store.set_assignments(uid, &[s]).unwrap();
        let user = app.store.user_by_id(uid).unwrap().unwrap();
        let hash = hash_of(&cookie);
        let (live_id, _ended) = app.live.register(uid, hash.clone(), 0);
        let session = Session {
            slot: Slot::default(),
            app: &app,
            user: &user,
            token_hash: &hash,
            peer: "127.0.0.1:1".parse().unwrap(),
            live_id,
            pacing: Pacing::default(),
        };
        let ticket = app.tickets.issue(uid, s);
        app.store.sessions_delete_user(uid).unwrap();
        assert_eq!(
            session.admit(&s.to_string(), &ticket).await.unwrap_err(),
            Refusal::SignInEnded
        );
    }

    #[tokio::test]
    async fn admission_refuses_another_users_ticket_and_an_unassigned_server() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let (other, _) = signed_in(&app, "asmith");
        let s = app
            .store
            .server_create(&ServerSpec::new("hist-01", "hist-01.example"))
            .unwrap();
        let user = app.store.user_by_id(uid).unwrap().unwrap();
        let hash = hash_of(&cookie);
        let (live_id, _ended) = app.live.register(uid, hash.clone(), 0);
        let session = Session {
            slot: Slot::default(),
            app: &app,
            user: &user,
            token_hash: &hash,
            peer: "127.0.0.1:1".parse().unwrap(),
            live_id,
            pacing: Pacing::default(),
        };
        let theirs = app.tickets.issue(other, s);
        assert_eq!(
            session.admit(&s.to_string(), &theirs).await.unwrap_err(),
            Refusal::TicketOtherUser
        );
        let mine = app.tickets.issue(uid, s);
        assert_eq!(
            session.admit(&s.to_string(), &mine).await.unwrap_err(),
            Refusal::NotAssigned
        );
    }

    /// A connection opened before an import is refused at admission after it.
    #[tokio::test]
    async fn admission_refuses_a_connection_from_before_an_import() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let s = app
            .store
            .server_create(&ServerSpec::new("hist-01", "hist-01.example"))
            .unwrap();
        app.store.set_assignments(uid, &[s]).unwrap();
        let user = app.store.user_by_id(uid).unwrap().unwrap();
        let hash = hash_of(&cookie);
        let (live_id, _ended) = app.live.register(uid, hash.clone(), app.generation());
        let session = Session {
            slot: Slot::default(),
            app: &app,
            user: &user,
            token_hash: &hash,
            peer: "127.0.0.1:1".parse().unwrap(),
            live_id,
            pacing: Pacing::default(),
        };
        app.bump_generation();
        let ticket = app.tickets.issue(uid, s);
        assert_eq!(
            session.admit(&s.to_string(), &ticket).await.unwrap_err(),
            Refusal::Superseded
        );
    }

    /// After an import, a connection's numeric ids name other rows: its end is not recorded.
    #[tokio::test]
    async fn a_session_ended_by_an_import_writes_nothing_into_the_new_database() {
        let app = test_app();
        let (uid, _) = signed_in(&app, "jdoe");
        let s = app
            .store
            .server_create(&ServerSpec::new("hist-01", "h"))
            .unwrap();
        let incarnations = app.store.incarnations(uid, s).unwrap();
        let ended = crate::live::Ended {
            user_id: uid,
            server_id: Some(s),
            established: true,
            generation: app.generation(),
            incarnations,
        };
        app.bump_generation();
        record_end(&app, &ended).await;
        assert!(app.store.recent_ends(uid, 0).unwrap().is_empty());
        let current = crate::live::Ended {
            generation: app.generation(),
            ..ended
        };
        record_end(&app, &current).await;
        assert_eq!(app.store.recent_ends(uid, 0).unwrap().len(), 1);
    }

    /// Behind ids that are never reused: were a row ever to arrive on a deleted row's id, a
    /// session's end recorded late would land on neither it nor its server.
    #[tokio::test]
    async fn a_late_session_end_never_lands_on_a_row_that_reused_its_id() {
        let app = test_app();
        let uid = app.store.user_create("jdoe", None).unwrap();
        let s = app
            .store
            .server_create(&ServerSpec::new("hist-01", "h"))
            .unwrap();
        let ended = crate::live::Ended {
            user_id: uid,
            server_id: Some(s),
            established: true,
            generation: app.generation(),
            incarnations: app.store.incarnations(uid, s).unwrap(),
        };
        app.store.user_delete(uid).unwrap();
        let other = app.store.user_create_at(uid, "asmith").unwrap();
        record_end(&app, &ended).await;
        assert!(
            app.store.recent_ends(other, 0).unwrap().is_empty(),
            "a late end landed on another user"
        );

        let ended = crate::live::Ended {
            incarnations: app.store.incarnations(other, s).unwrap(),
            user_id: other,
            ..ended
        };
        app.store.server_delete(s).unwrap();
        let replacement = app.store.server_create_at(s, "eng-01", "e").unwrap();
        record_end(&app, &ended).await;
        assert!(
            app.store.recent_ends(other, 0).unwrap().is_empty(),
            "a late end landed on another server"
        );

        let current = crate::live::Ended {
            incarnations: app.store.incarnations(other, replacement).unwrap(),
            ..ended
        };
        record_end(&app, &current).await;
        assert_eq!(
            app.store.recent_ends(other, 0).unwrap().len(),
            1,
            "the current rows' end was not recorded"
        );
    }

    /// A session whose database an import replaced after admission records no opening in the new one.
    #[tokio::test]
    async fn a_session_opened_across_an_import_records_nothing_in_the_new_database() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let s = app
            .store
            .server_create(&ServerSpec::new("hist-01", "hist-01.example"))
            .unwrap();
        let server = app.store.server_by_id(s).unwrap().unwrap();
        let user = app.store.user_by_id(uid).unwrap().unwrap();
        let hash = hash_of(&cookie);
        let (live_id, _ended) = app.live.register(uid, hash.clone(), app.generation());
        let session = Session {
            slot: Slot::default(),
            app: &app,
            user: &user,
            token_hash: &hash,
            peer: "127.0.0.1:1".parse().unwrap(),
            live_id,
            pacing: Pacing::default(),
        };
        let addr: SocketAddr = "127.0.0.1:3389".parse().unwrap();
        let opened = |app: &App| {
            app.store
                .audit_list(50, None)
                .unwrap()
                .iter()
                .filter(|r| r.action == "session.open")
                .count()
        };
        assert!(session.record_open(&server, addr).await.is_ok());
        assert_eq!(opened(&app), 1);
        app.bump_generation();
        assert!(
            session.record_open(&server, addr).await.is_err(),
            "an opening was recorded across an import"
        );
        assert_eq!(opened(&app), 1);
    }

    /// A connection that never sends its request is ended by revocation while it waits.
    #[tokio::test]
    async fn a_connection_still_setting_up_is_ended_by_revocation() {
        let app = test_app();
        let (uid, cookie) = signed_in(&app, "jdoe");
        let user = app.store.user_by_id(uid).unwrap().unwrap();
        let hash = hash_of(&cookie);
        let (client, server) = tokio::io::duplex(4096);
        let ws = WebSocketStream::from_raw_socket(
            server,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        let _client = client; // held open, silent
        let (live_id, ended) = app.live.register(uid, hash.clone(), 0);
        let session = Session {
            slot: Slot::default(),
            app: &app,
            user: &user,
            token_hash: &hash,
            peer: "127.0.0.1:1".parse().unwrap(),
            live_id,
            pacing: Pacing::default(),
        };
        let app2 = Arc::clone(&app);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            app2.live.end_user(uid);
        });
        let finished = timeout(Duration::from_secs(5), session.run(ws, ended)).await;
        assert!(finished.is_ok(), "the pending connection was not ended");
        assert_eq!(app.live.count(), 0);
    }

    #[test]
    fn a_target_ca_bundle_that_is_missing_or_empty_is_named() {
        let dir = std::env::temp_dir().join(format!(
            "web-access-bundle-{}",
            &crate::auth::random_token()[..12]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let missing = dir.join("missing.pem");
        for path in [&empty, &missing] {
            let cfg = Tls {
                verify: VerifyMode::Ca,
                ca_bundle: Some(path.to_string_lossy().into_owned()),
            };
            let Err(e) = tls_setup(&cfg) else {
                panic!("{} was accepted", path.display());
            };
            let text = e.to_string();
            assert!(text.contains(&*path.to_string_lossy()), "{text}");
        }
    }

    fn wsa_of(pdu: &RDCleanPathPdu) -> Option<u16> {
        pdu.error.as_ref().and_then(|e| e.wsa_last_error)
    }

    #[tokio::test]
    async fn a_relay_socket_sends_at_once_and_probes_an_idle_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        crate::socket::tune_tcp(&stream);
        assert!(stream.nodelay().unwrap());
        assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn the_slot_follows_both_rdp_teardown_orders() {
        use crate::availability::{browser_slot, test_acceptor, CONFIRM, REQUEST};

        let app = crate::web::tests::build_app([9; 32], "testhost", "", true, "");
        let user = signed_in(&app, "jdoe").0;
        let user = app.store.user_by_id(user).unwrap().unwrap();
        for browser_first in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = async {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let mut request = [0; REQUEST.len()];
                tcp.read_exact(&mut request).await.unwrap();
                assert_eq!(request, REQUEST);
                tcp.write_all(&CONFIRM).await.unwrap();
                test_acceptor().accept(tcp).await.unwrap()
            };
            let (permits, slot, close_browser) = browser_slot().await;
            let session = Session {
                slot,
                app: &app,
                user: &user,
                token_hash: &[],
                peer: addr,
                live_id: 0,
                pacing: Pacing::default(),
            };
            let target = localhost();
            let (reached, _peer) = tokio::join!(session.reach(addr, &REQUEST, &target, None), peer);
            let (tls, _) = reached.unwrap();
            drop(session.slot);
            if browser_first {
                close_browser.await;
                assert_eq!(permits.available_permits(), 0, "the RDP TLS socket is open");
                drop(tls);
            } else {
                drop(tls);
                assert_eq!(permits.available_permits(), 0, "the browser remains open");
                close_browser.await;
            }
            assert_eq!(permits.available_permits(), 1, "both sockets are closed");
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn the_server_legs_kernel_queue_stays_within_its_send_buffer() {
        use crate::availability::{test_acceptor, CONFIRM, REQUEST};
        use crate::socket::SOCKET_SEND_BUFFER_BYTES;
        use crate::socket::WRITE_CHUNK_BYTES;

        const WARM: usize = 8 * 1024 * 1024;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (drained, warm) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = [0; REQUEST.len()];
            tcp.read_exact(&mut request).await.unwrap();
            assert_eq!(request, REQUEST);
            tcp.write_all(&CONFIRM).await.unwrap();
            let mut tls = test_acceptor().accept(tcp).await.unwrap();
            let mut chunk = vec![0; WRITE_CHUNK_BYTES];
            for _ in 0..WARM / WRITE_CHUNK_BYTES {
                tls.read_exact(&mut chunk).await.unwrap();
            }
            drained.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        let app = crate::web::tests::build_app([9; 32], "testhost", "", true, "");
        let user = signed_in(&app, "jdoe").0;
        let user = app.store.user_by_id(user).unwrap().unwrap();
        let session = Session {
            slot: Slot::default(),
            app: &app,
            user: &user,
            token_hash: &[],
            peer: addr,
            live_id: 0,
            pacing: Pacing::default(),
        };
        let (mut tls, _) = session
            .reach(addr, &REQUEST, &localhost(), None)
            .await
            .unwrap();
        let initial = tls.get_ref().0.send_buffer_and_queue().0;
        let chunk = vec![0; WRITE_CHUNK_BYTES];
        timeout(Duration::from_secs(15), async {
            for _ in 0..WARM / WRITE_CHUNK_BYTES {
                tls.write_all(&chunk).await.unwrap();
            }
            tls.flush().await.unwrap();
            warm.await.unwrap();
        })
        .await
        .expect("the server did not finish reading");
        // The receiver keeps its socket open and stops reading. Fill the sender until it waits.
        let mut peak = 0;
        let blocked = timeout(Duration::from_millis(500), async {
            loop {
                tls.write_all(&chunk).await.unwrap();
                tls.flush().await.unwrap();
                peak = peak.max(tls.get_ref().0.send_buffer_and_queue().1);
            }
        })
        .await;
        let (read_back, queued) = tls.get_ref().0.send_buffer_and_queue();
        peak = peak.max(queued);
        server.abort();
        assert!(
            blocked.is_err() && queued > 0,
            "the send queue never backed up"
        );
        let extra = if cfg!(windows) { WRITE_CHUNK_BYTES } else { 0 };
        println!(
            "server leg send buffer {initial} before transfer, {read_back} under load, peak queued {peak}, write allowance {extra}"
        );
        println!("{}", crate::pace::ack_source());
        assert!(
            peak <= (read_back + extra) as u64,
            "the queue exceeded the read-back"
        );
        assert!(
            peak <= (SOCKET_SEND_BUFFER_BYTES + extra) as u64,
            "the queue exceeded the configured bound"
        );
        assert_eq!(read_back, initial, "the kernel changed the send buffer");
        if cfg!(windows) {
            assert_eq!(initial, SOCKET_SEND_BUFFER_BYTES);
        }
    }

    #[tokio::test]
    async fn a_refused_connection_is_reported_as_wsaeconnrefused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let e = TcpStream::connect(addr).await.unwrap_err();
        assert_eq!(wsa_of(&wsa_error(&e)), Some(WSAECONNREFUSED));
        let other = std::io::Error::other("no socket meaning");
        assert_eq!(wsa_of(&wsa_error(&other)), None);
    }

    #[tokio::test]
    async fn rdp_servers_get_the_hybrid_and_older_ones_still_connect() {
        let cert = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/server-cert.pem"
        );
        let leaf = CertificateDer::from_pem_file(cert).unwrap();
        for (verify, ca_bundle) in [
            (VerifyMode::Ca, Some(cert.into())),
            (VerifyMode::Approve, None),
            (VerifyMode::Insecure, None),
        ] {
            let setup = tls_setup(&Tls { verify, ca_bundle }).unwrap();
            let pinned = (verify == VerifyMode::Approve).then(|| crate::certs::sha256(&leaf));
            let (connector, _) = setup.connector(pinned).unwrap();
            let config = Arc::clone(connector.config());
            crate::tls::tests::prefers_the_hybrid_and_falls_back(config).await;
        }
    }

    /// A real handshake through tokio-rustls, so the test also proves the rustls error survives
    /// the io::Error wrapping that `tls_alert` looks inside. The fixture is shaped like an RDP
    /// server's self-signed certificate: CA:FALSE, server authentication.
    #[tokio::test]
    async fn a_certificate_from_an_unknown_issuer_is_reported_as_unknown_ca() {
        let certs = CertificateDer::pem_slice_iter(
            include_str!("../tests/fixtures/server-cert.pem").as_bytes(),
        )
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
        let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(
            include_str!("../tests/fixtures/server-key.pem").as_bytes(),
        )
        .unwrap();
        let server = crate::tls::server_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(s).await;
        });
        let client = crate::tls::client_builder()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let Err(e) = TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await
        else {
            panic!("an untrusted certificate was accepted");
        };
        assert_eq!(tls_alert(&e), 48, "{e:?}");
    }

    mod trusted {
        //! A server certificate the CA bundle does not vouch for: refused and kept, then trusted for
        //! that server alone, and a different one refused again.
        use super::hash_of;
        use super::*;
        use crate::web::tests::build_app;
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::protocol::Role;

        const SELF_SIGNED: (&str, &str) = (
            include_str!("../tests/fixtures/server-cert.pem"),
            include_str!("../tests/fixtures/server-key.pem"),
        );
        /// Issued for localhost and 127.0.0.1 by the intermediate under `dc-root.pem`.
        const CA_ISSUED: (&str, &str) = (
            concat!(
                include_str!("../tests/fixtures/dc-server-cert.pem"),
                include_str!("../tests/fixtures/dc-intermediate.pem")
            ),
            include_str!("../tests/fixtures/dc-server-key.pem"),
        );
        /// TPKT, an X.224 connection request and an RDP negotiation request for TLS and CredSSP.
        const X224_REQUEST: [u8; 19] = [
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00,
            0x00, 0x00,
        ];
        /// The confirm selecting TLS.
        const X224_CONFIRM: [u8; 19] = [
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00,
            0x01, 0x00, 0x00, 0x00,
        ];

        fn der_of(pem: &str) -> Vec<u8> {
            CertificateDer::pem_slice_iter(pem.as_bytes())
                .next()
                .unwrap()
                .unwrap()
                .as_ref()
                .to_vec()
        }

        fn ca_setup() -> TlsSetup {
            tls_setup(&Tls {
                verify: VerifyMode::Ca,
                ca_bundle: Some(
                    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dc-root.pem").into(),
                ),
            })
            .unwrap()
        }

        /// A server presenting `identity` to every connection; with `rdp`, after an X.224 exchange.
        async fn server(identity: (&'static str, &'static str), rdp: bool) -> SocketAddr {
            let certs = CertificateDer::pem_slice_iter(identity.0.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key =
                rustls_pki_types::PrivateKeyDer::from_pem_slice(identity.1.as_bytes()).unwrap();
            let config = crate::tls::server_builder()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = listener.accept().await.unwrap();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if rdp {
                            if read_tpkt(&mut s).await.is_err() {
                                return;
                            }
                            s.write_all(&X224_CONFIRM).await.unwrap();
                        }
                        if let Ok(mut tls) = acceptor.accept(s).await {
                            // Held open until the proxy lets go.
                            let mut buf = [0u8; 64];
                            while matches!(tls.read(&mut buf).await, Ok(n) if n > 0) {}
                        }
                    });
                }
            });
            addr
        }

        /// One handshake with `setup`, for `name`, given a pin. The refused certificate, if any.
        async fn handshake(
            setup: &TlsSetup,
            addr: SocketAddr,
            name: &str,
            pinned: Option<[u8; 32]>,
        ) -> Result<(), (u8, Option<Vec<u8>>)> {
            let (connector, refused) = setup.connector(pinned).unwrap();
            let tcp = TcpStream::connect(addr).await.unwrap();
            let name = rustls_pki_types::ServerName::try_from(name.to_owned()).unwrap();
            match connector.connect(name, tcp).await {
                Ok(_) => Ok(()),
                Err(e) => Err((tls_alert(&e), refused.lock().unwrap().take())),
            }
        }

        #[tokio::test]
        async fn a_certificate_the_ca_vouches_for_needs_no_pin_and_keeps_nothing() {
            let setup = ca_setup();
            let addr = server(CA_ISSUED, false).await;
            handshake(&setup, addr, "localhost", None).await.unwrap();
            let other = Some(crate::certs::sha256(&der_of(SELF_SIGNED.0)));
            handshake(&setup, addr, "localhost", other).await.unwrap();
            // Its name is still checked: issued for localhost, not for this one.
            let (alert, kept) = handshake(&setup, addr, "elsewhere.example", None)
                .await
                .unwrap_err();
            assert_eq!(alert, 42);
            assert_eq!(kept, Some(der_of(CA_ISSUED.0)));
        }

        #[tokio::test]
        async fn a_self_signed_certificate_is_refused_and_kept_until_it_is_the_one_pinned() {
            let setup = ca_setup();
            let addr = server(SELF_SIGNED, false).await;
            let der = der_of(SELF_SIGNED.0);
            let (alert, kept) = handshake(&setup, addr, "127.0.0.1", None)
                .await
                .unwrap_err();
            assert_eq!(alert, 48, "unknown issuer");
            assert_eq!(kept.as_deref(), Some(&der[..]));

            // Pinned: accepted whatever name it was reached by.
            let pin = Some(crate::certs::sha256(&der));
            handshake(&setup, addr, "127.0.0.1", pin).await.unwrap();
            handshake(&setup, addr, "localhost", pin).await.unwrap();

            // Another certificate pinned: this one is refused, and kept to ask again.
            let other = Some(crate::certs::sha256(&der_of(CA_ISSUED.0)));
            let (alert, kept) = handshake(&setup, addr, "127.0.0.1", other)
                .await
                .unwrap_err();
            assert_eq!(alert, 48);
            assert_eq!(kept, Some(der));
        }

        /// With no CA bundle there is nothing to vouch for a server but an administrator.
        #[tokio::test]
        async fn approve_mode_accepts_only_the_certificate_pinned() {
            let setup = tls_setup(&Tls {
                verify: VerifyMode::Approve,
                ca_bundle: None,
            })
            .unwrap();
            for identity in [SELF_SIGNED, CA_ISSUED] {
                let addr = server(identity, false).await;
                let der = der_of(identity.0);
                let (alert, kept) = handshake(&setup, addr, "localhost", None)
                    .await
                    .unwrap_err();
                assert_eq!((alert, kept.as_ref()), (48, Some(&der)));
                let pin = Some(crate::certs::sha256(&der));
                handshake(&setup, addr, "localhost", pin).await.unwrap();
                handshake(&setup, addr, "localhost", Some([0; 32]))
                    .await
                    .unwrap_err();
            }
        }

        #[tokio::test]
        async fn insecure_mode_accepts_any_certificate_and_keeps_none() {
            let setup = tls_setup(&Tls {
                verify: VerifyMode::Insecure,
                ca_bundle: None,
            })
            .unwrap();
            let addr = server(SELF_SIGNED, false).await;
            handshake(&setup, addr, "127.0.0.1", None).await.unwrap();
        }

        /// A whole opening through the proxy: the browser's RDCleanPath request in, the proxy's
        /// answer out.
        async fn open(app: &App, uid: i64, hash: &[u8], server_id: i64) -> RDCleanPathPdu {
            let user = app.store.user_by_id(uid).unwrap().unwrap();
            let (b, p) = tokio::io::duplex(1 << 20);
            let ws = WebSocketStream::from_raw_socket(p, Role::Server, None).await;
            let mut browser = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
            let (live_id, ended) = app.live.register(uid, hash.to_vec(), app.generation());
            let session = Session {
                slot: Slot::default(),
                app,
                user: &user,
                token_hash: hash,
                peer: "127.0.0.1:1".parse().unwrap(),
                live_id,
                pacing: Pacing::default(),
            };
            let ticket = app.tickets.issue(uid, server_id);
            let request = RDCleanPathPdu::new_request(
                X224_REQUEST.to_vec(),
                server_id.to_string(),
                ticket,
                None,
            )
            .unwrap();
            let browser_side = async move {
                browser
                    .send(Message::Binary(request.to_der().unwrap()))
                    .await
                    .unwrap();
                let reply = loop {
                    match browser.next().await {
                        Some(Ok(Message::Binary(b))) => break b,
                        Some(Ok(_)) => continue,
                        other => panic!("no answer: {other:?}"),
                    }
                };
                drop(browser);
                RDCleanPathPdu::from_der(&reply).unwrap()
            };
            let (_, pdu) = timeout(Duration::from_secs(20), async {
                tokio::join!(session.run(ws, ended), browser_side)
            })
            .await
            .expect("the opening did not finish");
            pdu
        }

        #[tokio::test]
        async fn a_new_servers_certificate_is_kept_trusted_by_its_digest_and_then_connects() {
            let mut app = build_app([9; 32], "testhost", "", true, "");
            app.target_tls = ca_setup();
            let app = Arc::new(app);
            let addr = server(SELF_SIGNED, true).await;
            let (uid, cookie) = crate::web::tests::signed_in(&app, "jdoe");
            let hash = hash_of(&cookie);
            let mut spec = ServerSpec::new("lab-01", "127.0.0.1");
            spec.port = addr.port();
            let s = app.store.server_create(&spec).unwrap();
            app.store.set_assignments(uid, &[s]).unwrap();
            let der = der_of(SELF_SIGNED.0);

            let refused = open(&app, uid, &hash, s).await;
            let error = refused.error.expect("the untrusted server was opened");
            assert_eq!(error.tls_alert_code, Some(48));
            let kept = app.store.server_cert(s).unwrap().unwrap();
            assert_eq!(kept.seen.as_deref(), Some(&der[..]));
            assert_eq!(kept.pinned, None);

            app.store
                .server_cert_trust(s, &crate::certs::sha256(&der))
                .unwrap();
            let opened = open(&app, uid, &hash, s).await;
            assert!(opened.error.is_none(), "{:?}", opened.error);
            let chain = opened.server_cert_chain.expect("no chain for the client");
            assert_eq!(chain[0].as_bytes(), &der[..]);
            let after = app.store.server_cert(s).unwrap().unwrap();
            assert_eq!(after.pinned.as_deref(), Some(&der[..]));
            assert_eq!(after.seen, None);
        }
    }

    #[test]
    fn certificate_faults_and_server_alerts_keep_their_alert_codes() {
        use rustls::{AlertDescription, CertificateError};
        let wrap = |r: rustls::Error| std::io::Error::new(std::io::ErrorKind::InvalidData, r);
        let cert = |c| wrap(rustls::Error::InvalidCertificate(c));
        assert_eq!(tls_alert(&cert(CertificateError::Expired)), 45);
        assert_eq!(tls_alert(&cert(CertificateError::NotValidYet)), 45);
        assert_eq!(tls_alert(&cert(CertificateError::Revoked)), 44);
        assert_eq!(tls_alert(&cert(CertificateError::NotValidForName)), 42);
        let alert = wrap(rustls::Error::AlertReceived(
            AlertDescription::ProtocolVersion,
        ));
        assert_eq!(tls_alert(&alert), 70);
        assert_eq!(tls_alert(&std::io::Error::other("reset")), 40);
    }

    #[test]
    fn a_connection_lost_during_the_handshake_is_a_socket_error_not_an_alert() {
        let tls_of = |pdu: &RDCleanPathPdu| pdu.error.as_ref().and_then(|e| e.tls_alert_code);
        let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "tls handshake eof");
        let pdu = tls_failure(&eof);
        assert_eq!(wsa_of(&pdu), Some(WSAECONNRESET));
        assert_eq!(tls_of(&pdu), None);
        let refused = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert_eq!(tls_of(&tls_failure(&refused)), Some(48));
    }

    #[test]
    fn a_refused_negotiation_is_recognised_in_the_confirm() {
        // TPKT, CC TPDU, then RDP_NEG_FAILURE (type 3, length 8, SSL_REQUIRED_BY_SERVER).
        let failure = [
            3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 1, 0, 0, 0,
        ];
        assert!(negotiation_failed(&failure));
        let mut success = failure;
        success[11] = 2;
        assert!(!negotiation_failed(&success));
        assert!(!negotiation_failed(&failure[..11]));
        let pdu = RDCleanPathPdu::new_negotiation_error(failure.to_vec()).unwrap();
        assert!(pdu.to_der().is_ok());
    }
}
