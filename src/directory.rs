//! Signing users in against Active Directory over LDAPS, and checking account state.
//!
//! The proxy host is not domain-joined, so there is no Windows logon to lean on: a password
//! sign-in is a simple bind as the user. AD refuses that bind for a disabled, expired or locked
//! account, which is what makes revoking the account in AD revoke access here.

use crate::config::DirectoryConfig;
use crate::socket::{FixedAllowance, FixedSocketBudget, Slot, SocketAllowance};

#[derive(Clone, Copy)]
pub(crate) struct DirectoryFixedAuthority {
    _private: (),
}
fn directory_fixed() -> DirectoryFixedAuthority {
    DirectoryFixedAuthority { _private: () }
}
use ldap3::{Ldap, Scope, SearchEntry};
use rustls::ClientConnection;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

/// The longest one sign-in or one account lookup takes with the directory, 30 seconds: connecting,
/// across every domain controller, binding and searching, together. Connecting divides what is
/// left among the controllers not yet tried, so a silent first one cannot use up the time of the
/// rest, and no step waits longer than `timeout_secs`. `sso::ACS_DEADLINE` is derived from it.
pub const CALL_BUDGET: Duration = Duration::from_secs(30);

/// LDAP result code for a failed bind.
const RC_INVALID_CREDENTIALS: u32 = 49;
const UAC_ACCOUNT_DISABLE: i64 = 0x2;

#[derive(Debug, thiserror::Error)]
pub enum DirError {
    #[error("the username or password is not correct")]
    InvalidCredentials,
    /// The directory refused an account it would otherwise accept, and said why.
    #[error("{0}")]
    Refused(Refusal),
    /// The password was accepted for an account outside the configured domain.
    #[error("the account {0} is not in the configured domain")]
    OtherDomain(String),
    #[error("no domain controller could be reached: {0}")]
    Unreachable(String),
    #[error("directory: {0}")]
    Protocol(String),
    #[error("directory configuration: {0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, DirError>;

/// Why Active Directory refused a bind whose password it may have accepted, from the `data <hex>`
/// code in its error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the password has expired or must be changed; change it at a Windows sign-in, then sign in here")]
    PasswordMustChange,
    #[error("the account is locked; try again later or ask the helpdesk to unlock it")]
    Locked,
    #[error("the account may not sign in at this time or from here")]
    Restricted,
    #[error("the account is disabled")]
    Disabled,
    #[error("the account has expired")]
    Expired,
}

impl Refusal {
    /// The code as Active Directory writes it, for the activity log.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::PasswordMustChange => "532/773",
            Refusal::Locked => "775",
            Refusal::Restricted => "530/531",
            Refusal::Disabled => "533",
            Refusal::Expired => "701",
        }
    }

    /// Whether Active Directory gives this answer only for the right password. A lockout is
    /// reported whatever password is typed, so naming it would tell anyone the account exists.
    pub fn proves_password(self) -> bool {
        !matches!(self, Refusal::Locked)
    }
}

/// The refusal named by Active Directory's `... data 775, ...` text; None for a wrong password
/// (`data 52e`) and for anything else.
fn refusal_in(text: &str) -> Option<Refusal> {
    let code = text.split("data ").nth(1)?.split([',', ' ']).next()?;
    match code.to_ascii_lowercase().as_str() {
        "532" | "773" => Some(Refusal::PasswordMustChange),
        "775" => Some(Refusal::Locked),
        "530" | "531" => Some(Refusal::Restricted),
        "533" => Some(Refusal::Disabled),
        "701" => Some(Refusal::Expired),
        _ => None,
    }
}

/// What the directory says about one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub username: String,
    pub display_name: Option<String>,
    pub sid: String,
    pub disabled: bool,
    pub expired: bool,
}

impl Account {
    pub fn usable(&self) -> bool {
        !self.disabled && !self.expired
    }
}

pub struct Directory {
    cfg: DirectoryConfig,
    tls: Arc<rustls::ClientConfig>,
    offload_verification: bool,
    base_dn: String,
    /// The domain controller that last answered, tried first: with the first one listed down,
    /// every sign-in would otherwise wait out its timeout before reaching the next.
    preferred: AtomicUsize,
}

/// The order to try `count` controllers in: the preferred one, then the rest as configured.
fn try_order(count: usize, preferred: usize) -> Vec<usize> {
    let first = if preferred < count { preferred } else { 0 };
    std::iter::once(first)
        .chain((0..count).filter(|i| *i != first))
        .take(count)
        .collect()
}

/// The account name part of `DOMAIN\user`, `user@domain` or `user`, lowercased, or None for
/// something that cannot be one. For a local account and for the proxy's own lists; a directory
/// sign-in checks the password under the name as typed and takes the account from the directory.
pub fn normalize_username(input: &str) -> Option<String> {
    let s = input.trim();
    let s = s.rsplit('\\').next().unwrap_or(s);
    let s = s.split('@').next().unwrap_or(s);
    if s.is_empty() || s.chars().count() > 64 {
        return None;
    }
    const FORBIDDEN: &[char] = &[
        '"', '/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '@', '(', ')',
        '\0',
    ];
    if s.chars().any(|c| c.is_control() || FORBIDDEN.contains(&c)) {
        return None;
    }
    Some(s.to_lowercase())
}

/// The account in a WhoAmI answer: `u:DOMAIN\user` (Active Directory, Samba) gives the domain
/// and the lowercase short name, `u:user` the short name alone. Anything else names no account.
fn parse_authzid(authzid: &str) -> Option<(Option<String>, String)> {
    let id = authzid.strip_prefix("u:")?;
    let (domain, name) = match id.rsplit_once('\\') {
        Some((d, n)) => (Some(d.to_owned()).filter(|d| !d.is_empty()), n),
        None => (None, id),
    };
    Some((domain, normalize_username(name)?))
}

/// RFC 4515 escaping for a value placed in a search filter.
pub fn escape_filter(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

/// Binary objectSid to its `S-1-5-21-...` form.
pub fn sid_to_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let count = bytes[1] as usize;
    if bytes.len() != 8 + 4 * count {
        return None;
    }
    let mut authority: u64 = 0;
    for b in &bytes[2..8] {
        authority = (authority << 8) | *b as u64;
    }
    let mut s = format!("S-{revision}-{authority}");
    for i in 0..count {
        let at = 8 + 4 * i;
        let sub = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        s.push_str(&format!("-{sub}"));
    }
    Some(s)
}

/// An LDAP filter value matching a `S-1-5-21-...` SID in its binary form, each byte escaped;
/// None for anything that is not one.
pub fn sid_filter(sid: &str) -> Option<String> {
    Some(
        sid_bytes(sid)?
            .iter()
            .map(|b| format!("\\{b:02x}"))
            .collect(),
    )
}

/// A SID in the form `sid_to_string` gives, so two spellings of one SID compare equal; None for
/// anything that is not a SID.
pub fn canonical_sid(sid: &str) -> Option<String> {
    sid_to_string(&sid_bytes(sid.trim())?)
}

fn sid_bytes(sid: &str) -> Option<Vec<u8>> {
    let mut parts = sid.strip_prefix("S-")?.split('-');
    let revision: u8 = parts.next()?.parse().ok()?;
    let authority: u64 = parts.next()?.parse().ok()?;
    if authority >= 1 << 48 {
        return None;
    }
    let subs = parts
        .map(|p| p.parse::<u32>().ok())
        .collect::<Option<Vec<u32>>>()?;
    if subs.is_empty() || subs.len() > 15 {
        return None;
    }
    let mut bytes = vec![revision, subs.len() as u8];
    bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
    for s in subs {
        bytes.extend_from_slice(&s.to_le_bytes());
    }
    Some(bytes)
}

/// `accountExpires` is a FILETIME: 100 ns ticks since 1601. Zero and the maximum mean never.
fn expired(account_expires: Option<i64>, now_unix: i64) -> bool {
    match account_expires {
        None | Some(0) | Some(i64::MAX) => false,
        Some(ticks) => {
            let unix = ticks / 10_000_000 - 11_644_473_600;
            unix <= now_unix
        }
    }
}

fn base_dn_for(domain: &str) -> String {
    domain
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| format!("DC={p}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The TLS client for the domain controllers. With `ca_bundle`, their certificates are checked
/// against that bundle alone. Without it, by the operating system's own verifier: on Windows the
/// CryptoAPI chain engine, with the machine's trust and distrust lists and revocation checking; on
/// Linux webpki over the system's CA certificates.
fn controller_tls(ca_bundle: Option<&str>) -> Result<rustls::ClientConfig> {
    let builder = crate::tls::client_builder().map_err(|e| DirError::Config(e.to_string()))?;
    let builder = match ca_bundle {
        Some(path) => {
            let pem = std::fs::read(path)
                .map_err(|e| DirError::Config(format!("reading {path}: {e}")))?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|e| DirError::Config(format!("{path}: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| DirError::Config(format!("{path}: {e}")))?;
            }
            if roots.is_empty() {
                return Err(DirError::Config(
                    "no CA certificates to validate the domain controllers against".into(),
                ));
            }
            builder.with_root_certificates(roots)
        }
        // Verifier::new fails here, at start, when the system has no CA certificates (Linux).
        None => {
            let provider = builder.crypto_provider().clone();
            let verifier = rustls_platform_verifier::Verifier::new(provider).map_err(|e| {
                DirError::Config(format!(
                    "no ca_bundle, and the system certificate verifier failed: {e}"
                ))
            })?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
        }
    };
    Ok(builder.with_no_client_auth())
}

/// Bounds platform certificate and revocation work, including jobs past their caller's deadline.
const DIRECTORY_VERIFICATIONS_AT_ONCE: usize = 4;
static VERIFICATIONS: Semaphore = Semaphore::const_new(DIRECTORY_VERIFICATIONS_AT_ONCE);

async fn process_controller_packets(
    mut session: ClientConnection,
    deadline: Instant,
) -> io::Result<ClientConnection> {
    let permit = VERIFICATIONS.acquire().await.map_err(io::Error::other)?;
    // Only TLS state goes to the blocking pool. Dropping the attempt closes the TCP socket
    // immediately, while this permit stays with the worker until it is finished.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        session.process_new_packets().map_err(io::Error::other)?;
        Ok(session)
    })
    .await
    .map_err(io::Error::other)?
}

impl Directory {
    pub fn new(cfg: &DirectoryConfig) -> Result<Self> {
        let tls = controller_tls(cfg.ca_bundle.as_deref())?;
        Ok(Self {
            base_dn: cfg
                .base_dn
                .clone()
                .unwrap_or_else(|| base_dn_for(&cfg.domain)),
            cfg: cfg.clone(),
            tls: Arc::new(tls),
            offload_verification: cfg!(windows) && cfg.ca_bundle.is_none(),
            preferred: AtomicUsize::new(0),
        })
    }

    /// For tests: never contacted, so it needs no CA bundle.
    #[cfg(test)]
    pub fn unconnected(cfg: &DirectoryConfig) -> Self {
        let tls = crate::tls::client_builder()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        Self {
            base_dn: base_dn_for(&cfg.domain),
            cfg: cfg.clone(),
            tls: Arc::new(tls),
            offload_verification: false,
            preferred: AtomicUsize::new(0),
        }
    }

    pub fn has_service_account(&self) -> bool {
        self.cfg.service_account.is_some()
    }

    /// The name an account binds as.
    fn bind_name(&self, username: &str) -> String {
        match &self.cfg.netbios {
            Some(nb) => format!("{nb}\\{username}"),
            None => format!("{username}@{}", self.cfg.domain),
        }
    }

    /// The name a sign-in binds as: exactly what was typed when it names a domain, so an
    /// email-style sign-in name reaches its own account, and otherwise the configured form. As
    /// typed only with `netbios` set: that is what the domain WhoAmI reports is checked against,
    /// and without the check another domain's `jsmith` would sign in as this domain's.
    fn sign_in_name(&self, typed: &str) -> Option<String> {
        let typed = typed.trim();
        let short = normalize_username(typed)?;
        if typed.len() > 256 || typed.chars().any(char::is_control) {
            return None;
        }
        let names_a_domain = typed.contains('@') || typed.contains('\\');
        Some(if names_a_domain && self.cfg.netbios.is_some() {
            typed.to_owned()
        } else {
            self.bind_name(&short)
        })
    }

    /// Who the directory says this connection is bound as, from the WhoAmI operation (RFC 4532):
    /// the account's short name, and its NetBIOS domain where the answer carries one.
    async fn whoami(&self, ldap: &mut Ldap, until: Instant) -> Result<(Option<String>, String)> {
        let (exop, _) = ldap
            .with_timeout(self.wait(until))
            .extended(ldap3::exop::WhoAmI)
            .await
            .map_err(|e| DirError::Protocol(e.to_string()))?
            .success()
            .map_err(|e| DirError::Protocol(format!("who-am-i: {e}")))?;
        let authzid = exop
            .val
            .as_deref()
            .and_then(|v| std::str::from_utf8(v).ok())
            .unwrap_or("");
        parse_authzid(authzid)
            .ok_or_else(|| DirError::Protocol(format!("who-am-i named no account: {authzid:?}")))
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs.max(1))
    }

    /// What one step may wait: `timeout_secs`, or what is left before `until` when that is less.
    fn wait(&self, until: Instant) -> Duration {
        self.timeout()
            .min(until.saturating_duration_since(Instant::now()))
    }

    /// Connect to the first domain controller that answers, starting with the last one that did.
    /// Each is given its share of what is left before `until`, split among those not yet tried,
    /// and at most `timeout_secs`.
    async fn connect(
        &self,
        slot: &impl SocketAllowance,
        until: Instant,
    ) -> Result<(ldap3::LdapConnAsync, Ldap)> {
        let mut last = String::from("no domain controller configured");
        let order = try_order(self.cfg.urls.len(), self.preferred.load(Ordering::Relaxed));
        let count = order.len();
        for (tried, index) in order.into_iter().enumerate() {
            let url = &self.cfg.urls[index];
            let now = Instant::now();
            let left = until.saturating_duration_since(now);
            if left.is_zero() {
                last = format!("{last}; no time was left for {url}");
                break;
            }
            let share = left / u32::try_from(count - tried).unwrap_or(u32::MAX);
            let deadline = now + self.timeout().min(share);
            let opened =
                tokio::time::timeout_at(deadline, self.open_controller(slot, url, deadline))
                    .await
                    .map_err(Into::into)
                    .and_then(|result| result)
                    .and_then(|connection| {
                        if Instant::now() < deadline {
                            Ok(connection)
                        } else {
                            Err(io::Error::from(io::ErrorKind::TimedOut).into())
                        }
                    });
            match opened {
                Ok(connection) => {
                    self.preferred.store(index, Ordering::Relaxed);
                    return Ok(connection);
                }
                Err(error) => {
                    tracing::warn!(%url, %error, "domain controller unreachable");
                    last = format!("{url}: {error}");
                }
            }
        }
        Err(DirError::Unreachable(last))
    }

    async fn open_controller(
        &self,
        slot: &impl SocketAllowance,
        url: &str,
        deadline: Instant,
    ) -> std::result::Result<(ldap3::LdapConnAsync, Ldap), Box<dyn std::error::Error + Send + Sync>>
    {
        let url = url::Url::parse(url)?;
        if url.scheme() != "ldaps" {
            return Err(DirError::Config("a domain controller URL must use LDAPS".into()).into());
        }
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .unwrap_or("localhost");
        let name = match url.host() {
            Some(url::Host::Ipv6(ip)) => ServerName::from(ip),
            _ => ServerName::try_from(host.to_owned())?,
        };
        let socket = slot
            .connect(format!("{host}:{}", url.port().unwrap_or(636)))
            .await?;
        let tls = self.handshake(name, socket, deadline).await?;
        Ok(ldap3::LdapConnAsync::from_rustls_stream(tls))
    }

    async fn handshake(
        &self,
        name: ServerName<'static>,
        socket: crate::socket::Socket,
        deadline: Instant,
    ) -> io::Result<tokio_rustls::client::TlsStream<Box<dyn ldap3::TlsIo>>> {
        let connector = TlsConnector::from(Arc::clone(&self.tls));
        let io = Box::new(socket) as Box<dyn ldap3::TlsIo>;
        if self.offload_verification {
            connector
                .connect_with_packet_handler(name, io, |session| {
                    process_controller_packets(session, deadline)
                })
                .await
        } else {
            connector.connect(name, io).await
        }
    }

    async fn bind(
        &self,
        ldap: &mut Ldap,
        bind_name: &str,
        password: &str,
        until: Instant,
    ) -> Result<()> {
        // An empty password is an UNAUTHENTICATED bind, which LDAP reports as success.
        if password.is_empty() {
            return Err(DirError::InvalidCredentials);
        }
        let result = ldap
            .with_timeout(self.wait(until))
            .simple_bind(bind_name, password)
            .await
            .map_err(|e| DirError::Protocol(e.to_string()))?;
        match result.rc {
            0 => Ok(()),
            RC_INVALID_CREDENTIALS => Err(match refusal_in(&result.text) {
                Some(r) => DirError::Refused(r),
                None => DirError::InvalidCredentials,
            }),
            rc => Err(DirError::Protocol(format!(
                "bind returned {rc}: {}",
                result.text
            ))),
        }
    }

    async fn find(
        &self,
        ldap: &mut Ldap,
        username: &str,
        until: Instant,
    ) -> Result<Option<Account>> {
        let filter = format!(
            "(&(objectCategory=person)(objectClass=user)(sAMAccountName={}))",
            escape_filter(username)
        );
        self.find_by(ldap, &filter, username, until).await
    }

    /// The account with this SID, whatever it is called now: a rename in the directory keeps
    /// the SID, so an account checked by SID is not mistaken for a deleted one.
    async fn find_sid(
        &self,
        ldap: &mut Ldap,
        sid: &str,
        username: &str,
        until: Instant,
    ) -> Result<Option<Account>> {
        let value =
            sid_filter(sid).ok_or_else(|| DirError::Protocol(format!("{sid} is not a SID")))?;
        let filter = format!("(&(objectCategory=person)(objectClass=user)(objectSid={value}))");
        self.find_by(ldap, &filter, username, until).await
    }

    async fn find_by(
        &self,
        ldap: &mut Ldap,
        filter: &str,
        username: &str,
        until: Instant,
    ) -> Result<Option<Account>> {
        let (entries, _) = ldap
            .with_timeout(self.wait(until))
            .search(
                &self.base_dn,
                Scope::Subtree,
                filter,
                vec![
                    "objectSid",
                    "sAMAccountName",
                    "displayName",
                    "userAccountControl",
                    "accountExpires",
                ],
            )
            .await
            .map_err(|e| DirError::Protocol(e.to_string()))?
            .success()
            .map_err(|e| DirError::Protocol(e.to_string()))?;
        // A name or SID names one account. Two answers mean the filter is not what it should be,
        // and picking either would sign someone in as an account the directory did not single out.
        if entries.len() > 1 {
            return Err(DirError::Protocol(format!(
                "the directory returned {} accounts for one name",
                entries.len()
            )));
        }
        let entry = match entries.into_iter().next() {
            Some(e) => SearchEntry::construct(e),
            None => return Ok(None),
        };
        let first = |name: &str| entry.attrs.get(name).and_then(|v| v.first()).cloned();
        let sid = entry
            .bin_attrs
            .get("objectSid")
            .and_then(|v| v.first())
            .and_then(|b| sid_to_string(b))
            .ok_or_else(|| DirError::Protocol("the account has no readable objectSid".into()))?;
        let uac = first("userAccountControl")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        let expires = first("accountExpires").and_then(|v| v.parse::<i64>().ok());
        Ok(Some(Account {
            username: first("sAMAccountName")
                .map(|s| s.to_lowercase())
                .unwrap_or_else(|| username.to_owned()),
            display_name: first("displayName"),
            sid,
            disabled: uac & UAC_ACCOUNT_DISABLE != 0,
            expired: expired(expires, crate::store::now()),
        }))
    }

    /// Password sign-in with the name as typed. The account signed in is the one the directory
    /// says the password was checked for, never one looked up by the typed name: AD resolves a
    /// sign-in name before a short name, so the two can be different people. Within
    /// `CALL_BUDGET`.
    pub async fn authenticate(
        &self,
        slot: &impl SocketAllowance,
        typed: &str,
        password: &str,
    ) -> Result<Account> {
        let until = Instant::now() + CALL_BUDGET;
        let bind_name = self
            .sign_in_name(typed)
            .ok_or(DirError::InvalidCredentials)?;
        let (connection, mut ldap) = self.connect(slot, until).await?;
        drive(connection, async move {
            let outcome = async {
                self.bind(&mut ldap, &bind_name, password, until).await?;
                let (domain, short) = self.whoami(&mut ldap, until).await?;
                if let (Some(nb), Some(domain)) = (&self.cfg.netbios, &domain) {
                    if !nb.eq_ignore_ascii_case(domain) {
                        return Err(DirError::OtherDomain(format!("{domain}\\{short}")));
                    }
                }
                // An account may read its own entry, so no service account is needed here.
                let account = self.find(&mut ldap, &short, until).await?.ok_or_else(|| {
                    DirError::Protocol("bound, but the account's entry was not found".into())
                })?;
                if !account.usable() {
                    return Err(DirError::InvalidCredentials);
                }
                Ok(account)
            }
            .await;
            let _ = ldap.with_timeout(self.wait(until)).unbind().await;
            outcome
        })
        .await
    }

    /// Whether a domain controller answers with a certificate that is trusted. Nobody signs in.
    pub async fn answers(&self, slot: &impl SocketAllowance) -> Result<()> {
        let until = Instant::now() + CALL_BUDGET;
        let (connection, mut ldap) = self.connect(slot, until).await?;
        drive(connection, async move {
            let _ = ldap.with_timeout(self.wait(until)).unbind().await;
        })
        .await;
        Ok(())
    }

    /// Look accounts up with the service account. None for an account that no longer exists. Any
    /// failure fails the whole call.
    pub async fn lookup_many(
        &self,
        slot: &impl SocketAllowance,
        service_password: &str,
        usernames: &[String],
    ) -> Result<Vec<(String, Option<Account>)>> {
        let by_name: Vec<(String, Option<String>)> =
            usernames.iter().map(|n| (n.clone(), None)).collect();
        self.lookup_within(slot, service_password, &by_name, None)
            .await?
            .into_iter()
            .map(|(name, found)| found.map(|a| (name, a)))
            .collect()
    }

    /// The one account with this SID, read with the service account, for a sign-in an identity
    /// provider vouched for. None when no account in the search base has it; the SID the
    /// directory returns must be the one asked for. Within `CALL_BUDGET`, search and all.
    pub async fn lookup_by_sid(
        &self,
        slot: &Slot,
        service_password: &str,
        sid: &str,
    ) -> Result<Option<Account>> {
        let wanted =
            canonical_sid(sid).ok_or_else(|| DirError::Protocol(format!("{sid} is not a SID")))?;
        let until = Instant::now() + CALL_BUDGET;
        let found = self
            .lookup_within(
                slot,
                service_password,
                &[(wanted.clone(), Some(wanted.clone()))],
                Some(until),
            )
            .await?
            .pop()
            .map(|(_, found)| found)
            .unwrap_or(Ok(None))?;
        match found {
            Some(account) if account.sid != wanted => Err(DirError::Protocol(format!(
                "asked for {wanted}, the directory answered {}",
                account.sid
            ))),
            other => Ok(other),
        }
    }

    /// As `lookup_many`, for `(username, SID)` pairs: an account with a SID is found by it, one
    /// without by name. A lookup that fails fails only its own account: one unreadable entry
    /// does not stop the checks of everyone else. Connecting and binding still fail the call.
    /// Connecting and binding take at most `CALL_BUDGET`, and each search `timeout_secs`.
    pub async fn lookup_each(
        &self,
        fixed: &FixedSocketBudget,
        service_password: &str,
        accounts: &[(String, Option<String>)],
    ) -> Result<Vec<(String, Result<Option<Account>>)>> {
        self.lookup_within(
            &FixedAllowance::new(fixed, directory_fixed()),
            service_password,
            accounts,
            None,
        )
        .await
    }

    /// `lookup_each`, all of it before `until` when one is given.
    async fn lookup_within(
        &self,
        slot: &impl SocketAllowance,
        service_password: &str,
        accounts: &[(String, Option<String>)],
        until: Option<Instant>,
    ) -> Result<Vec<(String, Result<Option<Account>>)>> {
        let opened = until.unwrap_or_else(|| Instant::now() + CALL_BUDGET);
        let service = self
            .cfg
            .service_account
            .as_deref()
            .and_then(normalize_username)
            .ok_or_else(|| DirError::Config("no service_account configured".into()))?;
        let (connection, mut ldap) = self.connect(slot, opened).await?;
        drive(connection, async move {
            let outcome = async {
                self.bind(
                    &mut ldap,
                    &self.bind_name(&service),
                    service_password,
                    opened,
                )
                .await
                .map_err(|e| match e {
                    DirError::InvalidCredentials => {
                        DirError::Config("the service account's password was refused".into())
                    }
                    DirError::Refused(r) => DirError::Config(format!(
                        "the service account was refused: {r} (data {})",
                        r.code()
                    )),
                    other => other,
                })?;
                let mut out = Vec::with_capacity(accounts.len());
                for (name, sid) in accounts {
                    let search = until.unwrap_or_else(|| Instant::now() + self.timeout());
                    let found = match sid {
                        Some(sid) => self.find_sid(&mut ldap, sid, name, search).await,
                        None => self.find(&mut ldap, name, search).await,
                    };
                    out.push((name.clone(), found));
                }
                Ok(out)
            }
            .await;
            let closing = until.unwrap_or_else(|| Instant::now() + self.timeout());
            let _ = ldap.with_timeout(self.wait(closing)).unbind().await;
            outcome
        })
        .await
    }
}

/// Keep the LDAP driver in the same future as its caller so cancellation closes the socket.
async fn drive<T>(
    connection: ldap3::LdapConnAsync,
    work: impl std::future::Future<Output = T>,
) -> T {
    tokio::pin!(work);
    tokio::select! {
        biased;
        outcome = &mut work => outcome,
        ended = connection.drive() => {
            if let Err(error) = ended {
                tracing::warn!(%error, "directory connection ended");
            }
            work.await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_normalise_from_every_form() {
        assert_eq!(normalize_username("CORP\\JDoe").as_deref(), Some("jdoe"));
        assert_eq!(
            normalize_username("jdoe@corp.example.com").as_deref(),
            Some("jdoe")
        );
        assert_eq!(normalize_username("  JDoe ").as_deref(), Some("jdoe"));
        assert_eq!(normalize_username(""), None);
        assert_eq!(normalize_username("a*b"), None);
        assert_eq!(normalize_username("x(y)"), None);
    }

    #[test]
    fn active_directory_refusal_codes_are_named() {
        let ad = |code: &str| {
            format!("80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {code}, v4563")
        };
        assert_eq!(
            refusal_in(&ad("52e")),
            None,
            "a wrong password named a reason"
        );
        assert_eq!(refusal_in(&ad("532")), Some(Refusal::PasswordMustChange));
        assert_eq!(refusal_in(&ad("773")), Some(Refusal::PasswordMustChange));
        assert_eq!(refusal_in(&ad("775")), Some(Refusal::Locked));
        assert_eq!(refusal_in(&ad("530")), Some(Refusal::Restricted));
        assert_eq!(refusal_in(&ad("531")), Some(Refusal::Restricted));
        assert_eq!(refusal_in(&ad("533")), Some(Refusal::Disabled));
        assert_eq!(refusal_in(&ad("701")), Some(Refusal::Expired));
        assert_eq!(refusal_in("Invalid credentials"), None);
    }

    #[test]
    fn a_whoami_answer_names_the_account_signed_in() {
        assert_eq!(
            parse_authzid("u:CORP\\JDoe"),
            Some((Some("CORP".into()), "jdoe".into()))
        );
        assert_eq!(parse_authzid("u:jdoe"), Some((None, "jdoe".into())));
        assert_eq!(parse_authzid("dn:CN=John,DC=corp"), None);
        assert_eq!(parse_authzid(""), None);
        assert_eq!(parse_authzid("u:CORP\\"), None);
    }

    fn config(netbios: Option<&str>) -> DirectoryConfig {
        let mut text = String::from(
            "domain = \"corp.example.com\"\nurls = [\"ldaps://dc1.corp.example.com\"]\n",
        );
        if let Some(nb) = netbios {
            text.push_str(&format!("netbios = \"{nb}\"\n"));
        }
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn a_sid_becomes_the_filter_for_its_binary_form() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let filter = sid_filter(sid).unwrap();
        let bytes: Vec<u8> = filter
            .split('\\')
            .skip(1)
            .map(|h| u8::from_str_radix(h, 16).unwrap())
            .collect();
        assert_eq!(sid_to_string(&bytes).as_deref(), Some(sid));
        assert!(filter.starts_with("\\01\\05\\00\\00\\00\\00\\00\\05\\15\\00\\00\\00"));
        for bad in ["local:abc", "S-1-5", "S-1-x-21", "S-1-5-21-99999999999", ""] {
            assert_eq!(sid_filter(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_controller_that_last_answered_is_tried_first() {
        assert_eq!(try_order(3, 0), vec![0, 1, 2]);
        assert_eq!(try_order(3, 2), vec![2, 0, 1]);
        assert_eq!(try_order(3, 7), vec![0, 1, 2]);
        assert_eq!(try_order(0, 0), Vec::<usize>::new());
    }

    #[tokio::test]
    async fn controllers_get_the_hybrid_and_older_ones_still_connect() {
        let cert = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/server-cert.pem"
        );
        let tls = controller_tls(Some(cert)).unwrap();
        crate::tls::tests::prefers_the_hybrid_and_falls_back(Arc::new(tls)).await;
    }

    /// A real LDAPS listener stands in for the second controller; the first refuses connections.
    /// `localhost` tries ::1 first, and Windows takes about 2 s to refuse it there.
    #[tokio::test]
    async fn a_controller_that_answered_is_remembered() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let cert_path = format!("{dir}/tests/fixtures/server-cert.pem");
        let certs = CertificateDer::pem_file_iter(&cert_path)
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pki_types::PrivateKeyDer::from_pem_file(format!(
            "{dir}/tests/fixtures/server-key.pem"
        ))
        .unwrap();
        let server = crate::tls::server_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _held = acceptor.accept(s).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let cfg: DirectoryConfig = toml::from_str(&format!(
            "domain = \"corp.example.com\"\nurls = [\"ldaps://127.0.0.1:{closed}\", \"ldaps://localhost:{up}\"]\nca_bundle = '{cert_path}'\ntimeout_secs = 10\n"
        ))
        .unwrap();
        let d = Directory::new(&cfg).unwrap();
        assert!(d
            .connect(&Slot::default(), Instant::now() + CALL_BUDGET)
            .await
            .is_ok());
        assert_eq!(d.preferred.load(Ordering::Relaxed), 1);
    }

    /// Three domain controllers that take the connection and never answer, each allowed 30
    /// seconds: a lookup gives each its share and gives up within `CALL_BUDGET`, where each
    /// waiting its whole timeout would take 90 seconds.
    #[tokio::test(start_paused = true)]
    async fn silent_controllers_share_one_budget() {
        let mut urls = Vec::new();
        for _ in 0..3 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            urls.push(format!(
                "ldaps://127.0.0.1:{}",
                listener.local_addr().unwrap().port()
            ));
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((s, _)) = listener.accept().await {
                    held.push(s);
                }
            });
        }
        let cfg: DirectoryConfig = toml::from_str(&format!(
            "domain = \"corp.example.com\"\nurls = {urls:?}\nservice_account = \"svc\"\n\
             timeout_secs = 30\n"
        ))
        .unwrap();
        let d = Directory::unconnected(&cfg);
        let started = Instant::now();
        let found = d
            .lookup_by_sid(&Slot::default(), "a password", "S-1-5-21-1-2-3-1000")
            .await;
        let took = started.elapsed();
        println!(
            "{} controllers, timeout_secs 30: {took:?}, {found:?}",
            urls.len()
        );
        let Err(DirError::Unreachable(why)) = found else {
            panic!("{found:?}");
        };
        assert!(took <= CALL_BUDGET, "{took:?}");
        assert!(why.starts_with(&urls[2]), "the last was not tried: {why}");
        assert!(!why.contains("no time was left"), "{why}");
    }

    // A domain controller's chain from scripts/directory-fixtures.sh: a root CA no store holds,
    // an intermediate, and a server certificate for localhost, 127.0.0.1 and ::1.
    const DC_ROOT: &str = include_str!("../tests/fixtures/dc-root.pem");
    const DC_INTERMEDIATE: &str = include_str!("../tests/fixtures/dc-intermediate.pem");
    const DC_SERVER_CERT: &str = include_str!("../tests/fixtures/dc-server-cert.pem");
    const DC_SERVER_KEY: &str = include_str!("../tests/fixtures/dc-server-key.pem");

    /// Taken by every test that builds a directory without ca_bundle: on Linux that reads
    /// SSL_CERT_FILE and SSL_CERT_DIR, which some of them set.
    static SYSTEM_STORE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn dc_acceptor() -> tokio_rustls::TlsAcceptor {
        let chain = [DC_SERVER_CERT, DC_INTERMEDIATE]
            .iter()
            .map(|pem| CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
            .collect();
        let key =
            rustls_pki_types::PrivateKeyDer::from_pem_slice(DC_SERVER_KEY.as_bytes()).unwrap();
        let server = crate::tls::server_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(server))
    }

    /// A domain controller stand-in serving the fixture chain on 127.0.0.1 and, when the port is
    /// free there too, on ::1, so `localhost` does not wait out a refusal. Returns the port.
    async fn dc_listener() -> u16 {
        let acceptor = dc_acceptor();
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = tokio::net::TcpListener::bind(("::1", port)).await.ok();
        for listener in std::iter::once(v4).chain(v6) {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                while let Ok((s, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _held = acceptor.accept(s).await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    });
                }
            });
        }
        port
    }

    fn dc_config(url: &str, ca_bundle: Option<&str>) -> DirectoryConfig {
        let mut text =
            format!("domain = \"corp.example.com\"\nurls = [\"{url}\"]\ntimeout_secs = 10\n");
        if let Some(path) = ca_bundle {
            text.push_str(&format!("ca_bundle = '{path}'\n"));
        }
        toml::from_str(&text).unwrap()
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn an_ldaps_handshake_and_session_stay_within_the_kernel_write_allowance() {
        use crate::socket::{SOCKET_SEND_BUFFER_BYTES, WRITE_CHUNK_BYTES};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpSocket;

        let listener = TcpSocket::new_v4().unwrap();
        listener.set_recv_buffer_size(4096).unwrap();
        listener.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = listener.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let root = format!("{}/tests/fixtures/dc-root.pem", env!("CARGO_MANIFEST_DIR"));
        let mut directory =
            Directory::new(&dc_config(&format!("ldaps://{addr}"), Some(&root))).unwrap();
        // The client offers enough distinct application protocols to fill several writes.
        Arc::get_mut(&mut directory.tls).unwrap().alpn_protocols = (0..180_u8)
            .map(|i| {
                let mut protocol = vec![b'p'; 240];
                protocol[0] = i;
                protocol
            })
            .collect();
        directory.offload_verification = true;
        let mut socket = Slot::default().connect(addr).await.unwrap();
        let acks = socket.enable_acks().unwrap();
        let raw = socket.monitor_handle().unwrap();
        let counts = socket.observe_writes();
        let name = ServerName::from(addr.ip());
        let deadline = Instant::now() + Duration::from_secs(10);
        let handshake =
            tokio::spawn(async move { directory.handshake(name, socket, deadline).await });

        let (peer, _) = listener.accept().await.unwrap();
        tokio::time::timeout_at(deadline, async {
            while counts.written.load(Ordering::SeqCst) < 40 * 1024 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the ClientHello did not fill several writes");
        let sample = raw
            .figures(&acks)
            .expect("the socket's acknowledgement count");
        let written = counts.written.load(Ordering::SeqCst) as u64;
        let queued = sample
            .queued
            .unwrap_or_else(|| written.saturating_sub(sample.acknowledged));
        let read_back = raw.send_buffer_size().unwrap();
        let extra = if cfg!(windows) { WRITE_CHUNK_BYTES } else { 0 };
        let mut peer = tokio::time::timeout_at(deadline, dc_acceptor().accept(peer))
            .await
            .unwrap()
            .unwrap();
        let mut client = tokio::time::timeout_at(deadline, handshake)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let handshake_largest = counts.largest.load(Ordering::SeqCst);
        println!("LDAPS handshake: wrote {written}, largest kernel write {handshake_largest}, queued {queued}, send buffer {read_back}, write allowance {extra}; {}", crate::pace::ack_source());
        assert!(
            queued > 0 && queued <= (read_back + extra) as u64,
            "queued {queued}"
        );
        assert!(read_back <= SOCKET_SEND_BUFFER_BYTES);
        assert!(
            handshake_largest <= WRITE_CHUNK_BYTES,
            "largest kernel write {handshake_largest}"
        );
        let payload = vec![23u8; 128 * 1024];
        let mut received = vec![0; payload.len()];
        tokio::time::timeout_at(deadline, async {
            let (write, read) =
                tokio::join!(client.write_all(&payload), peer.read_exact(&mut received));
            write.unwrap();
            read.unwrap();
        })
        .await
        .expect("LDAPS session transfer timed out");
        assert_eq!(received, payload);
        let session_largest = counts.largest.load(Ordering::SeqCst);
        println!("LDAPS session: largest kernel write {session_largest}");
        assert!(session_largest <= WRITE_CHUNK_BYTES);
        drop((client, peer));
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn the_slot_follows_both_ldaps_teardown_orders() {
        let port = dc_listener().await;
        let root = format!("{}/tests/fixtures/dc-root.pem", env!("CARGO_MANIFEST_DIR"));
        let directory = Directory::new(&dc_config(
            &format!("ldaps://127.0.0.1:{port}"),
            Some(&root),
        ))
        .unwrap();
        for browser_first in [false, true] {
            let (permits, slot, close_browser) = crate::availability::browser_slot().await;
            let (driver, _) = directory
                .connect(&slot, Instant::now() + CALL_BUDGET)
                .await
                .unwrap();
            drop(slot);
            if browser_first {
                close_browser.await;
                assert_eq!(
                    permits.available_permits(),
                    0,
                    "the LDAPS driver still owns its socket"
                );
                drop(driver);
            } else {
                drop(driver);
                assert_eq!(permits.available_permits(), 0, "the browser remains open");
                close_browser.await;
            }
            assert_eq!(permits.available_permits(), 1, "both sockets are closed");
        }
    }

    /// Why connecting failed, or None when it succeeded.
    async fn refusal(d: &Directory) -> Option<String> {
        d.connect(&Slot::default(), Instant::now() + CALL_BUDGET)
            .await
            .err()
            .map(|e| e.to_string())
    }

    /// Without ca_bundle, a controller whose chain ends at a CA in no certificate store is refused
    /// as an unknown issuer, by name and by address. The same chain passes with its root as
    /// ca_bundle, so the refusal is the trust decision and not the listener or the names. On the
    /// multi-threaded runtime the service uses, so the verifier runs as it does there.
    #[tokio::test(flavor = "multi_thread")]
    async fn without_a_bundle_a_controller_from_an_unknown_ca_is_refused() {
        let _store = SYSTEM_STORE.lock().await;
        let port = dc_listener().await;
        let root = format!("{}/tests/fixtures/dc-root.pem", env!("CARGO_MANIFEST_DIR"));
        for host in ["localhost", "127.0.0.1"] {
            let url = format!("ldaps://{host}:{port}");
            let bundle = Directory::new(&dc_config(&url, Some(&root))).unwrap();
            assert_eq!(refusal(&bundle).await, None, "{url} against its own CA");
            let system = Directory::new(&dc_config(&url, None)).unwrap();
            let why = refusal(&system).await;
            assert!(
                why.as_deref()
                    .is_some_and(|e| e.contains("invalid peer certificate: UnknownIssuer")),
                "{url} without ca_bundle: {why:?}"
            );
        }
    }

    #[derive(Debug)]
    struct Slow {
        delegate: Arc<dyn rustls::client::danger::ServerCertVerifier>,
        state: Arc<AtomicUsize>,
    }

    impl rustls::client::danger::ServerCertVerifier for Slow {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: rustls_pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            if matches!(name, ServerName::DnsName(_)) {
                self.state.store(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(3));
                self.state.store(2, Ordering::SeqCst);
            }
            self.delegate
                .verify_server_cert(end_entity, intermediates, name, ocsp_response, now)
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            self.delegate.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            self.delegate.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.delegate.supported_verify_schemes()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_slow_verification_leaves_time_for_the_next_controller() {
        let port = dc_listener().await;
        let root = format!("{}/tests/fixtures/dc-root.pem", env!("CARGO_MANIFEST_DIR"));
        let mut cfg = dc_config(&format!("ldaps://localhost:{port}"), Some(&root));
        cfg.urls.push(format!("ldaps://127.0.0.1:{port}"));
        let mut directory = Directory::new(&cfg).unwrap();
        directory.offload_verification = true;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(&root).unwrap())
            .unwrap();
        let state = Arc::new(AtomicUsize::new(0));
        let delegate = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        Arc::get_mut(&mut directory.tls)
            .unwrap()
            .dangerous()
            .set_certificate_verifier(Arc::new(Slow {
                delegate,
                state: state.clone(),
            }));

        let started = Instant::now();
        let budget = Duration::from_secs(2);
        let connection = directory.connect(&Slot::default(), started + budget).await;
        let elapsed = started.elapsed();
        println!(
            "LDAPS connected in {elapsed:?}; controller index {}; slow verifier state {}",
            directory.preferred.load(Ordering::Relaxed),
            state.load(Ordering::SeqCst)
        );
        assert!(
            (budget / 2..budget).contains(&elapsed),
            "connect took {elapsed:?}"
        );
        assert!(connection.is_ok(), "the second controller did not answer");
        assert_eq!(directory.preferred.load(Ordering::Relaxed), 1);
        assert_eq!(
            state.load(Ordering::SeqCst),
            1,
            "the first verifier should still be running"
        );
    }

    /// Points the system store at given files for the rest of a test (Linux reads SSL_CERT_FILE
    /// and SSL_CERT_DIR in place of the system's CA certificates), then puts the variables back.
    #[cfg(target_os = "linux")]
    struct SystemStoreAt {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    #[cfg(target_os = "linux")]
    impl SystemStoreAt {
        fn new(file: &std::path::Path, dir: &std::path::Path) -> Self {
            let saved = ["SSL_CERT_FILE", "SSL_CERT_DIR"]
                .into_iter()
                .map(|k| (k, std::env::var_os(k)))
                .collect();
            std::env::set_var("SSL_CERT_FILE", file);
            std::env::set_var("SSL_CERT_DIR", dir);
            Self { saved }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for SystemStoreAt {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    /// On Linux the fallback is webpki over the system's CA certificates: with none, the
    /// directory fails at start as a configuration error, and with the fixture root as the
    /// system store, the controller passes by name and by address.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn on_linux_the_fallback_reads_the_system_ca_certificates_at_start() {
        let _store = SYSTEM_STORE.lock().await;
        let dir = std::env::temp_dir().join(format!("wa-dc-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let root = dir.join("root.pem");
        std::fs::write(&root, DC_ROOT).unwrap();
        let port = dc_listener().await;
        {
            let _at = SystemStoreAt::new(&empty, &dir.join("none"));
            match Directory::new(&dc_config("ldaps://localhost:636", None)) {
                Err(DirError::Config(e)) => assert!(e.contains("No CA certificates"), "{e}"),
                other => panic!("an empty system store started: {:?}", other.err()),
            }
        }
        {
            let _at = SystemStoreAt::new(&root, &dir.join("none"));
            for host in ["localhost", "127.0.0.1"] {
                let url = format!("ldaps://{host}:{port}");
                let d = Directory::new(&dc_config(&url, None)).unwrap();
                assert_eq!(refusal(&d).await, None, "{url}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A certificate placed in one of LocalMachine's stores by certutil, removed on drop.
    #[cfg(windows)]
    struct StoreEntry {
        store: &'static str,
        thumbprint: String,
    }

    #[cfg(windows)]
    impl StoreEntry {
        fn thumbprint(pem: &str) -> String {
            let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &der)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }

        fn present(store: &str, thumbprint: &str) -> bool {
            certutil(&["-store", store, thumbprint])
        }

        fn add(store: &'static str, pem: &str, file: &std::path::Path) -> Self {
            let thumbprint = Self::thumbprint(pem);
            assert!(
                !Self::present(store, &thumbprint),
                "{thumbprint} is already in {store}: this test would remove it"
            );
            std::fs::write(file, pem).unwrap();
            let entry = Self { store, thumbprint };
            assert!(
                certutil(&["-addstore", store, &file.to_string_lossy()]),
                "certutil -addstore {store}"
            );
            entry
        }

        fn remove(&self) -> bool {
            certutil(&["-delstore", self.store, &self.thumbprint])
                && !Self::present(self.store, &self.thumbprint)
        }
    }

    #[cfg(windows)]
    impl Drop for StoreEntry {
        fn drop(&mut self) {
            let _ = self.remove();
        }
    }

    #[cfg(windows)]
    fn certutil(args: &[&str]) -> bool {
        std::process::Command::new("certutil")
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Windows' own distrust reaches the fallback. With the fixture root in LocalMachine\Root the
    /// controller passes by name and by address; with its intermediate in LocalMachine\Disallowed
    /// it is refused, by the directory already running and by a new one. It changes the machine's
    /// certificate stores, so it runs only where WEB_ACCESS_STORE_TEST=1 marks the machine
    /// disposable (GitHub's Windows job), and it removes both certificates.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "changes LocalMachine's certificate stores; runs with WEB_ACCESS_STORE_TEST=1 on a disposable machine"]
    async fn without_a_bundle_a_chain_windows_distrusts_is_refused() {
        assert_eq!(
            std::env::var("WEB_ACCESS_STORE_TEST").as_deref(),
            Ok("1"),
            "not changing this machine's certificate stores: WEB_ACCESS_STORE_TEST=1 marks a disposable machine"
        );
        let dir = std::env::temp_dir().join(format!("wa-dc-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let port = dc_listener().await;
        let urls = [
            format!("ldaps://localhost:{port}"),
            format!("ldaps://127.0.0.1:{port}"),
        ];
        let refused = |why: &Option<String>| {
            why.as_deref()
                .is_some_and(|e| e.contains("invalid peer certificate"))
        };

        for url in &urls {
            let why = refusal(&Directory::new(&dc_config(url, None)).unwrap()).await;
            assert!(refused(&why), "{url} before its root is trusted: {why:?}");
        }

        let root = StoreEntry::add("Root", DC_ROOT, &dir.join("root.pem"));
        let running: Vec<Directory> = urls
            .iter()
            .map(|url| Directory::new(&dc_config(url, None)).unwrap())
            .collect();
        for (url, d) in urls.iter().zip(&running) {
            assert_eq!(refusal(d).await, None, "{url} with its root trusted");
        }

        let distrusted = StoreEntry::add("Disallowed", DC_INTERMEDIATE, &dir.join("int.pem"));
        for (url, d) in urls.iter().zip(&running) {
            let why = refusal(d).await;
            assert!(
                refused(&why),
                "{url}, running, intermediate distrusted: {why:?}"
            );
            let why = refusal(&Directory::new(&dc_config(url, None)).unwrap()).await;
            assert!(
                refused(&why),
                "{url}, new, intermediate distrusted: {why:?}"
            );
            println!("{url}: {}", why.unwrap_or_default());
        }

        assert!(
            distrusted.remove(),
            "removing the intermediate from Disallowed"
        );
        assert!(root.remove(), "removing the root from Root");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_sign_in_binds_as_typed_when_it_names_a_domain() {
        let d = Directory::unconnected(&config(Some("CORP")));
        assert_eq!(d.sign_in_name("JDoe").as_deref(), Some("CORP\\jdoe"));
        assert_eq!(
            d.sign_in_name(" john.doe@company.com ").as_deref(),
            Some("john.doe@company.com")
        );
        assert_eq!(
            d.sign_in_name("OTHER\\jdoe").as_deref(),
            Some("OTHER\\jdoe")
        );
        assert_eq!(d.sign_in_name("a*b"), None);
        assert_eq!(d.sign_in_name(""), None);
        let bare = Directory::unconnected(&config(None));
        assert_eq!(
            bare.sign_in_name("jdoe").as_deref(),
            Some("jdoe@corp.example.com")
        );
        // Without netbios nothing checks the domain WhoAmI reports, so a name from another
        // domain is bound in this one.
        assert_eq!(
            bare.sign_in_name("EMEA\\jdoe").as_deref(),
            Some("jdoe@corp.example.com")
        );
        assert_eq!(
            bare.sign_in_name("jdoe@emea.example.com").as_deref(),
            Some("jdoe@corp.example.com")
        );
    }

    #[test]
    fn filter_values_are_escaped() {
        assert_eq!(escape_filter("a*(b)\\"), "a\\2a\\28b\\29\\5c");
    }

    #[test]
    fn a_sid_renders_in_its_string_form() {
        // S-1-5-21-1004336348-1177238915-682003330-512
        let bytes = [
            1u8, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xdc, 0xf4, 0xdc, 0x3b, 0x83, 0x3d, 0x2b, 0x46,
            0x82, 0x8b, 0xa6, 0x28, 0x00, 0x02, 0x00, 0x00,
        ];
        assert_eq!(
            sid_to_string(&bytes).as_deref(),
            Some("S-1-5-21-1004336348-1177238915-682003330-512")
        );
        assert_eq!(sid_to_string(&bytes[..10]), None);
    }

    #[test]
    fn account_expiry_reads_filetime() {
        assert!(!expired(None, 1_800_000_000));
        assert!(!expired(Some(0), 1_800_000_000));
        assert!(!expired(Some(i64::MAX), 1_800_000_000));
        // 2020-01-01T00:00:00Z as FILETIME.
        let y2020 = (1_577_836_800 + 11_644_473_600) * 10_000_000;
        assert!(expired(Some(y2020), 1_800_000_000));
        assert!(!expired(Some(y2020), 1_500_000_000));
    }

    #[test]
    fn the_base_dn_derives_from_the_domain() {
        assert_eq!(base_dn_for("corp.example.com"), "DC=corp,DC=example,DC=com");
    }
}
