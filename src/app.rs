//! Everything a request handler needs, built once at start.

use crate::auth::Tickets;
use crate::config::Config;
use crate::directory::Directory;
use crate::live::LiveSessions;
use crate::migrate::PendingImport;
use crate::proxy::{tls_setup, TlsSetup};
use crate::store::{ImportRow, Store};
use crate::vault::{local_protector, Vault, VaultError};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Password hashes computed at once. Each Argon2 run holds 64 MiB.
pub const HASH_PERMITS: usize = 4;

const META_DIRECTORY_PASSWORD: &str = "directory_password";
const AAD_DIRECTORY_PASSWORD: &[u8] = b"directory service password";
pub const META_FROZEN: &str = "frozen";
/// Set with a freeze an export sets, cleared once the export hands over its archive. Found at
/// start, it marks a freeze whose export never finished.
pub const META_FREEZE_PENDING: &str = "freeze_pending";
/// Names this database's contents. Every import gives the imported database a new one, so a page
/// loaded before an import is told apart from one loaded after it.
pub const META_INSTANCE: &str = "instance";
const META_SEEDED: &str = "seeded_from_config";
/// Set in a database this version or a later one created. Without it the proxy was installed
/// when a config with no [https] section meant plain HTTP.
const META_PLAIN_HTTP_ASKED: &str = "plain_http_is_asked_for";

pub struct App {
    pub cfg: Config,
    pub store: Store,
    pub vault: Vault,
    /// None when only local accounts sign in.
    pub directory: Option<Directory>,
    /// Single sign-on, when `[saml]` is configured.
    pub saml: Option<crate::saml::ServiceProvider>,
    pub tickets: Tickets,
    pub live: LiveSessions,
    pub target_tls: TlsSetup,
    /// True when the listener speaks HTTPS: the cookie's Secure attribute, and HSTS.
    pub secure_cookies: bool,
    pub host_name: String,
    pub imports: Mutex<HashMap<String, PendingImport>>,
    /// Requests hold it shared; an import, and an export, hold it exclusively. So no request
    /// straddles a database swap, and no edit lands between a freeze and its snapshot.
    pub gate: tokio::sync::RwLock<()>,
    /// Bumped by every import. Work that read the database, left the gate for something slow, and
    /// came back checks it before acting on what it read.
    generation: AtomicU64,
    /// Bounds concurrent password hashing, whatever the connection count.
    pub hash_permits: Arc<tokio::sync::Semaphore>,
    /// Bounds the SAML responses checked at once, each on a blocking thread, and those waiting.
    pub saml_checks: crate::sso::CheckQueue,
    /// One export at a time, so a failed export can only undo a freeze it set itself.
    pub export_lock: Arc<tokio::sync::Mutex<()>>,
    /// Notified when an export has packaged its archive, so a test can cancel it at that step.
    #[cfg(test)]
    pub packaged: tokio::sync::Notify,
    /// Failed local-account sign-ins, per username.
    pub throttle: crate::auth::Throttle,
    /// Failed directory sign-ins, per client address.
    pub address_throttle: crate::auth::Throttle,
    /// Single sign-on responses refused, per client address, against the same budget.
    pub saml_throttle: crate::auth::Throttle,
    /// Refused sign-ins on their way to the activity log, written off the response path.
    pub refusals: crate::refusals::RefusalLog,
    /// Bytes of request bodies read before their sender is known, across every connection.
    pub bodies: crate::bodies::BodyBudget,
    /// How the directory account checks last went, for the Migration tab.
    pub revocation: Mutex<RevocationHealth>,
    /// Files on the clipboard channel are scanned before they are passed on; none when off.
    pub scan: Option<Arc<crate::scan::ScanService>>,
    /// Messages for users' pages, such as a file refused by the scan.
    pub notices: crate::scan::Notices,
    /// Wake-on-LAN requests in flight, one per server.
    pub wakes: crate::wake::Wakes,
}

/// The last directory account check. `error` is set while checks fail, and nothing is revoked
/// then: a disabled account keeps its sessions until the checks work again.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct RevocationHealth {
    pub last_run: Option<i64>,
    pub last_ok: Option<i64>,
    pub error: Option<String>,
    /// Accounts checked in the last pass that ran.
    pub checked: usize,
    /// Accounts whose lookup failed in the last pass, and so were not checked.
    pub unread: Vec<String>,
}

impl App {
    pub fn new(cfg: Config) -> Result<Self, Box<dyn std::error::Error>> {
        let data_dir = cfg.data_dir();
        std::fs::create_dir_all(&data_dir)?;
        let new = !cfg.database_path().exists();
        let store = Store::open_serving(&cfg.database_path())?;
        if new {
            store.set_flag(META_PLAIN_HTTP_ASKED, true)?;
        }
        let vault = Vault::load(&store, local_protector(&data_dir)?)?;
        let directory = cfg.directory.as_ref().map(Directory::new).transpose()?;
        let target_tls = tls_setup(&cfg.tls)?;
        let secure = cfg.https.is_some();
        let saml = cfg
            .saml
            .as_ref()
            .map(crate::saml::ServiceProvider::load)
            .transpose()?;
        let mut app = Self::from_parts(
            cfg,
            store,
            vault,
            directory,
            target_tls,
            host_name(),
            secure,
        );
        app.saml = saml;
        app.seed_from_config()?;
        if app.store.meta_get(META_INSTANCE)?.is_none() {
            new_instance(&app.store)?;
        }
        Ok(app)
    }

    /// This database's instance. Empty if it cannot be read, which no page carries, so a change
    /// that needs it is refused rather than let through.
    pub fn instance(&self) -> String {
        match self.store.meta_get(META_INSTANCE) {
            Ok(Some(v)) => String::from_utf8_lossy(&v).into_owned(),
            _ => String::new(),
        }
    }

    /// Whether the config must say `allow_plain_http` before the proxy serves without HTTPS. Not
    /// for a proxy from before the setting: it keeps serving, with a warning.
    pub fn plain_http_is_asked_for(&self) -> Result<bool, crate::store::StoreError> {
        self.store.flag(META_PLAIN_HTTP_ASKED)
    }

    /// `new`, for the process that serves. Only it settles what an earlier run left behind:
    /// command-line tools open the same database while the service runs, and must not lift the
    /// freeze of an export still in progress.
    pub fn for_serving(cfg: Config) -> Result<Self, Box<dyn std::error::Error>> {
        let app = Self::new(cfg)?;
        app.lift_stranded_freeze()?;
        crate::migrate::sweep_temp_files(
            &app.cfg.data_dir(),
            std::time::Duration::from_secs(60 * 60),
        );
        crate::scan::scanner::clear_staging(&app.cfg.data_dir());
        Ok(app)
    }

    /// A freeze whose export never handed over its archive, because the service stopped, crashed
    /// or lost power mid-export, is lifted when the service starts. Returns whether one was.
    pub fn lift_stranded_freeze(&self) -> Result<bool, crate::store::StoreError> {
        if !self.store.flag(META_FREEZE_PENDING)? {
            return Ok(false);
        }
        self.store.set_flag(META_FROZEN, false)?;
        self.store.set_flag(META_FREEZE_PENDING, false)?;
        self.store.audit(
            "system",
            "unfreeze",
            "the export that froze this proxy did not finish",
        );
        tracing::warn!("lifted a freeze left by an export that did not finish");
        Ok(true)
    }

    pub fn from_parts(
        cfg: Config,
        store: Store,
        vault: Vault,
        directory: Option<Directory>,
        target_tls: TlsSetup,
        host_name: String,
        secure_cookies: bool,
    ) -> Self {
        let scan = crate::scan::ScanService::new(&cfg.scan, &cfg.data_dir());
        let per_address = cfg
            .directory
            .as_ref()
            .map_or(0, |d| d.failed_signins_per_address);
        // Single sign-on refusals are counted whether or not a directory is configured: without
        // one nothing can sign in, but a sender can still be refused.
        let saml_per_address = cfg
            .directory
            .as_ref()
            .map_or(crate::config::DEFAULT_FAILED_SIGNINS_PER_ADDRESS, |d| {
                d.failed_signins_per_address
            });
        Self {
            secure_cookies,
            host_name,
            cfg,
            store,
            vault,
            directory,
            saml: None,
            tickets: Tickets::default(),
            live: LiveSessions::default(),
            target_tls,
            imports: Mutex::new(HashMap::new()),
            gate: tokio::sync::RwLock::new(()),
            generation: AtomicU64::new(0),
            hash_permits: Arc::new(tokio::sync::Semaphore::new(HASH_PERMITS)),
            saml_checks: crate::sso::CheckQueue::new(),
            export_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            packaged: tokio::sync::Notify::new(),
            throttle: crate::auth::Throttle::default(),
            address_throttle: crate::auth::Throttle::new("directory sign-ins", per_address),
            saml_throttle: crate::auth::Throttle::new("single sign-on", saml_per_address),
            refusals: crate::refusals::RefusalLog::new(),
            bodies: crate::bodies::BodyBudget::new(),
            revocation: Mutex::new(RevocationHealth::default()),
            scan,
            notices: crate::scan::Notices::default(),
            wakes: crate::wake::Wakes::new(crate::wake::PLAN),
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Called by an import, under the exclusive gate, once the new database is in place.
    pub fn bump_generation(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// `[[target]]` entries become servers in an "Imported" group, once, into an empty database.
    fn seed_from_config(&self) -> Result<(), Box<dyn std::error::Error>> {
        if self.cfg.target.is_empty()
            || self.store.flag(META_SEEDED)?
            || !self.store.servers_empty()?
        {
            return Ok(());
        }
        let rows: Vec<ImportRow> = self
            .cfg
            .target
            .iter()
            .map(|t| ImportRow {
                name: t.id.clone(),
                host: t.host.clone(),
                port: Some(t.port),
                group: Some(Some("Imported".into())),
                domain: None,
                wake: None,
            })
            .collect();
        let (created, _) = self.store.servers_import(&rows)?;
        self.store.set_flag(META_SEEDED, true)?;
        self.store.audit(
            "system",
            "servers.seed",
            &format!("{created} server(s) from config.toml"),
        );
        tracing::info!(created, "seeded servers from config.toml");
        Ok(())
    }

    pub fn frozen(&self) -> bool {
        self.store.flag(META_FROZEN).unwrap_or(false)
    }

    pub fn directory_password(&self) -> Result<Option<String>, VaultError> {
        match self.store.meta_get(META_DIRECTORY_PASSWORD)? {
            None => Ok(None),
            Some(blob) => {
                let plain = self.vault.open_value(AAD_DIRECTORY_PASSWORD, &blob)?;
                Ok(Some(String::from_utf8_lossy(&plain).into_owned()))
            }
        }
    }

    pub fn set_directory_password(&self, password: &str) -> Result<(), VaultError> {
        let blob = self
            .vault
            .seal_value(AAD_DIRECTORY_PASSWORD, password.as_bytes())?;
        self.store.meta_set(META_DIRECTORY_PASSWORD, &blob)?;
        Ok(())
    }

    pub fn directory_password_set(&self) -> bool {
        matches!(self.store.meta_get(META_DIRECTORY_PASSWORD), Ok(Some(_)))
    }

    /// Start the credential store over; see `Vault::reset`. The directory service account's
    /// password was sealed under the old key, so it goes too.
    pub fn reset_credential_store(&self) -> Result<usize, VaultError> {
        self.vault.reset(&self.store, &[META_DIRECTORY_PASSWORD])
    }

    pub fn is_admin(&self, user: &crate::store::User) -> bool {
        user.is_admin || self.cfg.is_bootstrap_admin(&user.username)
    }

    /// The directory, when it has a service account for lookups.
    pub fn lookup_directory(&self) -> Option<&Directory> {
        self.directory.as_ref().filter(|d| d.has_service_account())
    }
}

/// Give a database a new instance.
pub fn new_instance(store: &Store) -> Result<(), crate::store::StoreError> {
    store.meta_set(META_INSTANCE, &crate::auth::random_token().as_bytes()[..32])
}

/// This machine's name, for export file names and the import confirmation.
pub fn host_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_owned())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "web-access".to_owned())
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_in(dir: &std::path::Path) -> Config {
        let text = format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\nadmins = [\"boss\"]\nallow_local_accounts = true\n[tls]\nverify = \"insecure\"\n",
            dir.to_string_lossy()
        );
        Config::parse("test", &text).unwrap()
    }

    /// A freeze stranded by an export that never finished (the service stopped, crashed or lost
    /// power) is lifted when the service next starts, and not by a command-line tool, which may run
    /// while the service's export is still in progress. A freeze with no export pending stays.
    #[test]
    fn a_stranded_freeze_is_lifted_when_the_service_starts_and_only_then() {
        let dir = std::env::temp_dir().join(format!(
            "web-access-test-{}",
            &crate::auth::random_token()[..12]
        ));
        let app = App::for_serving(config_in(&dir)).unwrap();
        app.store.set_flag(META_FREEZE_PENDING, true).unwrap();
        app.store.set_flag(META_FROZEN, true).unwrap();
        drop(app);
        let tool = App::new(config_in(&dir)).unwrap();
        assert!(
            tool.vault.is_unlocked(),
            "the credential store's local key did not open when the store was reopened"
        );
        assert!(
            tool.frozen(),
            "a command-line tool lifted a freeze whose export may still be running"
        );
        drop(tool);
        let app = App::for_serving(config_in(&dir)).unwrap();
        assert!(
            app.vault.is_unlocked(),
            "the service reopened a locked credential store"
        );
        assert!(!app.frozen(), "a stranded freeze survived a restart");
        app.store.set_flag(META_FROZEN, true).unwrap();
        drop(app);
        let app = App::for_serving(config_in(&dir)).unwrap();
        assert!(
            app.frozen(),
            "a freeze with no export pending was lifted at start"
        );
    }
}
