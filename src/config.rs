//! Configuration: where to listen, how to reach the directory, where the data lives.
//!
//! Servers, groups, users and assignments are NOT here. They live in the database and are managed
//! from the admin pages. `[[target]]` entries are read once, to seed an empty database.

use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
pub struct Config {
    /// Address the listener binds to.
    pub listen: String,
    /// Serve HTTPS.
    #[serde(default)]
    pub https: Option<Https>,
    /// Without `[https]`, serve plain HTTP: for a proxy behind another web server that does HTTPS.
    #[serde(default)]
    pub allow_plain_http: bool,
    /// How the proxy validates RDP targets' certificates.
    pub tls: Tls,
    /// Active Directory sign-in. Optional when local accounts are allowed.
    #[serde(default)]
    pub directory: Option<DirectoryConfig>,
    /// Single sign-on through the site's SAML identity provider, beside the password sign-in.
    #[serde(default)]
    pub saml: Option<SamlConfig>,
    /// Accounts that are always administrators, so the management plane cannot lock itself out.
    #[serde(default)]
    pub admins: Vec<String>,
    /// Let accounts created with `local-account` sign in. They are checked against a hash in the
    /// database, never against the directory.
    #[serde(default)]
    pub allow_local_accounts: bool,
    /// Holds the database and, off Windows, the local key file. Defaults to the directory holding
    /// the config file.
    #[serde(default)]
    pub data_dir: Option<String>,
    /// Connections served at once; more are closed on accept. A WebSocket's connection counts for
    /// its whole life, its established RDP session included.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Days the activity log keeps an entry.
    #[serde(default = "default_audit_days")]
    pub audit_days: u32,
    /// Seeds an empty database, then ignored.
    #[serde(default)]
    pub target: Vec<Target>,
    /// How files crossing the clipboard channel are scanned before they are passed on.
    #[serde(default)]
    pub scan: Scan,
    /// Keys in the file that nothing reads, such as a misspelt `service_acount`. Logged at start.
    #[serde(skip)]
    pub unknown: Vec<String>,
}

/// Every key the file may hold, by table. Anything else is reported by `unknown_keys`.
const KNOWN: &[(&str, &[&str])] = &[
    (
        "",
        &[
            "listen",
            "https",
            "allow_plain_http",
            "tls",
            "directory",
            "saml",
            "admins",
            "allow_local_accounts",
            "data_dir",
            "max_connections",
            "audit_days",
            "target",
            "scan",
        ],
    ),
    (
        "scan",
        &[
            "scanner",
            "command",
            "clean_exit_codes",
            "detected_exit_codes",
            "timeout_secs",
            "max_staged_mb",
            "check_every_mins",
        ],
    ),
    ("https", &["cert", "key"]),
    ("tls", &["verify", "ca_bundle"]),
    (
        "directory",
        &[
            "domain",
            "netbios",
            "urls",
            "ca_bundle",
            "base_dn",
            "service_account",
            "timeout_secs",
            "check_interval_secs",
            "failed_signins_per_address",
        ],
    ),
    (
        "saml",
        &[
            "url",
            "idp_metadata",
            "entity_id",
            "sid_attribute",
            "clock_skew_secs",
        ],
    ),
    ("target", &["id", "host", "port"]),
];

/// Dotted names of the keys `KNOWN` does not list.
fn unknown_keys(text: &str) -> Vec<String> {
    let Ok(root) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let known = |table: &str| {
        KNOWN
            .iter()
            .find(|(t, _)| *t == table)
            .map_or(&[][..], |(_, keys)| *keys)
    };
    let mut found = Vec::new();
    for (key, value) in &root {
        if !known("").contains(&key.as_str()) {
            found.push(key.clone());
            continue;
        }
        let tables: Vec<&toml::Table> = match value {
            toml::Value::Table(t) => vec![t],
            toml::Value::Array(items) => items.iter().filter_map(|v| v.as_table()).collect(),
            _ => continue,
        };
        for t in tables {
            for inner in t.keys() {
                if !known(key).contains(&inner.as_str()) {
                    found.push(format!("{key}.{inner}"));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// `amsi` hands each file to the anti-malware product registered with Windows (Trellix, Defender);
/// `command` runs a scanner program on a copy; `off` passes the clipboard channel through unread.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Scanner {
    Amsi,
    Command,
    Off,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct Scan {
    pub scanner: Scanner,
    /// For `command`: the program and its arguments; `{file}` is replaced by the copy's path.
    pub command: Vec<String>,
    pub clean_exit_codes: Vec<i32>,
    pub detected_exit_codes: Vec<i32>,
    /// A file that has no verdict in this time is refused.
    pub timeout_secs: u64,
    /// Bytes held for scanning at once, across every session; a transfer past it is refused.
    pub max_staged_mb: u64,
    /// How often the scanner is shown the EICAR test file. Each check is one detection in the
    /// anti-malware product's own log.
    pub check_every_mins: u64,
}

impl Scan {
    fn check(&self) -> Result<(), String> {
        if self.scanner == Scanner::Amsi && !cfg!(windows) {
            return Err("scanner = \"amsi\" needs Windows".into());
        }
        if self.scanner == Scanner::Command {
            if self.command.is_empty() {
                return Err("scanner = \"command\" needs command = [program, args...]".into());
            }
            if !self.command.iter().any(|a| a.contains("{file}")) {
                return Err("command must pass the file as {file}".into());
            }
            if self.detected_exit_codes.is_empty() {
                return Err("detected_exit_codes lists no code".into());
            }
            if self
                .clean_exit_codes
                .iter()
                .any(|c| self.detected_exit_codes.contains(c))
            {
                return Err("an exit code cannot mean both clean and detected".into());
            }
        }
        within("timeout_secs", self.timeout_secs, 1..=MAX_SCAN_TIMEOUT_SECS)?;
        within("max_staged_mb", self.max_staged_mb, 1..=MAX_STAGED_MB)?;
        if !(5..=1440).contains(&self.check_every_mins) {
            return Err("check_every_mins must be 5 to 1440".into());
        }
        Ok(())
    }
}

impl Default for Scan {
    fn default() -> Self {
        Self {
            scanner: if cfg!(windows) {
                Scanner::Amsi
            } else {
                Scanner::Off
            },
            command: Vec::new(),
            clean_exit_codes: vec![0],
            detected_exit_codes: Vec::new(),
            timeout_secs: 120,
            max_staged_mb: 2048,
            check_every_mins: 60,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct Https {
    /// PEM certificate chain, leaf first.
    pub cert: String,
    /// PEM private key.
    pub key: String,
}

#[derive(Debug, Deserialize)]
pub struct Tls {
    pub verify: VerifyMode,
    /// PEM bundle of the CA that issues target certificates. Required by `VerifyMode::Ca`.
    pub ca_bundle: Option<String>,
}

/// NO DEFAULT ON PURPOSE. Whether the proxy checks which machine it connected to is a decision an
/// operator states.
#[derive(Debug, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum VerifyMode {
    /// Validate the target certificate against `ca_bundle`.
    Ca,
    /// Accept only the certificate an administrator trusted for that server.
    Approve,
    /// Accept any certificate.
    Insecure,
}

/// The Active Directory users sign in against.
#[derive(Debug, Deserialize, Clone)]
pub struct DirectoryConfig {
    /// DNS domain, e.g. `corp.example.com`. Forms the bind name `user@domain` and the default base DN.
    pub domain: String,
    /// NetBIOS domain name. When set, binds use `NETBIOS\user`, which works whatever UPN suffix an
    /// account carries.
    #[serde(default)]
    pub netbios: Option<String>,
    /// Domain controllers, tried in order. `ldaps://` only.
    pub urls: Vec<String>,
    /// PEM bundle for the domain controllers' certificates. Absent: the operating system's own
    /// certificate verification.
    #[serde(default)]
    pub ca_bundle: Option<String>,
    /// Search base. Absent: derived from `domain`.
    #[serde(default)]
    pub base_dn: Option<String>,
    /// Read-only account for account-state checks. Its password is set from the admin pages or
    /// with `set-secret directory`, never here.
    #[serde(default)]
    pub service_account: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// How often signed-in accounts are re-checked with the service account.
    #[serde(default = "default_check_interval")]
    pub check_interval_secs: u64,
    /// Wrong passwords one client address may try in five minutes; after that its sign-ins are
    /// refused without asking the directory. 0 for no limit.
    #[serde(default = "default_failed_signins_per_address")]
    pub failed_signins_per_address: usize,
}

impl DirectoryConfig {
    /// The ranges and lengths of the settings a sign-in's work carries.
    fn check(&self) -> Result<(), String> {
        within("urls", self.urls.len(), 1..=MAX_DIRECTORY_URLS)
            .map_err(|_| format!("urls must list 1 to {MAX_DIRECTORY_URLS} domain controllers"))?;
        within(
            "timeout_secs",
            self.timeout_secs,
            1..=crate::directory::CALL_BUDGET.as_secs(),
        )?;
        within(
            "check_interval_secs",
            self.check_interval_secs,
            CHECK_INTERVAL_SECS,
        )?;
        for url in &self.urls {
            at_most("each of urls", url, SETTING_MAX_BYTES)?;
        }
        at_most("domain", &self.domain, SETTING_MAX_BYTES)?;
        for (name, value) in [
            ("netbios", &self.netbios),
            ("base_dn", &self.base_dn),
            ("service_account", &self.service_account),
        ] {
            if let Some(value) = value {
                at_most(name, value, SETTING_MAX_BYTES)?;
            }
        }
        Ok(())
    }
}

/// The site's SAML 2.0 identity provider.
#[derive(Debug, Deserialize, Clone)]
pub struct SamlConfig {
    /// The address users open the proxy at, such as `https://access.example.com`. The assertion
    /// consumer service is `<url>/api/saml/acs`.
    pub url: String,
    /// The identity provider's metadata file, exported by IT. Read at start.
    pub idp_metadata: String,
    /// This proxy's name at the identity provider. Default `<url>/api/saml/metadata`.
    #[serde(default)]
    pub entity_id: Option<String>,
    /// The attribute that carries the account's SID.
    #[serde(default = "default_sid_attribute")]
    pub sid_attribute: String,
    /// Clock difference allowed between this proxy and the identity provider, at most 300.
    #[serde(default = "default_clock_skew")]
    pub clock_skew_secs: u64,
}

impl SamlConfig {
    fn base(&self) -> &str {
        self.url.trim_end_matches('/')
    }

    pub fn acs_url(&self) -> String {
        format!("{}/api/saml/acs", self.base())
    }

    pub fn entity_id(&self) -> String {
        self.entity_id
            .clone()
            .unwrap_or_else(|| format!("{}/api/saml/metadata", self.base()))
    }

    fn check(&self) -> Result<(), String> {
        let rest = self
            .url
            .strip_prefix("https://")
            .ok_or("url must start with https://: the sign-in cookie needs a secure page")?;
        if rest.trim_end_matches('/').is_empty() || self.url.contains(['?', '#', ' ']) {
            return Err(
                "url must be the address users open, such as https://access.example.com".into(),
            );
        }
        if self.idp_metadata.trim().is_empty() {
            return Err("idp_metadata names no file".into());
        }
        if self.sid_attribute.trim().is_empty() {
            return Err("sid_attribute is empty".into());
        }
        if self.clock_skew_secs > 300 {
            return Err("clock_skew_secs must be at most 300".into());
        }
        // The addresses made from `url` are settings too, held to the same length.
        at_most(
            "url",
            &self.url,
            SETTING_MAX_BYTES - "/api/saml/metadata".len(),
        )?;
        if let Some(id) = &self.entity_id {
            at_most("entity_id", id, SETTING_MAX_BYTES)?;
        }
        at_most("sid_attribute", &self.sid_attribute, SETTING_MAX_BYTES)?;
        Ok(())
    }
}

fn default_sid_attribute() -> String {
    "http://schemas.microsoft.com/ws/2008/06/identity/claims/primarysid".into()
}

fn default_clock_skew() -> u64 {
    180
}

/// Seconds each directory step (connect, bind, search) may take when `timeout_secs` is not set.
pub const DEFAULT_DIRECTORY_TIMEOUT_SECS: u64 = 10;

fn default_timeout() -> u64 {
    DEFAULT_DIRECTORY_TIMEOUT_SECS
}

fn default_max_connections() -> usize {
    1024
}

fn default_check_interval() -> u64 {
    600
}

/// Wrong passwords, and refused single sign-on responses, one client address may send in
/// `auth::THROTTLE_WINDOW` when `failed_signins_per_address` is not set.
pub const DEFAULT_FAILED_SIGNINS_PER_ADDRESS: usize = 30;

fn default_failed_signins_per_address() -> usize {
    DEFAULT_FAILED_SIGNINS_PER_ADDRESS
}

fn default_audit_days() -> u32 {
    400
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

fn default_port() -> u16 {
    3389
}

/// The longest a setting that a request's work carries may be, 256 bytes: the directory's names
/// and controllers, and the single sign-on addresses and attribute, which a refusal can quote
/// (`saml::REFUSAL_MAX_BYTES` counts one).
pub const SETTING_MAX_BYTES: usize = 256;

/// The most connections `max_connections` may admit, 4,096. `docs/bounds.md` gives what each holds.
pub const MAX_CONNECTIONS: usize = 4096;

/// The most days `audit_days` may keep, 1,830 (five years): the activity log's disk is this many
/// days of what a day may add.
pub const AUDIT_DAYS_MAX: u32 = 1830;

/// The most domain controllers `urls` may list, 8: each is given at least an eighth of
/// `directory::CALL_BUDGET`.
pub const MAX_DIRECTORY_URLS: usize = 8;

/// The most `max_staged_mb` may be, 1,048,576 (1 TiB), so its bytes fit in any count of them.
pub const MAX_STAGED_MB: u64 = 1 << 20;

/// The longest `scan.timeout_secs` may be, an hour.
pub const MAX_SCAN_TIMEOUT_SECS: u64 = 3600;

/// `check_interval_secs` runs from 30 seconds to a day.
pub const CHECK_INTERVAL_SECS: std::ops::RangeInclusive<u64> = 30..=86_400;

/// `name` holds a value in `range`, or the refusal says what it may be.
fn within<T: PartialOrd + std::fmt::Display>(
    name: &str,
    value: T,
    range: std::ops::RangeInclusive<T>,
) -> Result<(), String> {
    if range.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{name} must be {} to {}, not {value}",
            range.start(),
            range.end()
        ))
    }
}

/// `name` is at most `most` bytes long.
fn at_most(name: &str, value: &str, most: usize) -> Result<(), String> {
    if value.len() <= most {
        Ok(())
    } else {
        Err(format!(
            "{name} must be at most {most} bytes, not {}",
            value.len()
        ))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file the installer leaves: comments and no settings.
    #[error("{0} holds no settings yet; run web-access-proxy setup")]
    NotSetUp(String),
    #[error("reading {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("target id {0:?} is defined more than once")]
    DuplicateTarget(String),
    #[error("tls.verify is \"ca\" but no tls.ca_bundle was given")]
    MissingCaBundle,
    /// A top-level setting outside what it may be.
    #[error("{0}")]
    Setting(String),
    #[error("scan: {0}")]
    Scan(String),
    #[error("directory: {0}")]
    Directory(String),
    #[error("saml: {0}")]
    Saml(String),
}

impl Config {
    pub fn load(path: &str) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(path, &text)
    }

    pub fn parse(path: &str, text: &str) -> Result<Self, ConfigError> {
        if text.parse::<toml::Table>().is_ok_and(|t| t.is_empty()) {
            return Err(ConfigError::NotSetUp(path.to_owned()));
        }
        let mut config: Config = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        })?;
        if config.data_dir.is_none() {
            let dir = std::path::Path::new(path)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            config.data_dir = Some(dir.to_string_lossy().into_owned());
        }
        config.unknown = unknown_keys(text);
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let mut seen = BTreeSet::new();
        for target in &self.target {
            if !seen.insert(target.id.clone()) {
                return Err(ConfigError::DuplicateTarget(target.id.clone()));
            }
        }
        if self.tls.verify == VerifyMode::Ca && self.tls.ca_bundle.is_none() {
            return Err(ConfigError::MissingCaBundle);
        }
        within("max_connections", self.max_connections, 1..=MAX_CONNECTIONS)
            .and_then(|()| within("audit_days", self.audit_days, 1..=AUDIT_DAYS_MAX))
            .map_err(ConfigError::Setting)?;
        self.scan.check().map_err(ConfigError::Scan)?;
        if let Some(s) = &self.saml {
            s.check().map_err(ConfigError::Saml)?;
            if self.service_account().is_none() {
                return Err(ConfigError::Saml(
                    "single sign-on finds accounts with the directory's service account; set \
                     [directory] service_account"
                        .into(),
                ));
            }
        }
        let Some(d) = &self.directory else {
            if self.allow_local_accounts {
                return Ok(());
            }
            return Err(ConfigError::Directory(
                "nobody could sign in: add a [directory] section, or allow_local_accounts = true"
                    .into(),
            ));
        };
        if d.domain.trim().is_empty() || !d.domain.contains('.') {
            return Err(ConfigError::Directory(
                "domain must be a DNS domain such as corp.example.com".into(),
            ));
        }
        if d.failed_signins_per_address > crate::auth::MAX_FAILED_SIGNINS_PER_ADDRESS {
            return Err(ConfigError::Directory(format!(
                "failed_signins_per_address must be 0 to {}: the sign-in throttles are sized for \
                 at most that many attempts an address",
                crate::auth::MAX_FAILED_SIGNINS_PER_ADDRESS
            )));
        }
        if d.urls.is_empty() {
            return Err(ConfigError::Directory(
                "urls lists no domain controller".into(),
            ));
        }
        d.check().map_err(ConfigError::Directory)?;
        if let Some(bad) = d
            .urls
            .iter()
            .find(|u| !u.to_ascii_lowercase().starts_with("ldaps://"))
        {
            return Err(ConfigError::Directory(format!(
                "{bad}: only ldaps:// is accepted"
            )));
        }
        Ok(())
    }

    /// The service account, if a directory with one is configured.
    pub fn service_account(&self) -> Option<&str> {
        self.directory.as_ref()?.service_account.as_deref()
    }

    pub fn data_dir(&self) -> PathBuf {
        PathBuf::from(self.data_dir.as_deref().unwrap_or("."))
    }

    pub fn database_path(&self) -> PathBuf {
        self.data_dir().join("web-access.db")
    }

    /// Bootstrap administrators, normalised the way usernames are stored.
    pub fn is_bootstrap_admin(&self, username: &str) -> bool {
        self.admins
            .iter()
            .filter_map(|a| crate::directory::normalize_username(a))
            .any(|a| a == username)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
listen = "0.0.0.0:443"
data_dir = "/var/lib/web-access"
admins = ["CORP\\JDoe"]
[tls]
verify = "insecure"
[directory]
domain = "corp.example.com"
urls = ["ldaps://dc1.corp.example.com"]
"#;

    #[test]
    fn a_minimal_config_parses() {
        let c = Config::parse("t", GOOD).unwrap();
        assert!(c.https.is_none());
        assert_eq!(c.directory.as_ref().unwrap().timeout_secs, 10);
        assert!(!c.allow_local_accounts);
        assert!(c.is_bootstrap_admin("jdoe"));
        assert!(!c.is_bootstrap_admin("someone"));
    }

    #[test]
    fn the_data_directory_defaults_to_the_config_directory() {
        let text = GOOD.replace("data_dir = \"/var/lib/web-access\"\n", "");
        let c = Config::parse("/etc/web-access/config.toml", &text).unwrap();
        assert_eq!(c.data_dir(), PathBuf::from("/etc/web-access"));
        assert_eq!(
            c.database_path(),
            PathBuf::from("/etc/web-access/web-access.db")
        );
    }

    /// What the installer puts in place cannot serve, and names nobody an administrator.
    #[test]
    fn the_installed_config_says_to_run_setup() {
        let e = Config::parse(
            "config.toml",
            include_str!("../installer/config.initial.toml"),
        );
        assert!(matches!(e, Err(ConfigError::NotSetUp(_))), "{e:?}");
    }

    #[test]
    fn the_shipped_example_parses() {
        let c = Config::parse("config.toml", include_str!("../config.example.toml")).unwrap();
        assert!(c.https.is_some());
        assert!(!c.allow_plain_http);
        assert!(
            c.admins.is_empty(),
            "the example makes someone an administrator"
        );
        assert_eq!(c.directory.as_ref().unwrap().urls.len(), 2);
        // As installed on Windows, files are scanned by the registered anti-malware product.
        if cfg!(windows) {
            assert_eq!(c.scan.scanner, Scanner::Amsi);
        }
    }

    #[test]
    fn a_scan_setting_that_cannot_work_is_refused() {
        for bad in [
            "[scan]\nscanner = \"command\"\ncommand = [\"scan\"]\ndetected_exit_codes = [1]\n",
            "[scan]\nscanner = \"command\"\ncommand = [\"scan\", \"{file}\"]\n",
            "[scan]\nscanner = \"command\"\ncommand = [\"scan\", \"{file}\"]\ndetected_exit_codes = [0]\n",
            "[scan]\nscanner = \"off\"\ncheck_every_mins = 1\n",
            "[scan]\nscanner = \"off\"\ntimeout_secs = 0\n",
        ] {
            let text = format!("{GOOD}\n{bad}");
            assert!(
                matches!(Config::parse("t", &text), Err(ConfigError::Scan(_))),
                "accepted: {bad}"
            );
        }
        let ok = format!(
            "{GOOD}\n[scan]\nscanner = \"command\"\ncommand = [\"scan\", \"{{file}}\"]\ndetected_exit_codes = [1]\n"
        );
        assert!(Config::parse("t", &ok).is_ok());
    }

    const LOCAL_ONLY: &str = r#"
listen = "0.0.0.0:443"
allow_local_accounts = true
[tls]
verify = "insecure"
"#;

    #[test]
    fn local_accounts_alone_need_no_directory() {
        let c = Config::parse("t", LOCAL_ONLY).unwrap();
        assert!(c.directory.is_none());
        assert!(c.service_account().is_none());
    }

    #[test]
    fn a_config_nobody_can_sign_in_with_is_refused() {
        let text = LOCAL_ONLY.replace("allow_local_accounts = true\n", "");
        assert!(matches!(
            Config::parse("t", &text),
            Err(ConfigError::Directory(_))
        ));
    }

    #[test]
    fn plain_ldap_is_refused() {
        let text = GOOD.replace("ldaps://dc1", "ldap://dc1");
        assert!(matches!(
            Config::parse("t", &text),
            Err(ConfigError::Directory(_))
        ));
    }

    #[test]
    fn a_misspelt_key_is_reported_and_every_documented_one_is_known() {
        let text = GOOD.replace("[directory]\n", "[directory]\nservice_acount = \"svc\"\n")
            + "\n[[target]]\nid = \"a\"\nhost = \"a.example\"\nprot = 3390\n";
        let c = Config::parse("t", &text).unwrap();
        assert_eq!(c.unknown, vec!["directory.service_acount", "target.prot"]);
        // The example documents every key, some commented out: all of them are known.
        let every: String = include_str!("../config.example.toml")
            .lines()
            .map(|l| {
                l.strip_prefix("# ")
                    .filter(|r| r.contains(" = ") || (r.starts_with('[') && r.ends_with(']')))
                    .unwrap_or(l)
            })
            .map(|l| format!("{l}\n"))
            .collect();
        // AMSI is Windows-only, and the command scanner the example also documents runs anywhere.
        let every = if cfg!(windows) {
            every
        } else {
            every.replace("scanner = \"amsi\"", "scanner = \"command\"")
        };
        let c = Config::parse("t", &every).unwrap();
        assert!(c.unknown.is_empty(), "{:?}", c.unknown);
        assert!(
            c.allow_local_accounts,
            "the commented keys were not uncommented"
        );
        assert!(
            c.saml.is_some(),
            "the commented [saml] section was not read"
        );
    }

    const SAML: &str =
        "\n[saml]\nurl = \"https://access.corp.example.com/\"\nidp_metadata = \"idp.xml\"\n";

    #[test]
    fn single_sign_on_names_its_endpoints_from_the_url() {
        let text = GOOD.replace("[directory]\n", "[directory]\nservice_account = \"svc\"\n") + SAML;
        let s = Config::parse("t", &text).unwrap().saml.unwrap();
        assert_eq!(s.acs_url(), "https://access.corp.example.com/api/saml/acs");
        assert_eq!(
            s.entity_id(),
            "https://access.corp.example.com/api/saml/metadata"
        );
        assert_eq!(s.clock_skew_secs, 180);
        assert!(s.sid_attribute.ends_with("/primarysid"));
    }

    #[test]
    fn single_sign_on_needs_https_a_service_account_and_a_small_skew() {
        let with_service =
            GOOD.replace("[directory]\n", "[directory]\nservice_account = \"svc\"\n");
        for bad in [
            GOOD.to_owned() + SAML,
            with_service.clone() + &SAML.replace("https://", "http://"),
            with_service.clone() + &SAML.replace("/\"\n", "/?x=1\"\n"),
            with_service.clone() + SAML + "clock_skew_secs = 301\n",
            with_service.clone() + &SAML.replace("\"idp.xml\"", "\"\""),
        ] {
            assert!(
                matches!(Config::parse("t", &bad), Err(ConfigError::Saml(_))),
                "accepted: {bad}"
            );
        }
        assert!(Config::parse("t", &(with_service + SAML + "clock_skew_secs = 300\n")).is_ok());
    }

    #[test]
    fn the_address_budget_is_held_to_what_the_throttles_are_sized_for() {
        let at = |n: usize| {
            GOOD.replace(
                "[directory]\n",
                &format!("[directory]\nfailed_signins_per_address = {n}\n"),
            )
        };
        let max = crate::auth::MAX_FAILED_SIGNINS_PER_ADDRESS;
        assert!(Config::parse("t", &at(max)).is_ok());
        assert!(Config::parse("t", &at(0)).is_ok());
        match Config::parse("t", &at(max + 1)) {
            Err(ConfigError::Directory(m)) => {
                assert!(m.contains("failed_signins_per_address"), "{m}")
            }
            other => panic!("{other:?}"),
        }
    }

    /// Every number a derivation rests on, and every setting a request's work carries, is held
    /// to its range at load: one past it refuses to start with the setting named, and the limit
    /// itself is accepted.
    #[test]
    fn a_setting_out_of_its_range_refuses_to_start_and_is_named() {
        let long = |n: usize| "a".repeat(n);
        let dir = |line: String| GOOD.replace("[directory]\n", &format!("[directory]\n{line}\n"));
        let top = |line: String| GOOD.replacen("listen", &format!("{line}\nlisten"), 1);
        let scan = |line: String| format!("{GOOD}\n[scan]\nscanner = \"off\"\n{line}\n");
        let saml = |line: String| {
            let text = dir("service_account = \"svc\"".into());
            format!(
                "{text}\n[saml]\nurl = \"https://access.example.com\"\nidp_metadata = \"idp.xml\"\n{line}\n"
            )
        };
        let urls = |n: usize| {
            let list: Vec<String> = (0..n)
                .map(|i| format!("ldaps://dc{i}.corp.example.com"))
                .collect();
            GOOD.replace(
                "urls = [\"ldaps://dc1.corp.example.com\"]",
                &format!("urls = {list:?}"),
            )
        };
        let url_of = |n: usize| {
            let host = long(n - "ldaps://".len());
            GOOD.replace("ldaps://dc1.corp.example.com", &format!("ldaps://{host}"))
        };
        let saml_url = |n: usize| format!("url = \"https://{}\"", long(n - "https://".len()));
        let saml_url_text = |n: usize| {
            saml(String::new()).replace("url = \"https://access.example.com\"", &saml_url(n))
        };
        let domain = |n: usize| {
            let name = format!("{}.example.com", long(n - ".example.com".len()));
            GOOD.replace(
                "domain = \"corp.example.com\"",
                &format!("domain = \"{name}\""),
            )
        };
        let url_most = SETTING_MAX_BYTES - "/api/saml/metadata".len();
        let cases: Vec<(&str, String, String)> = vec![
            (
                "max_connections",
                top(format!("max_connections = {MAX_CONNECTIONS}")),
                top(format!("max_connections = {}", MAX_CONNECTIONS + 1)),
            ),
            (
                "max_connections",
                top("max_connections = 1".into()),
                top("max_connections = 0".into()),
            ),
            (
                "audit_days",
                top(format!("audit_days = {AUDIT_DAYS_MAX}")),
                top(format!("audit_days = {}", AUDIT_DAYS_MAX + 1)),
            ),
            (
                "audit_days",
                top("audit_days = 1".into()),
                top("audit_days = 0".into()),
            ),
            (
                "timeout_secs",
                dir("timeout_secs = 30".into()),
                dir("timeout_secs = 31".into()),
            ),
            (
                "timeout_secs",
                dir("timeout_secs = 1".into()),
                dir("timeout_secs = 0".into()),
            ),
            (
                "check_interval_secs",
                dir("check_interval_secs = 30".into()),
                dir("check_interval_secs = 29".into()),
            ),
            (
                "check_interval_secs",
                dir("check_interval_secs = 86400".into()),
                dir("check_interval_secs = 86401".into()),
            ),
            (
                "urls",
                urls(MAX_DIRECTORY_URLS),
                urls(MAX_DIRECTORY_URLS + 1),
            ),
            (
                "each of urls",
                url_of(SETTING_MAX_BYTES),
                url_of(SETTING_MAX_BYTES + 1),
            ),
            (
                "domain",
                domain(SETTING_MAX_BYTES),
                domain(SETTING_MAX_BYTES + 1),
            ),
            (
                "netbios",
                dir(format!("netbios = \"{}\"", long(SETTING_MAX_BYTES))),
                dir(format!("netbios = \"{}\"", long(SETTING_MAX_BYTES + 1))),
            ),
            (
                "base_dn",
                dir(format!("base_dn = \"{}\"", long(SETTING_MAX_BYTES))),
                dir(format!("base_dn = \"{}\"", long(SETTING_MAX_BYTES + 1))),
            ),
            (
                "service_account",
                dir(format!("service_account = \"{}\"", long(SETTING_MAX_BYTES))),
                dir(format!(
                    "service_account = \"{}\"",
                    long(SETTING_MAX_BYTES + 1)
                )),
            ),
            (
                "max_staged_mb",
                scan(format!("max_staged_mb = {MAX_STAGED_MB}")),
                scan(format!("max_staged_mb = {}", MAX_STAGED_MB + 1)),
            ),
            (
                "timeout_secs",
                scan(format!("timeout_secs = {MAX_SCAN_TIMEOUT_SECS}")),
                scan(format!("timeout_secs = {}", MAX_SCAN_TIMEOUT_SECS + 1)),
            ),
            ("url", saml_url_text(url_most), saml_url_text(url_most + 1)),
            (
                "entity_id",
                saml(format!("entity_id = \"{}\"", long(SETTING_MAX_BYTES))),
                saml(format!("entity_id = \"{}\"", long(SETTING_MAX_BYTES + 1))),
            ),
            (
                "sid_attribute",
                saml(format!("sid_attribute = \"{}\"", long(SETTING_MAX_BYTES))),
                saml(format!(
                    "sid_attribute = \"{}\"",
                    long(SETTING_MAX_BYTES + 1)
                )),
            ),
        ];
        for (name, at_limit, past) in cases {
            if let Err(e) = Config::parse("t", &at_limit) {
                panic!("{name} at its limit: {e}");
            }
            match Config::parse("t", &past) {
                Ok(_) => panic!("{name} past its limit was accepted"),
                Err(e) => {
                    println!("{name}: {e}");
                    assert!(e.to_string().contains(name), "{name}: {e}");
                }
            }
        }
        // What the limits are for: the longest single sign-on settings, made into the addresses
        // a refusal quotes, are each within one setting's room.
        let c = Config::parse("t", &saml_url_text(url_most)).unwrap();
        let s = c.saml.unwrap();
        assert!(s.acs_url().len() <= SETTING_MAX_BYTES);
        assert_eq!(s.entity_id().len(), SETTING_MAX_BYTES);
    }

    #[test]
    fn ca_mode_needs_a_bundle() {
        let text = GOOD.replace("verify = \"insecure\"", "verify = \"ca\"");
        assert!(matches!(
            Config::parse("t", &text),
            Err(ConfigError::MissingCaBundle)
        ));
    }
}
