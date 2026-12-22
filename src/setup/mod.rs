//! `web-access-proxy setup`: a few questions, then a config that works and a running service.
//!
//! It checks and asks first, shows what it will change, and changes nothing before a yes. The
//! config and certificate are put back if the service does not come up on them. Run again, it
//! changes one answer. It never replaces a key, a password or a user: a new certificate goes into
//! new files, and accounts that exist keep their passwords.

mod ask;
mod cert;
#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(not(windows), path = "linux.rs")]
mod host;

use crate::config::{Config, DirectoryConfig, Https};
use crate::directory::{normalize_username, Directory};
use crate::store::{Glance, ServerSpec, Store};
use ask::{Asker, Question, Ui};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use toml_edit::{value, Array, DocumentMut, Item, Table};

type Result<T> = std::result::Result<T, String>;

const USAGE: &str = "usage: web-access-proxy setup [--check] [--answers <file> [--yes]]
  (nothing)          ask the questions, or when it is set up already, what to change
  --check            say whether everything works; changes nothing
  --answers <file>   take the answers from a TOML file (docs/install.md lists them)
  --yes              with --answers: make the changes without asking";

/// How long the service may take to come up: a schema migration runs before it listens.
const START_WAIT: Duration = Duration::from_secs(120);

/// An Active Directory domain as this computer finds it.
#[derive(Debug, Default, Clone)]
struct Domain {
    dns: String,
    netbios: String,
    controllers: Vec<String>,
}

/// The computer being set up.
trait Host {
    /// The config the installed service reads.
    fn config(&self) -> PathBuf;
    /// Where a new config keeps the database, certificates and keys.
    fn data(&self) -> PathBuf;
    /// The name other computers know this one by.
    fn name(&self) -> String;
    /// The domain of that name, or without one the domain this computer belongs to.
    fn domain(&self, name: Option<&str>) -> Option<Domain>;
    /// The person running setup, when they signed in with an account of this domain.
    fn person(&self, netbios: &str) -> Option<String>;
    fn running(&self) -> Result<bool>;
    /// Asks the service to start or stop; `stop` returns once it has.
    fn start(&self) -> Result<()>;
    fn stop(&self) -> Result<()>;
    /// Marks this moment in the service's log, for `failure`.
    fn mark(&self);
    /// Why the service stopped since `mark`, from its log.
    fn failure(&self) -> Option<String>;
    /// Gives a file setup wrote to the service: readable by it, and by nobody but administrators.
    fn hand_over(&self, path: &Path) -> Result<()>;
}

pub fn run(args: &[String]) -> Result<()> {
    let mut check = false;
    let mut yes = false;
    let mut answers = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--check" => check = true,
            "--yes" => yes = true,
            "--answers" => answers = Some(PathBuf::from(rest.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.to_owned()),
        }
    }
    if (yes && answers.is_none()) || (check && answers.is_some()) {
        return Err(USAGE.to_owned());
    }
    host::as_administrator(args, !check && answers.is_none(), || {
        let host = host::System::new()?;
        if check {
            return report(&host, &mut ask::Console);
        }
        let address = set_up(&host, &mut ask::Console, answers.as_deref(), yes)?;
        if let (Some(url), None) = (address, &answers) {
            host.open(&url);
        }
        Ok(())
    })
}

/// Runs `work` on a runtime of its own; setup itself waits for one thing at a time.
fn wait<T>(work: impl Future<Output = T>) -> Result<T> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    Ok(runtime.block_on(work))
}

// ---- what is there now ------------------------------------------------------------------------

struct Now {
    path: PathBuf,
    data: PathBuf,
    /// The config as it is; None when there is no file.
    text: Option<String>,
    /// The config, once somebody has set the proxy up.
    config: Option<Config>,
    database: Glance,
    running: bool,
}

impl Now {
    fn read(host: &dyn Host) -> Result<Self> {
        let path = host.config();
        let shown = path.to_string_lossy();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("reading {shown}: {e}")),
        };
        let config = match text.as_deref().map(|t| Config::parse(&shown, t)) {
            None | Some(Err(crate::config::ConfigError::NotSetUp(_))) => None,
            Some(Ok(c)) if is_sample(&c) => None,
            Some(Ok(c)) => Some(c),
            Some(Err(e)) => {
                return Err(format!(
                    "{e}. Correct the file, or rename it to start over; nothing was changed"
                ))
            }
        };
        let database = config
            .as_ref()
            .map_or_else(|| host.data().join("web-access.db"), Config::database_path);
        let database = if database.exists() {
            Glance::at(&database).map_err(|e| {
                format!("the database {} cannot be read ({e}); start the service once, then run setup again", database.display())
            })?
        } else {
            Glance::default()
        };
        Ok(Self {
            path,
            data: host.data(),
            text,
            config,
            database,
            running: host.running()?,
        })
    }

    fn data_dir(&self) -> PathBuf {
        let config = self.config.as_ref();
        config.map_or_else(|| self.data.clone(), Config::data_dir)
    }

    fn https(&self) -> Option<&Https> {
        self.config.as_ref()?.https.as_ref()
    }

    /// The address people open, as far as the certificate says.
    fn address(&self) -> Option<String> {
        let leaf = crate::https::Certificate::open(self.https()?).ok()?.leaf();
        let names = crate::certs::summary(&leaf)["names"].clone();
        let first = names.as_array()?.iter().find_map(|n| n.as_str())?;
        (!first.contains('*')).then(|| first.to_owned())
    }

    fn port(&self) -> Option<u16> {
        port_of(&self.config.as_ref()?.listen)
    }

    fn local_admin(&self) -> Option<&str> {
        let named = |name: &str| {
            let admins = self.config.iter().flat_map(|c| &c.admins);
            admins
                .into_iter()
                .any(|a| normalize_username(a).as_deref() == Some(name))
        };
        let mut users = self.database.users.iter();
        users
            .find(|u| u.1 && (u.2 || named(&u.0)))
            .map(|u| u.0.as_str())
    }
}

/// The example older installers put in place, which names a domain nobody has.
fn is_sample(c: &Config) -> bool {
    c.directory
        .as_ref()
        .is_some_and(|d| d.domain == "corp.example.com")
}

fn port_of(listen: &str) -> Option<u16> {
    listen.rsplit(':').next()?.parse().ok()
}

fn url(address: &str, port: u16) -> String {
    let host = match address.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => address.to_owned(),
    };
    match port {
        443 => format!("https://{host}/"),
        port => format!("https://{host}:{port}/"),
    }
}

// ---- what will be there -----------------------------------------------------------------------

struct Account {
    name: String,
    /// The password for a new local account.
    password: Option<String>,
}

struct Draft<'a> {
    ask: Asker<'a>,
    host: &'a dyn Host,
    now: &'a Now,
    doc: DocumentMut,
    address: String,
    /// Files to write, each a new one.
    files: Vec<(PathBuf, String)>,
    /// The certificate among them.
    leaf: Option<Vec<u8>>,
    /// Whether accounts kept on this proxy were chosen for one that also has a directory.
    local: bool,
    account: Option<Account>,
    computer: Option<(String, u16)>,
    recovery: Option<String>,
}

const HEADER: &str = "# Written by `web-access-proxy setup`; run it again to change an answer. config.example.toml\n# shows every other setting that can be added here. Restart the service after a change by hand.\n";

fn table<'d>(doc: &'d mut DocumentMut, name: &str) -> &'d mut Table {
    let item = doc.entry(name).or_insert(Item::Table(Table::new()));
    if !item.is_table() {
        // `https = { cert = ... }` is the same table written on one line.
        if let Ok(t) = std::mem::take(item).into_table() {
            *item = Item::Table(t);
        } else {
            *item = Item::Table(Table::new());
        }
    }
    item.as_table_mut().expect("made a table above")
}

impl<'a> Draft<'a> {
    fn new(ask: Asker<'a>, host: &'a dyn Host, now: &'a Now) -> Result<Self> {
        let mut doc = match (&now.config, &now.text) {
            (Some(_), Some(text)) => text.parse::<DocumentMut>().map_err(|e| e.to_string())?,
            _ => DocumentMut::new(),
        };
        if now.config.is_none() && now.path.parent() != Some(&now.data) {
            doc["data_dir"] = value(now.data.to_string_lossy().as_ref());
        }
        Ok(Self {
            ask,
            host,
            now,
            doc,
            address: now.address().unwrap_or_else(|| host.name()),
            files: Vec::new(),
            leaf: None,
            local: false,
            account: None,
            computer: None,
            recovery: None,
        })
    }

    fn address(&mut self) -> Result<()> {
        let default = self.address.clone();
        self.address = self.ask.ask(
            Question {
                key: "address",
                ask: "Address",
                help: "The name people type into their browser to reach this proxy. It has to lead to this computer.",
                default: &default,
                optional: false,
            },
            |a| host_and_port(a, None).map(|(host, _)| host),
        )?;
        let listen = self.now.config.as_ref().map(|c| c.listen.clone());
        let ip = listen
            .as_deref()
            .and_then(|l| l.rsplit_once(':'))
            .map_or("0.0.0.0", |(ip, _)| ip);
        let free = |port: u16| {
            let at = format!("{ip}:{port}");
            if self.now.running && listen.as_deref() == Some(&at) {
                return Ok(());
            }
            wait(crate::main_fixed::can_listen(&at))?
                .map_err(|e| format!("Port {port} cannot be used here ({e}); choose another."))
        };
        let default = self.now.port().unwrap_or_else(|| {
            [443, 8443]
                .into_iter()
                .find(|p| free(*p).is_ok())
                .unwrap_or(443)
        });
        let port = self.ask.ask(
            Question {
                key: "port",
                ask: "Port",
                help: "With 443, people type only the name; any other port goes after it, as in name:8443.",
                default: &default.to_string(),
                optional: false,
            },
            |a| {
                let port = a.parse::<u16>().ok().filter(|p| *p > 0);
                let port = port.ok_or("A port is a number from 1 to 65535.")?;
                free(port).map(|()| port)
            },
        )?;
        self.doc["listen"] = value(format!("{ip}:{port}"));
        Ok(())
    }

    /// The certificate the config names now, or the one setup is about to write.
    fn covered(&self) -> bool {
        let leaf = match (&self.leaf, self.now.https()) {
            (Some(leaf), _) => Some(leaf.clone()),
            (None, Some(files)) => crate::https::Certificate::open(files)
                .ok()
                .map(|c| c.leaf()),
            (None, None) => None,
        };
        leaf.is_some_and(|l| cert::covers(&l, &self.address))
    }

    fn leaf_in_use(&self) -> Option<Vec<u8>> {
        let files = self.now.https()?;
        Some(crate::https::Certificate::open(files).ok()?.leaf())
    }

    /// Whether the certificate in use is one made here, for this address and not about to expire.
    fn own_certificate_will_do(&self) -> bool {
        self.leaf_in_use().is_some_and(|leaf| {
            let facts = crate::certs::summary(&leaf);
            let until = facts["not_after"].as_i64().unwrap_or(0);
            facts["self_signed"] == true
                && self.covered()
                && crate::https::expiry_warning(until, crate::store::now()).is_none()
        })
    }

    fn certificate(&mut self) -> Result<()> {
        let mut options = vec![
            ("self-signed", "Make one here. Nothing to prepare, but browsers warn until the certificate is trusted on people's computers".to_owned()),
            ("pfx", "Use a PFX (.pfx, .p12) file from your certificate authority".to_owned()),
            ("pem", "Use PEM files that something else keeps renewed where they are".to_owned()),
        ];
        if self.now.https().is_some() {
            options.insert(0, ("keep", "Keep the one in use".to_owned()));
        } else if self.now.config.is_some() {
            options.push((
                "none",
                "None, as now: another web server in front of this one does HTTPS".to_owned(),
            ));
        }
        let default = match options[0].0 {
            "keep" if self.covered() => "keep",
            _ if self.now.config.as_ref().is_some_and(|c| c.https.is_none()) => "none",
            _ => "self-signed",
        };
        let help = "The HTTPS certificate, which keeps passwords and desktops private between the browser and this proxy.";
        let files = match self.ask.choose("certificate", help, &options, default)? {
            "keep" => return Ok(()),
            "none" => {
                self.doc["allow_plain_http"] = value(true);
                return Ok(());
            }
            "pem" => self.pem()?,
            chosen => {
                let pair = if chosen == "pfx" {
                    self.pfx()?
                } else if !self.ask.person() && self.own_certificate_will_do() {
                    return Ok(());
                } else {
                    let mut names = vec![self.address.clone()];
                    let own = self.host.name();
                    if own != self.address {
                        names.push(own);
                    }
                    cert::self_signed(&names)?
                };
                if self.leaf_in_use().as_ref() == Some(&pair.leaf) {
                    return Ok(());
                }
                let dir = self.now.data_dir();
                let [cert, key] = unused(&dir, |stamp| {
                    ["cert", "key"].map(|part| format!("https-{stamp}-{part}.pem"))
                });
                self.files.push((cert.clone(), pair.cert));
                self.files.push((key.clone(), pair.key));
                self.leaf = Some(pair.leaf);
                (cert, key)
            }
        };
        let https = table(&mut self.doc, "https");
        https["cert"] = value(files.0.to_string_lossy().as_ref());
        https["key"] = value(files.1.to_string_lossy().as_ref());
        self.doc.remove("allow_plain_http");
        Ok(())
    }

    fn warn_unless_covered(&mut self, leaf: &[u8]) {
        if !cert::covers(leaf, &self.address) {
            self.ask.ui.say(&format!(
                "Note: this certificate is not for {}, so browsers will warn there.",
                self.address
            ));
        }
    }

    fn pfx(&mut self) -> Result<cert::Pair> {
        loop {
            let data = self.ask.ask(
                Question {
                    key: "pfx",
                    ask: "PFX file",
                    help: "The certificate is copied into the proxy's own folder; the PFX is not needed afterwards.",
                    default: "",
                    optional: false,
                },
                |a| std::fs::read(unquoted(a)).map_err(|e| format!("{a} cannot be read: {e}")),
            )?;
            let password =
                self.ask
                    .secret("pfx_password", "Password of the PFX (Enter for none)", "")?;
            match cert::from_pfx(&data, &password.unwrap_or_default()) {
                Ok(pair) => {
                    self.warn_unless_covered(&pair.leaf);
                    return Ok(pair);
                }
                Err(e) if self.ask.person() => self.ask.ui.say(&e),
                Err(e) => return Err(e),
            }
        }
    }

    fn pem(&mut self) -> Result<(PathBuf, PathBuf)> {
        loop {
            let mut file = |key, ask, help| {
                let q = Question {
                    key,
                    ask,
                    help,
                    default: "",
                    optional: false,
                };
                self.ask.ask(q, |a| {
                    std::fs::canonicalize(unquoted(a))
                        .map(|_| crate::absolute(unquoted(a)))
                        .map_err(|e| format!("{a} cannot be read: {e}"))
                })
            };
            let files = Https {
                cert: file("cert", "Certificate file", "The server's certificate first, then its issuers. The files stay where they are, and the service must be able to read them; a renewed pair is picked up within a minute.")?,
                key: file("key", "Private key file", "")?,
            };
            let read = crate::https::Certificate::open(&files).and_then(|c| {
                if c.not_after() < crate::store::now() {
                    return Err(format!("{} has expired", files.cert));
                }
                Ok(c.leaf())
            });
            match read {
                Ok(leaf) => {
                    self.warn_unless_covered(&leaf);
                    return Ok((files.cert.into(), files.key.into()));
                }
                Err(e) if self.ask.person() => self.ask.ui.say(&e),
                Err(e) => return Err(e),
            }
        }
    }

    /// Whether people sign in with the directory once this is applied.
    fn uses_directory(&self) -> bool {
        self.doc.contains_key("directory")
    }

    fn sign_in(&mut self) -> Result<()> {
        let joined = self.host.domain(None);
        let default = match &self.now.config {
            Some(c) if c.directory.is_some() => "directory",
            Some(_) => "local",
            None if joined.is_some() => "directory",
            None => "local",
        };
        let options = [
            ("local", "Accounts kept on this proxy, which an administrator makes here. Needs nothing else".to_owned()),
            ("directory", "Active Directory accounts. Needs a domain controller this computer can reach over LDAPS".to_owned()),
        ];
        let chosen = self
            .ask
            .choose("sign_in", "How people sign in.", &options, default)?;
        self.local = chosen == "local";
        if self.local {
            if self.uses_directory() {
                self.ask.ui.say("Accounts kept on this proxy may sign in as well. Active Directory stays too; delete [directory] from the config to end it.");
            }
            self.doc["allow_local_accounts"] = value(true);
            return Ok(());
        }
        let was = self.now.config.as_ref().and_then(|c| c.directory.clone());
        let default = match (&was, &joined) {
            (Some(d), _) => d.domain.clone(),
            (None, Some(d)) => d.dns.clone(),
            (None, None) => String::new(),
        };
        let domain = self.ask.ask(
            Question {
                key: "domain",
                ask: "Domain",
                help: "The Active Directory domain whose accounts may sign in, such as corp.example.com.",
                default: &default,
                optional: false,
            },
            |a| match host_and_port(a, None)? {
                (d, _) if d.contains('.') && d.parse::<IpAddr>().is_err() => Ok(d),
                _ => Err("Give the domain's full DNS name, such as corp.example.com.".into()),
            },
        )?;
        let was = was.filter(|d| d.domain.eq_ignore_ascii_case(&domain));
        let found = joined
            .filter(|d| d.dns.eq_ignore_ascii_case(&domain))
            .or_else(|| self.host.domain(Some(&domain)))
            .unwrap_or_default();
        let set = table(&mut self.doc, "directory");
        if was.is_none() {
            // Another domain: nothing said about the last one holds for it.
            set.clear();
        }
        set["domain"] = value(&domain);

        // What the domain itself said is not asked about; the plan shows it. A config that never
        // had a short name keeps none unless somebody gives one.
        let guess = domain.split('.').next().unwrap_or("").to_uppercase();
        let default = match &was {
            Some(d) => d.netbios.clone().unwrap_or_default(),
            None if found.netbios.is_empty() => guess,
            None => found.netbios.clone(),
        };
        let netbios = if self.ask.person() && was.is_none() && !found.netbios.is_empty() {
            default
        } else {
            self.ask.ask(
                Question {
                    key: "netbios",
                    ask: "Short name",
                    help: "The domain's short (NetBIOS) name: the part before the backslash in CORP\\jdoe.",
                    default: &default,
                    optional: was.is_some(),
                },
                |a| match normalize_username(a) {
                    _ if a.is_empty() => Ok(String::new()),
                    Some(_) if a.len() <= 15 && !a.contains('.') => Ok(a.to_owned()),
                    _ => Err("A short name has at most 15 letters and digits and no dots.".into()),
                },
            )?
        };
        if !netbios.is_empty() {
            self.doc["directory"]["netbios"] = value(netbios);
        }
        self.controllers(was, found.controllers)
    }

    fn controllers(&mut self, was: Option<DirectoryConfig>, found: Vec<String>) -> Result<()> {
        let mut default = match &was {
            Some(d) => d.urls.join(", "),
            None => found.join(", "),
        };
        let mut known = was.is_none() && !found.is_empty() && self.ask.person();
        loop {
            let urls = if std::mem::take(&mut known) {
                controller_urls(&default)?
            } else {
                self.ask.ask(
                    Question {
                        key: "controllers",
                        ask: "Domain controllers",
                        help: "The full names of the domain controllers to ask, separated by commas, as their certificates have them.",
                        default: &default,
                        optional: false,
                    },
                    controller_urls,
                )?
            };
            default = urls.join(", ");
            self.doc["directory"]["urls"] = value(urls.iter().collect::<Array>());
            if self.controllers_answer()? {
                return Ok(());
            }
        }
    }

    /// Whether a controller answers, asking for its CA where that is what is missing.
    fn controllers_answer(&mut self) -> Result<bool> {
        let current = self.doc["directory"]
            .get("ca_bundle")
            .and_then(Item::as_str);
        let current = current.unwrap_or("").to_owned();
        let mut asked = false;
        loop {
            if asked || !self.ask.person() {
                let ca = self.ask.ask(
                    Question {
                        key: "directory_ca",
                        ask: "CA certificate file",
                        help: "If a domain controller's certificate is not trusted here, give the certificate of the CA that issued it (PEM or Base-64 .cer). Leave it empty to correct the names instead.",
                        default: if self.ask.person() { "" } else { &current },
                        optional: true,
                    },
                    ca_file,
                )?;
                match ca {
                    Some(path) => self.doc["directory"]["ca_bundle"] = value(path),
                    None if self.ask.person() => return Ok(false),
                    None => {}
                }
            }
            self.ask.ui.say("Asking a domain controller...");
            let directory = self.directory()?;
            match wait(directory.answers(&crate::main_fixed::console()))? {
                Ok(()) => {
                    self.ask
                        .ui
                        .say("A domain controller answers, and its certificate is trusted.");
                    return Ok(true);
                }
                Err(e) if self.ask.person() => {
                    self.ask.ui.say(&format!("That did not work: {e}"));
                    if !e.to_string().contains("certificate") {
                        return Ok(false);
                    }
                }
                Err(e) => return Err(e.to_string()),
            }
            asked = true;
        }
    }

    fn directory(&self) -> Result<Directory> {
        let text = self.doc["directory"].as_table().map(ToString::to_string);
        let cfg: DirectoryConfig =
            toml::from_str(&text.unwrap_or_default()).map_err(|e| e.message().to_owned())?;
        Directory::new(&cfg).map_err(|e| e.to_string())
    }

    fn administrator(&mut self) -> Result<()> {
        if self.uses_directory() && !self.local {
            return self.directory_administrator();
        }
        let default = self.now.local_admin().unwrap_or("admin").to_owned();
        let users = &self.now.database.users;
        let name = self.ask.ask(
            Question {
                key: "admin",
                ask: "Administrator",
                help: "The account that manages people and computers on the /admin page.",
                default: &default,
                optional: false,
            },
            |a| {
                let name =
                    normalize_username(a).ok_or("That is not a name an account can have.")?;
                match users.iter().find(|u| u.0 == name) {
                    Some((_, false, _)) => Err(format!(
                        "{name} is an Active Directory account here; choose another name."
                    )),
                    _ => Ok(name),
                }
            },
        )?;
        let password = if users.iter().any(|u| u.0 == name) {
            self.ask
                .ui
                .say(&format!("{name} exists and keeps its password."));
            self.ask.settled("admin_password_file");
            None
        } else {
            self.ask.new_secret(
                "admin_password",
                &format!("Password for {name}"),
                "12 characters or more. It is not shown while you type.",
                false,
            )?
        };
        self.account = Some(Account { name, password });
        Ok(())
    }

    fn directory_administrator(&mut self) -> Result<()> {
        let netbios = self.doc["directory"].get("netbios").and_then(Item::as_str);
        let netbios = netbios.unwrap_or("").to_owned();
        let admins: Vec<String> =
            self.doc
                .get("admins")
                .and_then(Item::as_array)
                .map_or_else(Vec::new, |a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .map(str::to_owned)
                        .collect()
                });
        let default = match admins.first() {
            Some(a) => a.clone(),
            None => self.host.person(&netbios).unwrap_or_default(),
        };
        loop {
            let name = self.ask.ask(
                Question {
                    key: "admin",
                    ask: "Administrator",
                    help: "The Active Directory account that manages people and computers on the /admin page. It can give others the same right there.",
                    default: &default,
                    optional: false,
                },
                |a| normalize_username(a).ok_or_else(|| "That is not an account name, such as jdoe.".into()),
            )?;
            let password = self.ask.secret(
                "admin_password",
                &format!("Password of {netbios}\\{name} (Enter to skip the check)"),
                "Used once, now, to check that this account can sign in. It is not kept.",
            )?;
            if let Some(password) = password {
                let directory = self.directory()?;
                match wait(directory.authenticate(&crate::main_fixed::console(), &name, &password))?
                {
                    Ok(_) => self.ask.ui.say(&format!("{name} can sign in.")),
                    Err(e) if self.ask.person() => {
                        self.ask.ui.say(&format!("That sign-in was refused: {e}"));
                        continue;
                    }
                    Err(e) => return Err(format!("signing in as {name}: {e}")),
                }
            }
            if !admins
                .iter()
                .any(|a| normalize_username(a).as_ref() == Some(&name))
            {
                let all = admins.iter().chain([&name]).collect::<Array>();
                self.doc["admins"] = value(all);
            }
            self.account = Some(Account {
                name,
                password: None,
            });
            return Ok(());
        }
    }

    fn computer(&mut self) -> Result<()> {
        self.computer = self.ask.ask(
            Question {
                key: "computer",
                ask: "First computer",
                help: "A Windows computer with Remote Desktop turned on, by name or address. It will be waiting when you sign in; more are added on the /admin page.",
                default: "",
                optional: true,
            },
            |a| match a {
                "" => Ok(None),
                a => host_and_port(a, Some(3389)).map(Some),
            },
        )?;
        let admin = self.account.as_ref().map_or("", |a| a.name.as_str());
        self.computer = self.computer.take().filter(|(host, port)| {
            let has = |a: &(String, String, u16)| {
                a.0 == admin && a.1.eq_ignore_ascii_case(host) && a.2 == *port
            };
            !self.now.database.assigned.iter().any(has)
        });
        Ok(())
    }

    /// How the computers' own certificates are checked.
    fn computer_certificates(&mut self) -> Result<()> {
        use crate::config::VerifyMode;
        let current = self.now.config.as_ref().map(|c| &c.tls);
        let mode = current.map_or(VerifyMode::Approve, |t| t.verify);
        let mut options = vec![
            (
                "approve",
                "Show an administrator each computer's certificate the first time, to approve it"
                    .to_owned(),
            ),
            (
                "ca",
                "Accept those issued by your own certificate authority, and show the others"
                    .to_owned(),
            ),
        ];
        if mode == VerifyMode::Insecure {
            options.push((
                "insecure",
                "Accept any, as now: another machine could answer in a computer's place unnoticed"
                    .to_owned(),
            ));
        }
        let default = match mode {
            VerifyMode::Approve => "approve",
            VerifyMode::Ca => "ca",
            VerifyMode::Insecure => "insecure",
        };
        let help = "How this proxy knows it reached the right computer, and not another machine answering for it.";
        let chosen = self
            .ask
            .choose("computer_certificates", help, &options, default)?;
        let tls = table(&mut self.doc, "tls");
        tls["verify"] = value(chosen);
        if chosen != "ca" {
            tls.remove("ca_bundle");
            return Ok(());
        }
        let default = current
            .and_then(|t| t.ca_bundle.clone())
            .unwrap_or_default();
        let path = self.ask.ask(
            Question {
                key: "computer_ca",
                ask: "CA certificate file",
                help: "The certificate of the authority that issued the computers' certificates (PEM or Base-64 .cer).",
                default: &default,
                optional: false,
            },
            ca_file,
        )?;
        self.doc["tls"]["ca_bundle"] = value(path.unwrap_or_default());
        Ok(())
    }

    fn recovery(&mut self) -> Result<()> {
        if self.now.database.recovery_set {
            // Changing it needs the current one, which the Migration tab and set-secret ask for.
            self.ask.settled("recovery_passphrase_file");
            return Ok(());
        }
        self.recovery = self.ask.new_secret(
            "recovery_passphrase",
            "Recovery passphrase (Enter to set it later)",
            "A passphrase that protects backups and the Windows passwords people save, and is needed to move this proxy to another computer. Keep it somewhere else. Until it is set, nobody can save a password.",
            true,
        )?;
        Ok(())
    }

    /// Everything, in order: a first setup, or an answers file. On a proxy that is set up, a topic
    /// the file does not mention stays as it is.
    fn everything(&mut self) -> Result<()> {
        let first = self.now.config.is_none();
        let mentions = |s: &Self, keys: &[&str]| first || keys.iter().any(|k| s.ask.given(k));
        if mentions(self, &["address", "port"]) {
            self.address()?;
        }
        if mentions(
            self,
            &["certificate", "pfx", "pfx_password_file", "cert", "key"],
        ) {
            self.certificate()?;
        }
        if mentions(
            self,
            &[
                "sign_in",
                "domain",
                "netbios",
                "controllers",
                "directory_ca",
            ],
        ) {
            self.sign_in()?;
        }
        if mentions(self, &["admin", "admin_password_file", "computer"]) {
            self.administrator()?;
        }
        if first && self.ask.person() {
            table(&mut self.doc, "tls")["verify"] = value("approve");
        } else if mentions(self, &["computer_certificates", "computer_ca"]) {
            self.computer_certificates()?;
        }
        if mentions(self, &["computer"]) {
            self.computer()?;
        }
        self.recovery()
    }

    /// One change to a proxy that is set up. False when there is nothing to change.
    fn one_change(&mut self) -> Result<bool> {
        let mut options = vec![
            ("nothing", "Nothing; check that everything works".to_owned()),
            ("address", "The address or port".to_owned()),
            ("certificate", "The HTTPS certificate".to_owned()),
            ("sign_in", "How people sign in".to_owned()),
            ("administrator", "Add an administrator".to_owned()),
            (
                "computers",
                "How the computers' certificates are checked".to_owned(),
            ),
        ];
        if !self.now.database.recovery_set {
            options.push(("recovery", "Set the recovery passphrase".to_owned()));
        }
        let shown = url(&self.address, self.now.port().unwrap_or(443));
        let help = format!(
            "web-access is set up on this computer, at {shown}\nWhat do you want to change?"
        );
        match self.ask.choose("change", &help, &options, "nothing")? {
            "address" => {
                let was = self.covered();
                self.address()?;
                if was && !self.covered() {
                    self.ask
                        .ui
                        .say("The certificate is not for the new address.");
                    self.certificate()?;
                }
            }
            "certificate" => self.certificate()?,
            "sign_in" => {
                self.sign_in()?;
                self.administrator()?;
            }
            "administrator" => self.administrator()?,
            "computers" => self.computer_certificates()?,
            "recovery" => self.recovery()?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Copies a CA file somebody named to where the service can read it, or keeps the copy in use
    /// when it holds the same.
    fn keep_ca(&mut self, section: &str, name: &str) -> Result<()> {
        let was = self.now.config.as_ref().and_then(|c| match section {
            "tls" => c.tls.ca_bundle.clone(),
            _ => c.directory.as_ref()?.ca_bundle.clone(),
        });
        let given = self.doc.get(section).and_then(|t| t.get("ca_bundle"));
        let Some(given) = given.and_then(Item::as_str).map(str::to_owned) else {
            return Ok(());
        };
        if Some(&given) == was.as_ref() {
            return Ok(());
        }
        let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("reading {p}: {e}"));
        let contents = read(&given)?;
        let kept = match was.filter(|w| read(w).is_ok_and(|c| c == contents)) {
            Some(same) => same,
            None => {
                let dir = self.now.data_dir();
                let [path] = unused(&dir, |stamp| [format!("{name}-{stamp}.pem")]);
                let shown = path.to_string_lossy().into_owned();
                self.files.push((path, contents));
                shown
            }
        };
        self.doc[section]["ca_bundle"] = value(kept);
        Ok(())
    }

    /// The new config, checked as the service will check it.
    fn text(&mut self) -> Result<String> {
        self.keep_ca("directory", "directory-ca")?;
        self.keep_ca("tls", "computer-ca")?;
        if self.now.config.is_none() {
            let first = self.doc.iter().next().map(|(key, _)| key.to_owned());
            let first = first.unwrap_or_default();
            if let Some(mut first) = self.doc.as_table_mut().key_mut(&first) {
                first.leaf_decor_mut().set_prefix(HEADER);
            }
        }
        let text = self.doc.to_string();
        Config::parse(&self.now.path.to_string_lossy(), &text)
            .map_err(|e| format!("the answers do not make a config the proxy accepts: {e}"))?;
        Ok(text)
    }

    /// What will change, in lines a person reads. Empty when nothing will.
    fn plan(&self, text: &str) -> Vec<String> {
        let mut plan = Vec::new();
        for (path, _) in &self.files {
            plan.push(format!("write {}", path.display()));
        }
        let old = match self.now.config {
            Some(_) => self.now.text.as_deref().unwrap_or(""),
            None => "",
        };
        if old != text {
            plan.push(format!("write {}:", self.now.path.display()));
            let changed = |from: &str, other: &str, mark: &str| -> Vec<String> {
                from.lines()
                    .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                    .filter(|l| !other.lines().any(|o| o == *l))
                    .map(|l| format!("    {mark} {l}"))
                    .collect()
            };
            plan.extend(changed(old, text, "-"));
            plan.extend(changed(text, old, "+"));
        }
        if let Some(Account { name, password }) = &self.account {
            let plain = |u: &&(String, bool, bool)| u.0 == *name && u.1 && !u.2;
            if password.is_some() {
                plan.push(format!("make the local account {name}, an administrator"));
            } else if self.now.database.users.iter().any(|u| plain(&u)) {
                plan.push(format!("make {name} an administrator"));
            }
        }
        if let Some((host, port)) = &self.computer {
            plan.push(format!(
                "add the computer {host}:{port} for the administrator"
            ));
        }
        if self.recovery.is_some() {
            plan.push("set the recovery passphrase".to_owned());
        }
        if !self.now.running {
            plan.push("start the web-access service".to_owned());
        } else if old != text {
            plan.push(
                "restart the web-access service, which disconnects open desktops for a moment"
                    .to_owned(),
            );
        }
        plan
    }
}

fn unquoted(path: &str) -> &str {
    path.trim().trim_matches('"')
}

/// A name or address with an optional port, forgiving a pasted web address.
fn host_and_port(typed: &str, port: Option<u16>) -> Result<(String, u16)> {
    let typed = typed
        .trim()
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let (host, given) = match typed.rsplit_once(':') {
        Some((host, p)) if port.is_some() && !host.contains(':') => {
            let p = p.parse::<u16>().ok().filter(|p| *p > 0);
            (host, Some(p.ok_or("A port is a number from 1 to 65535.")?))
        }
        _ => (typed, None),
    };
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if host.parse::<IpAddr>().is_err() && (host.len() > 253 || !host.split('.').all(label)) {
        return Err("That is not a computer's name or address, such as access.example.com.".into());
    }
    Ok((host.to_lowercase(), given.or(port).unwrap_or(0)))
}

fn controller_urls(typed: &str) -> Result<Vec<String>> {
    typed
        .split([',', ' '])
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with("ldap://") {
                return Err("Only LDAPS is used; give the controller's name alone.".to_owned());
            }
            let (host, port) = host_and_port(s.trim_start_matches("ldaps://"), Some(636))?;
            Ok(match port {
                636 => format!("ldaps://{host}"),
                port => format!("ldaps://{host}:{port}"),
            })
        })
        .collect()
}

/// The full path of a PEM file that holds a certificate; None for an empty answer.
fn ca_file(typed: &str) -> Result<Option<String>> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let typed = unquoted(typed);
    if typed.is_empty() {
        return Ok(None);
    }
    let data = std::fs::read(typed).map_err(|e| format!("{typed} cannot be read: {e}"))?;
    match CertificateDer::pem_slice_iter(&data).next() {
        Some(Ok(_)) => Ok(Some(crate::absolute(typed))),
        _ => Err(format!(
            "{typed} holds no PEM certificate; export it as Base-64."
        )),
    }
}

// ---- making the change ------------------------------------------------------------------------

/// Asks, shows, changes. The address to open afterwards, when the proxy serves HTTPS.
fn set_up(
    host: &dyn Host,
    ui: &mut dyn Ui,
    answers: Option<&Path>,
    yes: bool,
) -> Result<Option<String>> {
    let now = Now::read(host)?;
    let ask = Asker::new(ui, answers)?;
    if now.config.is_none() && ask.person() {
        ask.ui.say("This sets up web-access on this computer. Enter takes the answer in brackets, and nothing changes until you have seen it all and said yes.");
    }
    let mut draft = Draft::new(ask, host, &now)?;
    if now.config.is_none() || !draft.ask.person() {
        draft.everything()?;
    } else if !draft.one_change()? {
        let Draft { ask, .. } = draft;
        return report(host, ask.ui).map(|()| None);
    }
    draft.ask.all_used()?;
    let text = draft.text()?;
    let plan = draft.plan(&text);
    if plan.is_empty() {
        let Draft { ask, .. } = draft;
        ask.ui.say("Everything is already as you answered.");
        return report(host, ask.ui).map(|()| None);
    }
    draft
        .ask
        .ui
        .say(&format!("\nThis will:\n  {}", plan.join("\n  ")));
    if !yes {
        let answer = draft.ask.ui.line("\nGo ahead? (yes or no) [no]: ")?;
        let answer = answer.unwrap_or_default().trim().to_lowercase();
        if !matches!(answer.as_str(), "y" | "yes") {
            draft.ask.ui.say("Nothing was changed.");
            return Ok(None);
        }
    }
    let Draft {
        ask,
        files,
        leaf,
        account,
        computer,
        recovery,
        address,
        ..
    } = draft;
    let ui = ask.ui;
    serve(host, &now, &text, &files)?;
    let cfg = load(&now.path)?;
    let port = port_of(&cfg.listen).unwrap_or(443);
    let https = cfg.https.is_some();
    let shown = if https {
        url(&address, port)
    } else {
        url(&address, port).replacen("https", "http", 1)
    };
    populate(cfg, account.as_ref(), computer.as_ref(), recovery.as_deref()).map_err(|e| {
        format!("the proxy is running at {shown} but not everything was added to it: {e}. Run setup again")
    })?;
    ui.say(&format!("\nweb-access is running at {shown}"));
    if let Some(Account { name, .. }) = &account {
        ui.say(&format!(
            "Sign in there as {name}. People and computers are added at {shown}admin"
        ));
    }
    if let Some(leaf) = &leaf {
        if crate::certs::summary(leaf)["self_signed"] == true {
            let sha = crate::certs::fingerprint(&crate::certs::sha256(leaf));
            ui.say(&format!("Your browser will warn about the certificate, since no authority vouches for it: choose Advanced, then Continue. Its SHA-256 should read\n  {sha}\nTo end the warning, use a certificate from your own authority: run setup again."));
        }
    }
    Ok(https.then_some(shown))
}

/// Puts the config and certificate in place and brings the service up on them, or puts back what
/// was there.
fn serve(host: &dyn Host, now: &Now, text: &str, files: &[(PathBuf, String)]) -> Result<()> {
    if now.running && now.text.as_deref() == Some(text) {
        return Ok(());
    }
    let mut written: Vec<&Path> = Vec::new();
    let tried = (|| -> Result<()> {
        if now.running {
            host.stop()?;
        }
        for (path, contents) in files {
            written.push(path);
            create(host, path, contents)?;
        }
        if now.text.as_deref() != Some(text) {
            replace(host, &now.path, text)?;
        }
        host.mark();
        host.start()?;
        come_up(host, &load(&now.path)?)
    })();
    let Err(why) = tried else { return Ok(()) };
    let undone = (|| -> Result<()> {
        host.stop()?;
        match &now.text {
            Some(old) if load_text(&now.path).as_ref() != Some(old) => {
                replace(host, &now.path, old)?
            }
            Some(_) => {}
            None => remove(&now.path)?,
        }
        for path in written {
            remove(path)?;
        }
        if now.running {
            host.start()?;
        }
        Ok(())
    })();
    Err(match undone {
        Ok(()) => {
            format!("the service did not come up, and what setup had changed was put back: {why}")
        }
        Err(e) => {
            format!("the service did not come up: {why}. Putting things back failed too: {e}")
        }
    })
}

fn load(path: &Path) -> Result<Config> {
    Config::load(&path.to_string_lossy()).map_err(|e| e.to_string())
}

fn load_text(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn remove(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("deleting {}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// A new file; one that exists is never written over.
fn create(host: &dyn Host, path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut f| f.write_all(contents.as_bytes()).and_then(|()| f.sync_all()))
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    host.hand_over(path)
}

/// Files named by the time that are not there yet, as they would be when setup runs twice in a second.
fn unused<const N: usize>(dir: &Path, names: impl Fn(&str) -> [String; N]) -> [PathBuf; N] {
    let mut at = crate::store::now();
    loop {
        let files = names(&crate::migrate::utc_stamp(at)).map(|name| dir.join(name));
        if !files.iter().any(|f| f.exists()) {
            return files;
        }
        at += 1;
    }
}

/// The file is the old one or the new one whole, whenever setup is cut off.
fn replace(host: &dyn Host, path: &Path, contents: &str) -> Result<()> {
    let new = path.with_extension("toml.new");
    remove(&new)?;
    create(host, &new, contents)?;
    std::fs::rename(&new, path).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Waits until the page answers, or the service has stopped trying.
fn come_up(host: &dyn Host, cfg: &Config) -> Result<()> {
    let until = Instant::now() + START_WAIT;
    loop {
        let answer = page_answers(cfg);
        if answer.is_ok() {
            return Ok(());
        }
        if !host.running()? {
            return Err(host
                .failure()
                .unwrap_or_else(|| "it stopped without saying why".to_owned()));
        }
        if Instant::now() > until {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Whether the sign-in page is served here, with the certificate the config names.
fn page_answers(cfg: &Config) -> Result<()> {
    let listen: SocketAddr = cfg
        .listen
        .parse()
        .map_err(|_| format!("{} is not an address and port", cfg.listen))?;
    let mut at = listen;
    if at.ip().is_unspecified() {
        at.set_ip(if at.is_ipv4() {
            IpAddr::from([127, 0, 0, 1])
        } else {
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
        });
    }
    let leaf = match &cfg.https {
        Some(files) => Some(crate::https::Certificate::open(files)?.leaf()),
        None => None,
    };
    let fetch = async {
        let socket =
            crate::socket::SocketAllowance::connect(&crate::main_fixed::console(), at).await?;
        match leaf {
            None => first_line(socket).await,
            Some(leaf) => {
                let config = crate::tls::client_builder()
                    .map_err(std::io::Error::other)?
                    .dangerous()
                    .with_custom_certificate_verifier(crate::proxy::only(&leaf))
                    .with_no_client_auth();
                let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
                first_line(connector.connect(at.ip().into(), socket).await?).await
            }
        }
    };
    let line = wait(async { tokio::time::timeout(Duration::from_secs(10), fetch).await })?
        .map_err(|_| format!("the page at {at} did not answer in 10 seconds"))?
        .map_err(|e| format!("the page at {at} does not answer: {e}"))?;
    if line.starts_with(b"HTTP/1.1 200") {
        Ok(())
    } else {
        Err(format!("something other than this proxy answers at {at}"))
    }
}

async fn first_line<S>(mut stream: S) -> std::io::Result<[u8; 12]>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut line = [0u8; 12];
    stream.read_exact(&mut line).await?;
    Ok(line)
}

/// What goes into the database of the running proxy.
fn populate(
    cfg: Config,
    account: Option<&Account>,
    computer: Option<&(String, u16)>,
    recovery: Option<&str>,
) -> Result<()> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let app = crate::app::App::new(cfg).map_err(|e| text(&e))?;
    let store: &Store = &app.store;
    if let Some(Account { name, password }) = account {
        if let Some(password) = password {
            let hash = crate::vault::hash_password(password).map_err(|e| text(&e))?;
            let sid = format!("local:{}", &crate::auth::random_token()[..32]);
            store
                .local_account_set(name, &hash, &sid)
                .map_err(|e| text(&e))?;
            store.audit("console", "local-account.set", name);
        }
        let user = store.user_by_name(name).map_err(|e| text(&e))?;
        if let Some(user) = user.as_ref().filter(|u| u.local && !u.is_admin) {
            store.user_set_admin(user.id, true).map_err(|e| text(&e))?;
            store.audit("console", "user.admin", name);
        }
        if let Some((host, port)) = computer {
            let user = match user {
                Some(user) => user.id,
                None => store.user_create(name, None).map_err(|e| text(&e))?,
            };
            let servers = store.servers_list().map_err(|e| text(&e))?;
            let known = servers
                .iter()
                .find(|s| s.server.host.eq_ignore_ascii_case(host) && s.server.port == *port);
            let id = match known {
                Some(s) => s.server.id,
                None => {
                    let spec = ServerSpec {
                        port: *port,
                        ..ServerSpec::new(host, host)
                    };
                    store.audit("console", "server.create", host);
                    store.server_create(&spec).map_err(|e| text(&e))?
                }
            };
            let mut assigned = store.assignment_ids(user).map_err(|e| text(&e))?;
            if !assigned.contains(&id) {
                assigned.push(id);
                store
                    .set_assignments(user, &assigned)
                    .map_err(|e| text(&e))?;
            }
        }
    }
    if let Some(passphrase) = recovery {
        app.vault
            .set_recovery(store, None, passphrase)
            .map_err(|e| text(&e))?;
        store.audit("console", "recovery.set", "");
    }
    Ok(())
}

// ---- --check ----------------------------------------------------------------------------------

/// Says what works and what does not. An error when something does not.
fn report(host: &dyn Host, ui: &mut dyn Ui) -> Result<()> {
    let now = Now::read(host)?;
    let Some(cfg) = &now.config else {
        return Err("web-access is not set up yet; run web-access-proxy setup".into());
    };
    let mut problems = 0;
    let mut line = |what: &str, outcome: Result<String>| {
        let (word, text) = match outcome {
            Ok(text) => ("ok     ", text),
            Err(text) => {
                problems += 1;
                ("PROBLEM", text)
            }
        };
        ui.say(&format!("{word}  {what}: {text}"));
    };
    line(
        "config",
        match cfg.unknown.as_slice() {
            [] => Ok(now.path.display().to_string()),
            unknown => Err(format!(
                "{} is not a setting; check the spelling",
                unknown.join(", ")
            )),
        },
    );
    line(
        "certificate",
        match (&cfg.https, cfg.allow_plain_http) {
            (None, true) => Ok("none; the web server in front does HTTPS".into()),
            (None, false) => {
                Err("none, so passwords cross the network unencrypted; run setup to add one".into())
            }
            (Some(files), _) => crate::https::Certificate::open(files).and_then(|c| {
                match crate::https::expiry_warning(c.not_after(), crate::store::now()) {
                    Some(warning) => Err(warning),
                    None => {
                        let (y, m, d, ..) = crate::migrate::utc_parts(c.not_after());
                        Ok(format!("good until {y}-{m:02}-{d:02}"))
                    }
                }
            }),
        },
    );
    line(
        "administrator",
        match (cfg.admins.first(), now.local_admin()) {
            (Some(name), _) if cfg.directory.is_some() => Ok(name.clone()),
            (_, Some(name)) if cfg.allow_local_accounts => Ok(name.to_owned()),
            _ if now.database.users.iter().any(|u| u.2) => Ok("named on the Users tab".into()),
            _ => Err("nobody; run setup to name one".into()),
        },
    );
    if let Some(d) = &cfg.directory {
        let answers = Directory::new(d).map_err(|e| e.to_string()).and_then(|d| {
            wait(async { d.answers(&crate::main_fixed::console()).await })?
                .map_err(|e| e.to_string())
        });
        line(
            "directory",
            answers.map(|()| format!("a domain controller of {} answers", d.domain)),
        );
    }
    line(
        "recovery passphrase",
        Ok(if now.database.recovery_set {
            "set".into()
        } else {
            "not set yet, so nobody can save a password".into()
        }),
    );
    line(
        "service",
        if now.running {
            Ok("running".into())
        } else {
            Err("not running".into())
        },
    );
    line(
        "page",
        page_answers(cfg).map(|()| format!("answers on {}", cfg.listen)),
    );
    match problems {
        0 => Ok(()),
        n => Err(format!("{n} of these need attention")),
    }
}

#[cfg(test)]
mod tests;
