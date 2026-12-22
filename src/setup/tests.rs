use super::ask::tests::Scripted;
use super::*;
use std::cell::{Cell, RefCell};
use std::sync::mpsc;

/// What stops the server, and its thread, which ends with why it failed.
type Serving = (
    tokio::sync::oneshot::Sender<()>,
    std::thread::JoinHandle<Option<String>>,
);

/// A computer whose service is this program's own server, run on a thread.
struct Fake {
    dir: PathBuf,
    data: PathBuf,
    domain: Option<Domain>,
    serving: RefCell<Option<Serving>>,
    why: RefCell<Option<String>>,
    starts: Cell<usize>,
}

impl Fake {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("wa-setup-{}", &crate::auth::random_token()[..12]));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            data: dir.clone(),
            dir,
            domain: None,
            serving: RefCell::default(),
            why: RefCell::default(),
            starts: Cell::new(0),
        }
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with("web-access.db") && n != "serving.lock" && n != "master.key")
            .collect();
        names.sort();
        names
    }

    fn text(&self) -> String {
        std::fs::read_to_string(self.config()).unwrap()
    }

    fn setup(&self, lines: &[&str]) -> (Result<Option<String>>, String) {
        let mut ui = Scripted::new(lines);
        let done = set_up(self, &mut ui, None, false);
        assert!(
            ui.lines.is_empty(),
            "not asked for: {:?}\n{}",
            ui.lines,
            ui.shown
        );
        (done, ui.shown)
    }

    fn answer(&self, answers: &str) -> (Result<Option<String>>, String) {
        let path = self.dir.join("answers");
        std::fs::write(&path, answers).unwrap();
        let mut ui = Scripted::new(&[]);
        let done = set_up(self, &mut ui, Some(&path), true);
        std::fs::remove_file(path).unwrap();
        (done, ui.shown)
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Host for Fake {
    fn config(&self) -> PathBuf {
        self.dir.join("config.toml")
    }
    fn data(&self) -> PathBuf {
        self.data.clone()
    }
    fn name(&self) -> String {
        "wa1.corp.test".into()
    }
    fn domain(&self, name: Option<&str>) -> Option<Domain> {
        self.domain
            .clone()
            .filter(|d| name.is_none_or(|n| n == d.dns))
    }
    fn person(&self, _: &str) -> Option<String> {
        None
    }
    fn running(&self) -> Result<bool> {
        let serving = self.serving.borrow();
        Ok(serving.as_ref().is_some_and(|(_, t)| !t.is_finished()))
    }
    fn start(&self) -> Result<()> {
        self.starts.set(self.starts.get() + 1);
        let path = self.config().to_string_lossy().into_owned();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (ready, is_ready) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let budget = crate::socket::FixedSocketBudget::for_test();
            let wait = async {
                let _ = stopped.await;
            };
            let done = crate::server::serve_blocking(&path, &budget, wait, move || {
                let _ = ready.send(());
            });
            done.err().map(|e| e.to_string())
        });
        let _ = is_ready.recv();
        *self.serving.borrow_mut() = Some((stop, thread));
        Ok(())
    }
    fn stop(&self) -> Result<()> {
        if let Some((stop, thread)) = self.serving.borrow_mut().take() {
            let _ = stop.send(());
            *self.why.borrow_mut() = thread.join().unwrap();
        }
        Ok(())
    }
    fn mark(&self) {}
    fn failure(&self) -> Option<String> {
        self.stop().ok()?;
        self.why.borrow().clone()
    }
    fn hand_over(&self, _: &Path) -> Result<()> {
        Ok(())
    }
}

fn free_port() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port().to_string()
}

const PASSWORD: &str = "correct horse battery";

/// The shortest way through: everything by default but the port and what only a person knows.
fn first_setup(host: &Fake) -> String {
    let port = free_port();
    let (done, shown) = host.setup(&[
        "",
        &port,
        "",
        "",
        "boss",
        PASSWORD,
        PASSWORD,
        "pc1.corp.test",
        PASSWORD,
        PASSWORD,
        "yes",
    ]);
    assert_eq!(
        done.unwrap(),
        Some(format!("https://wa1.corp.test:{port}/")),
        "{shown}"
    );
    port
}

fn store(host: &Fake) -> Store {
    Store::open(&host.dir.join("web-access.db")).unwrap()
}

#[test]
fn a_first_setup_ends_with_a_running_proxy_and_a_computer_to_open() {
    let host = Fake::new();
    std::fs::write(
        host.config(),
        include_str!("../../installer/config.initial.toml"),
    )
    .unwrap();
    first_setup(&host);

    let cfg = load(&host.config()).unwrap();
    assert!(cfg.https.is_some() && cfg.allow_local_accounts && cfg.admins.is_empty());
    assert_eq!(cfg.tls.verify, crate::config::VerifyMode::Approve);
    page_answers(&cfg).unwrap();
    let store = store(&host);
    let boss = store.user_by_name("boss").unwrap().unwrap();
    assert!(boss.is_admin && boss.local);
    let hash = store.local_hash(boss.id).unwrap().unwrap();
    assert!(crate::vault::verify_password(PASSWORD, &hash));
    let servers = store.assigned_servers(boss.id).unwrap();
    assert_eq!(servers[0].server.host, "pc1.corp.test");
    assert!(crate::vault::Vault::recovery_set(&store).unwrap());

    let mut ui = Scripted::new(&[]);
    report(&host, &mut ui).unwrap();
    assert!(!ui.shown.contains("PROBLEM"), "{}", ui.shown);
}

#[test]
fn a_no_and_input_that_ends_change_nothing() {
    let host = Fake::new();
    let port = free_port();
    let (done, shown) = host.setup(&["", &port, "", "", "", PASSWORD, PASSWORD, "", "", ""]);
    assert_eq!(done.unwrap(), None);
    assert!(shown.contains("Nothing was changed"), "{shown}");
    let (done, _) = host.setup(&["", &port]);
    assert!(done.is_err());
    assert_eq!((host.files(), host.starts.get()), (vec![], 0));
}

/// On Linux the settings and the data are in different folders.
#[test]
fn the_data_can_be_kept_apart_from_the_config() {
    let mut host = Fake::new();
    host.data = host.dir.join("data");
    std::fs::create_dir(&host.data).unwrap();
    first_setup(&host);
    assert_eq!(host.files(), ["config.toml", "data"]);
    assert!(host.text().starts_with('#') && host.data.join("web-access.db").exists());
}

/// What a person wrote into the config themselves outlives a change made here, and so do the
/// certificate and its key.
#[test]
fn one_answer_changes_and_the_rest_stays() {
    let host = Fake::new();
    first_setup(&host);
    let edited = format!(
        "# ours\n{}\n[scan]\nscanner = \"off\" # for now\n",
        host.text()
    );
    std::fs::write(host.config(), &edited).unwrap();
    let files = host.files();
    let port = free_port();
    let (done, shown) = host.setup(&["2", "", &port, "yes"]);
    assert_eq!(
        done.unwrap(),
        Some(format!("https://wa1.corp.test:{port}/")),
        "{shown}"
    );
    let changed: Vec<_> = host.text().lines().map(str::to_owned).collect();
    let kept = edited
        .lines()
        .filter(|l| changed.iter().any(|c| c == l))
        .count();
    assert_eq!(kept, edited.lines().count() - 1, "{changed:#?}");
    assert_eq!(host.files(), files);

    // Read just the same while the service is stopped.
    host.stop().unwrap();
    let now = Now::read(&host).unwrap();
    assert!(!now.running && now.database.recovery_set);
    assert_eq!(now.local_admin(), Some("boss"));

    // Another address needs another certificate; the old files stay.
    let (done, shown) = host.setup(&["2", "other.corp.test", "", "2", "yes"]);
    done.unwrap();
    assert!(shown.contains("not for the new address"), "{shown}");
    assert_eq!(host.files().len(), files.len() + 2);
    let cfg = load(&host.config()).unwrap();
    let leaf = crate::https::Certificate::open(cfg.https.as_ref().unwrap())
        .unwrap()
        .leaf();
    assert!(cert::covers(&leaf, "other.corp.test"));
    assert_eq!(store(&host).users_list().unwrap().len(), 1);
}

#[test]
fn setup_run_twice_in_a_second_writes_two_sets_of_files() {
    let host = Fake::new();
    let name = |stamp: &str| [format!("https-{stamp}-cert.pem")];
    let mut seen = std::collections::HashSet::new();
    for _ in 0..3 {
        let [file] = unused(&host.dir, name);
        std::fs::write(&file, "").unwrap();
        assert!(seen.insert(file));
    }
}

/// A config the service will not run on is taken back, and the one before it runs again.
#[test]
fn a_service_that_does_not_come_up_gets_its_old_config_back() {
    let host = Fake::new();
    first_setup(&host);
    let (before, files) = (host.text(), host.files());
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let now = Now::read(&host).unwrap();
    let old = now.config.as_ref().unwrap().listen.clone();
    let broken = before.replace(&old, &taken.local_addr().unwrap().to_string());
    let new = [(host.dir.join("new-key.pem"), "a key".to_owned())];
    let e = serve(&host, &now, &broken, &new).unwrap_err();
    assert!(e.contains("put back") && e.contains("listening on"), "{e}");
    assert_eq!((host.text(), host.files()), (before, files));
    page_answers(now.config.as_ref().unwrap()).unwrap();
}

#[test]
fn answers_set_it_up_and_the_same_answers_change_nothing() {
    let host = Fake::new();
    let secret = host.dir.join("secret");
    std::fs::write(&secret, format!("{PASSWORD}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |m| std::fs::set_permissions(&secret, PermissionsExt::from_mode(m)).unwrap();
        mode(0o644);
        let (done, _) = host.answer(&format!("admin_password_file = '{}'\n", secret.display()));
        assert!(done.unwrap_err().contains("chmod 600"));
        mode(0o600);
    }
    let answers = format!(
        "address = 'access.corp.test'\nport = {}\nadmin = 'boss'\nadmin_password_file = '{1}'\ncomputer = 'pc1:3390'\nrecovery_passphrase_file = '{1}'\n",
        free_port(),
        secret.display()
    );
    let (done, shown) = host.answer(&answers);
    done.unwrap();
    assert!(!shown.contains(PASSWORD));
    let (before, files) = (host.text(), host.files());
    assert!(!before.contains(PASSWORD));
    let hash = |h: &Fake| store(h).local_hash(1).unwrap();
    let password = hash(&host);

    let (done, shown) = host.answer(&format!("{answers}certificate = 'self-signed'\n"));
    assert_eq!(done.unwrap(), None);
    assert!(shown.contains("already as you answered"), "{shown}");
    assert_eq!(
        (host.text(), host.files(), hash(&host)),
        (before, files, password)
    );
    assert_eq!(host.starts.get(), 1);

    let (done, _) = host.answer("prot = 1\n");
    assert!(done.unwrap_err().contains("`prot`"));
    let (done, _) = host.answer("port = 0\n");
    assert!(done.unwrap_err().contains("port"));
}

/// An answers file that changes one thing needs nothing else to be answered or to work, and an
/// upgraded proxy's own choices are not written into its config for it.
#[test]
fn answers_leave_what_they_do_not_mention() {
    let host = Fake::new();
    let (port, other) = (free_port(), free_port());
    let old = format!(
        "listen = \"127.0.0.1:{port}\"\nadmins = [\"jdoe\"]\n\n[tls]\nverify = \"insecure\"\n\n[directory]\ndomain = \"corp.test\"\nurls = [\"ldaps://127.0.0.1:1\"]\n"
    );
    std::fs::write(host.config(), &old).unwrap();
    // From before the setting that plain HTTP now needs.
    drop(store(&host));
    let (done, shown) = host.answer(&format!("port = {other}\n"));
    assert_eq!(done.unwrap(), None, "{shown}");
    assert_eq!(host.text(), old.replace(&port, &other));
}

#[test]
fn an_account_that_exists_can_be_made_an_administrator() {
    let host = Fake::new();
    first_setup(&host);
    store(&host)
        .local_account_set("jdoe", "x", "local:1")
        .unwrap();
    let (done, shown) = host.setup(&["5", "jdoe", "yes"]);
    done.unwrap();
    assert!(shown.contains("make jdoe an administrator"), "{shown}");
    let jdoe = store(&host).user_by_name("jdoe").unwrap().unwrap();
    assert!(jdoe.is_admin);
}

/// A CA file is copied, since the service cannot read an administrator's own folders.
#[test]
fn a_ca_file_is_copied_once() {
    let host = Fake::new();
    first_setup(&host);
    let given = std::env::temp_dir().join(format!("{}.cer", crate::auth::random_token()));
    std::fs::write(&given, include_str!("../../tests/fixtures/server-cert.pem")).unwrap();
    let answers = format!(
        "computer_certificates = 'ca'\ncomputer_ca = '{}'\n",
        given.display()
    );
    host.answer(&answers).0.unwrap();
    let files = host.files();
    let copy = load(&host.config()).unwrap().tls.ca_bundle.unwrap();
    assert!(Path::new(&copy).starts_with(&host.dir), "{copy}");
    let (done, shown) = host.answer(&answers);
    done.unwrap();
    assert!(shown.contains("already as you answered"), "{shown}");
    assert_eq!(host.files(), files);
    std::fs::remove_file(given).unwrap();
}

/// Nobody listens on the domain controller's port: said when it is asked, before anything changes.
#[test]
fn a_directory_that_does_not_answer_is_said_before_anything_changes() {
    let mut host = Fake::new();
    host.domain = Some(Domain {
        dns: "corp.test".into(),
        netbios: "CORP".into(),
        controllers: vec![format!("ldaps://127.0.0.1:{}", free_port())],
    });
    let (done, shown) = host.answer(&format!("port = {}\nadmin = 'jdoe'\n", free_port()));
    let e = done.unwrap_err();
    assert!(
        e.contains("no domain controller could be reached"),
        "{e}\n{shown}"
    );
    assert_eq!((host.files(), host.starts.get()), (vec![], 0));
}

/// The example of older installers names an administrator and a domain that are nobody's.
#[test]
fn an_untouched_old_example_is_a_first_setup() {
    let host = Fake::new();
    let old =
        include_str!("../../config.example.toml").replace("admins = []", "admins = [\"jdoe\"]");
    std::fs::write(host.config(), old).unwrap();
    first_setup(&host);
    assert!(!host.text().contains("jdoe") && !host.text().contains("corp.example.com"));
}

#[test]
fn a_config_that_does_not_load_is_left_for_the_person_to_mend() {
    let host = Fake::new();
    std::fs::write(host.config(), "listen = [").unwrap();
    let (done, _) = host.setup(&[]);
    assert!(done.unwrap_err().contains("nothing was changed"));
    assert_eq!(host.text(), "listen = [");
}

#[test]
fn addresses_are_names_or_numbers_with_an_optional_port() {
    assert_eq!(
        host_and_port("https://Access.Corp.test/", None).unwrap().0,
        "access.corp.test"
    );
    assert_eq!(
        host_and_port("pc1", Some(3389)).unwrap(),
        ("pc1".into(), 3389)
    );
    assert_eq!(
        host_and_port("10.0.0.5:3390", Some(3389)).unwrap(),
        ("10.0.0.5".into(), 3390)
    );
    assert_eq!(
        host_and_port("fd00::5", Some(3389)).unwrap(),
        ("fd00::5".into(), 3389)
    );
    for bad in ["", "two words", "a..b", "-a", "pc1:0", "pc1:x", "a/b"] {
        assert!(host_and_port(bad, Some(3389)).is_err(), "{bad}");
    }
    let urls = controller_urls("dc1.corp.test, ldaps://dc2.corp.test:1636").unwrap();
    assert_eq!(
        urls,
        ["ldaps://dc1.corp.test", "ldaps://dc2.corp.test:1636"]
    );
    assert!(controller_urls("ldap://dc1").is_err());
}
