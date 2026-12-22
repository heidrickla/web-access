//! Linux as setup sees it: the package's systemd unit, and root.

use super::{Domain, Host, Result};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::Command;

const UNIT: &str = "web-access-proxy.service";

/// The account the unit runs the service as.
const ACCOUNT: &str = "web-access";

pub fn as_administrator(_: &[String], _: bool, work: impl FnOnce() -> Result<()>) -> Result<()> {
    // SAFETY: takes nothing and only reads this process's user.
    if unsafe { libc::geteuid() } != 0 {
        return Err("setup needs root: sudo web-access-proxy setup".into());
    }
    work()
}

pub struct System {
    /// When `mark` was called, in seconds.
    since: Cell<i64>,
}

fn output(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("running {program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

fn unit(property: &str) -> Result<String> {
    output("systemctl", &["show", "-p", property, "--value", UNIT])
}

/// The host in a line such as `_ldap._tcp.corp.test IN SRV 0 100 389 dc1.corp.test -- link: eth0`.
fn srv_target(line: &str) -> Option<String> {
    let mut words = line.split_whitespace().skip_while(|w| *w != "SRV");
    let target = words.nth(4)?.trim_end_matches('.');
    Some(target.to_lowercase())
}

impl System {
    pub fn new() -> Result<Self> {
        if unit("LoadState")? != "loaded" {
            return Err(format!("{UNIT} is not here; install the package first"));
        }
        Ok(Self {
            since: Cell::new(0),
        })
    }

    /// The person is as likely at a terminal on another computer; the address is on the screen.
    pub fn open(&self, _: &str) {}
}

impl Host for System {
    fn config(&self) -> PathBuf {
        "/etc/web-access/config.toml".into()
    }

    fn data(&self) -> PathBuf {
        "/var/lib/web-access".into()
    }

    fn name(&self) -> String {
        output("hostname", &["--fqdn"])
            .ok()
            .map(|n| n.to_lowercase())
            .filter(|n| !n.is_empty() && !n.starts_with("localhost"))
            .unwrap_or_else(crate::app::host_name)
    }

    /// What the domain's DNS says, where systemd-resolved is there to ask.
    fn domain(&self, name: Option<&str>) -> Option<Domain> {
        let dns = name?.to_owned();
        let service = format!("_ldap._tcp.dc._msdcs.{dns}");
        let answer = output(
            "resolvectl",
            &["query", "--legend=no", "-t", "SRV", &service],
        )
        .ok()?;
        Some(Domain {
            dns,
            netbios: String::new(),
            controllers: answer.lines().filter_map(srv_target).collect(),
        })
    }

    fn person(&self, _: &str) -> Option<String> {
        None
    }

    fn running(&self) -> Result<bool> {
        // Between a failed start and the next try the unit is `activating`, with nothing running.
        let state = unit("ActiveState")?;
        Ok(state != "inactive" && state != "failed" && unit("SubState")? != "auto-restart")
    }

    fn start(&self) -> Result<()> {
        // A tool run as root may have made the database's files.
        output(
            "chown",
            &[
                "-hR",
                &format!("{ACCOUNT}:{ACCOUNT}"),
                "/var/lib/web-access",
            ],
        )?;
        // It is refused for a unit that has not run since the start of the system.
        let _ = output("systemctl", &["reset-failed", UNIT]);
        output("systemctl", &["enable", "--now", UNIT]).map(drop)
    }

    fn stop(&self) -> Result<()> {
        output("systemctl", &["stop", UNIT]).map(drop)
    }

    fn mark(&self) {
        self.since.set(crate::store::now());
    }

    fn failure(&self) -> Option<String> {
        let since = format!("--since=@{}", self.since.get());
        let log = output("journalctl", &["-u", UNIT, "-o", "cat", &since]).ok()?;
        let last = log.lines().rev().find_map(|l| l.strip_prefix("Error: "))?;
        Some(last.trim_matches('"').to_owned())
    }

    fn hand_over(&self, path: &Path) -> Result<()> {
        let path = path.to_string_lossy();
        output("chown", &[&format!("root:{ACCOUNT}"), &path])?;
        output("chmod", &["640", &path]).map(drop)
    }
}

#[cfg(test)]
#[test]
fn controllers_are_read_from_resolvectl() {
    let line = "_ldap._tcp.dc._msdcs.corp.test IN SRV 0 100 389 DC1.corp.test   -- link: ens3";
    assert_eq!(srv_target(line).as_deref(), Some("dc1.corp.test"));
    assert_eq!(srv_target("-- Data is authenticated: no"), None);
    assert_eq!(srv_target("x IN SRV 0 100"), None);
}
