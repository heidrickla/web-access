//! Linux as setup sees it: the package's systemd unit, and root.

use super::{Domain, Host, Result};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::Command;

const UNIT: &str = "web-access-proxy.service";

pub fn as_administrator(_: &[String], _: bool, work: impl FnOnce() -> Result<()>) -> Result<()> {
    // SAFETY: takes nothing and only reads this process's user.
    if unsafe { libc::geteuid() } != 0 {
        return Err("setup needs root: sudo web-access-proxy setup".into());
    }
    work()
}

pub struct System {
    since: RefCell<Option<String>>,
}

fn systemctl(args: &[&str]) -> Result<String> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("running systemctl: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

impl System {
    pub fn new() -> Result<Self> {
        if systemctl(&["show", "-p", "LoadState", "--value", UNIT])? != "loaded" {
            return Err(format!("{UNIT} is not here; install the package first"));
        }
        Ok(Self {
            since: RefCell::default(),
        })
    }

    pub fn open(&self, _: &str) {}
}

impl Host for System {
    fn config(&self) -> PathBuf {
        "/etc/web-access/config.toml".into()
    }

    fn name(&self) -> String {
        let out = Command::new("hostname").arg("--fqdn").output();
        let name = out
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_lowercase());
        name.filter(|n| !n.is_empty() && n != "localhost")
            .unwrap_or_else(crate::app::host_name)
    }

    fn domain(&self, _: Option<&str>) -> Option<Domain> {
        None
    }

    fn person(&self, _: &str) -> Option<String> {
        None
    }

    fn running(&self) -> Result<bool> {
        let state = systemctl(&["show", "-p", "ActiveState", "--value", UNIT])?;
        Ok(matches!(
            state.as_str(),
            "active" | "activating" | "reloading"
        ))
    }

    fn start(&self) -> Result<()> {
        systemctl(&["enable", "--now", UNIT]).map(drop)
    }

    fn stop(&self) -> Result<()> {
        systemctl(&["stop", UNIT]).map(drop)
    }

    fn mark(&self) {
        let show = Command::new("journalctl")
            .args(["-u", UNIT, "-n", "0", "--show-cursor", "-o", "cat"])
            .output();
        *self.since.borrow_mut() = show.ok().and_then(|o| {
            let text = String::from_utf8_lossy(&o.stdout).into_owned();
            Some(text.split_once("-- cursor: ")?.1.trim().to_owned())
        });
    }

    fn failure(&self) -> Option<String> {
        let cursor = format!("--after-cursor={}", self.since.borrow().as_ref()?);
        let log = Command::new("journalctl")
            .args(["-u", UNIT, "-o", "cat", &cursor])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&log.stdout).into_owned();
        text.lines()
            .rev()
            .find_map(|l| l.strip_prefix("Error: "))
            .map(|why| why.trim_matches('"').to_owned())
    }

    fn hand_over(&self, path: &Path) -> Result<()> {
        let group = "web-access";
        let done = Command::new("chown")
            .args([&format!("root:{group}")])
            .arg(path)
            .status()
            .and_then(|_| Command::new("chmod").arg("640").arg(path).status());
        match done {
            Ok(s) if s.success() => Ok(()),
            _ => Err(format!(
                "giving {} to the {group} group failed",
                path.display()
            )),
        }
    }
}
