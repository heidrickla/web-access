//! Windows as setup sees it: the installed service, the domain, administrator rights.

use super::{Domain, Host, Result};
use std::cell::RefCell;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_STANDARD, DNS_RECORDW, DNS_TYPE_SRV,
};
use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows_sys::Win32::Networking::ActiveDirectory::{
    DsGetDcNameW, DOMAIN_CONTROLLER_INFOW, DS_RETURN_DNS_NAME, DS_RETURN_FLAT_NAME,
};
use windows_sys::Win32::System::Console::GetConsoleProcessList;
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsFullyQualified, GetComputerNameExW,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{
    IsUserAnAdmin, ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// How long a stop may take: what the service itself allows for draining, and a little.
const STOP_WAIT: Duration = Duration::from_secs(70);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// The text a Windows call returned; empty for none.
///
/// # Safety
/// `p` is null or points to a null-terminated string that stays valid during the call.
unsafe fn text(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

/// Runs `work` as an administrator: here when this process is one, and otherwise, for a person,
/// in a window Windows opens after asking them.
pub fn as_administrator(
    args: &[String],
    person: bool,
    work: impl FnOnce() -> Result<()>,
) -> Result<()> {
    // SAFETY: takes nothing and only reads this process's token.
    let done = if unsafe { IsUserAnAdmin() } != 0 {
        work()
    } else if !person {
        Err("run this from an elevated prompt (Run as administrator)".into())
    } else {
        match in_elevated_window(args) {
            // That window has said how it went.
            Ok(0) => return Ok(()),
            Ok(_) => return Err("setup did not finish".into()),
            Err(e) => Err(e),
        }
    };
    if own_window() {
        // The window closes with this process, and the outcome would go with it.
        if let Err(e) = &done {
            println!("\n{e}");
        }
        let _ = crate::prompt::read("\nPress Enter to close this window.");
    }
    done
}

/// The exit code of setup, run as an administrator.
fn in_elevated_window(args: &[String]) -> Result<u32> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (verb, exe) = (wide("runas"), wide(&exe.to_string_lossy()));
    let parameters = wide(&format!("setup {}", args.join(" ")));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: exe.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: `info` and the strings it points to live through the calls, and the process handle
    // Windows returns is waited on and closed once.
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            return Err(match GetLastError() {
                ERROR_CANCELLED => "Setup needs administrator rights, so nothing was changed. To try again, open \"Set up web-access\" in the Start menu".into(),
                e => format!("asking for administrator rights failed (error {e}); run this from an elevated prompt"),
            });
        }
        println!("Setup continues in the window that opened.");
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        Ok(code)
    }
}

/// Whether this process alone holds its console window, as when it was started from a menu.
fn own_window() -> bool {
    let mut ids = [0u32; 2];
    // SAFETY: the pointer and length describe `ids`.
    unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) == 1 }
}

pub struct System {
    service: Service,
    /// The service log and its length when `mark` was called.
    marked: RefCell<Option<(PathBuf, u64)>>,
}

fn failed(e: windows_service::Error) -> String {
    match e {
        windows_service::Error::Winapi(e) => e.to_string(),
        e => e.to_string(),
    }
}

impl System {
    pub fn new() -> Result<Self> {
        let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP;
        let service = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .and_then(|m| m.open_service(crate::service::SERVICE_NAME, access))
            .map_err(|e| {
                format!(
                    "the {} service is not here ({}); install the MSI first",
                    crate::service::SERVICE_NAME,
                    failed(e)
                )
            })?;
        Ok(Self {
            service,
            marked: RefCell::default(),
        })
    }

    /// Opens the page in the person's own browser. Explorer starts it, so that it does not run as
    /// administrator; a server without Explorer has no browser to open.
    pub fn open(&self, url: &str) {
        // The browser covers this window, which has just said what its warning means.
        let _ = crate::prompt::read("\nPress Enter to open the page.");
        let _ = std::process::Command::new("explorer.exe").arg(url).spawn();
    }

    fn state(&self) -> Result<ServiceState> {
        let status = self.service.query_status().map_err(failed)?;
        Ok(status.current_state)
    }

    fn log(&self) -> Option<PathBuf> {
        let dir = self.config().parent()?.to_owned();
        std::fs::read_dir(dir)
            .ok()?
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                name.starts_with("web-access-proxy-") && name.ends_with(".log")
            })
            .max()
    }
}

impl Host for System {
    fn config(&self) -> PathBuf {
        let data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        Path::new(&data).join("web-access").join("config.toml")
    }

    fn data(&self) -> PathBuf {
        self.config().with_file_name("")
    }

    fn name(&self) -> String {
        let mut buffer = [0u16; 256];
        let mut len = buffer.len() as u32;
        // SAFETY: the pointer and length describe `buffer`.
        let ok = unsafe {
            GetComputerNameExW(ComputerNameDnsFullyQualified, buffer.as_mut_ptr(), &mut len)
        };
        match ok {
            0 => crate::app::host_name(),
            _ => String::from_utf16_lossy(&buffer[..len as usize]).to_lowercase(),
        }
    }

    fn domain(&self, name: Option<&str>) -> Option<Domain> {
        let name = name.map(wide);
        let ask = |form: u32| {
            let mut found: *mut DOMAIN_CONTROLLER_INFOW = null_mut();
            let domain = name.as_ref().map_or(null(), |n| n.as_ptr());
            // SAFETY: `domain` is null or null-terminated, and what Windows returns is read
            // before it is freed, once.
            unsafe {
                if DsGetDcNameW(null(), domain, null(), null(), form, &mut found) != 0 {
                    return None;
                }
                let answer = text((*found).DomainName);
                let controller = text((*found).DomainControllerName);
                NetApiBufferFree(found as *const c_void);
                Some((answer, controller.trim_start_matches('\\').to_lowercase()))
            }
        };
        let (dns, nearest) = ask(DS_RETURN_DNS_NAME)?;
        let dns = dns.trim_end_matches('.').to_lowercase();
        let (netbios, _) = ask(DS_RETURN_FLAT_NAME).unwrap_or_default();
        // The nearest first, then the rest the domain lists, as many as the config takes.
        let mut controllers = vec![nearest.trim_end_matches('.').to_owned()];
        controllers.extend(listed_controllers(&dns));
        let mut seen = std::collections::BTreeSet::new();
        controllers.retain(|c| seen.insert(c.clone()));
        controllers.truncate(crate::config::MAX_DIRECTORY_URLS);
        for c in &mut controllers {
            c.insert_str(0, "ldaps://");
        }
        Some(Domain {
            dns,
            netbios,
            controllers,
        })
    }

    fn person(&self, netbios: &str) -> Option<String> {
        let domain = std::env::var("USERDOMAIN").ok()?;
        let name = std::env::var("USERNAME").ok()?;
        domain
            .eq_ignore_ascii_case(netbios)
            .then(|| name.to_lowercase())
    }

    fn running(&self) -> Result<bool> {
        Ok(self.state()? != ServiceState::Stopped)
    }

    fn start(&self) -> Result<()> {
        self.service.start::<&str>(&[]).map_err(failed)
    }

    fn stop(&self) -> Result<()> {
        if self.state()? == ServiceState::Stopped {
            return Ok(());
        }
        // Refused while it is starting or stopping already; the wait below covers both.
        let asked = self.service.stop();
        let until = Instant::now() + STOP_WAIT;
        while self.state()? != ServiceState::Stopped {
            if Instant::now() > until {
                let why = asked.err().map(failed).unwrap_or_default();
                return Err(format!("the service did not stop {why}"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(())
    }

    fn mark(&self) {
        *self.marked.borrow_mut() = self.log().map(|p| {
            let len = std::fs::metadata(&p).map_or(0, |m| m.len());
            (p, len)
        });
    }

    fn failure(&self) -> Option<String> {
        let log = self.log()?;
        let from = match &*self.marked.borrow() {
            Some((path, len)) if *path == log => *len,
            _ => 0,
        };
        let bytes = std::fs::read(log).ok()?;
        let new = String::from_utf8_lossy(bytes.get(from as usize..)?).into_owned();
        new.lines()
            .rev()
            .find_map(|l| l.split_once("service failed error="))
            .map(|(_, why)| why.to_owned())
    }

    fn hand_over(&self, _: &Path) -> Result<()> {
        // The installer's access list on the data folder is inherited by what is written there.
        Ok(())
    }
}

/// The domain controllers the domain's DNS lists.
fn listed_controllers(domain: &str) -> Vec<String> {
    let name = wide(&format!("_ldap._tcp.dc._msdcs.{domain}"));
    let mut first: *mut DNS_RECORDW = null_mut();
    let mut found = Vec::new();
    // SAFETY: the name is null-terminated; the list Windows returns is walked by its own links,
    // reading the SRV data only of SRV records, and freed once. The wide call returns wide records.
    unsafe {
        let results = std::ptr::addr_of_mut!(first).cast();
        if DnsQuery_W(
            name.as_ptr(),
            DNS_TYPE_SRV,
            DNS_QUERY_STANDARD,
            null_mut(),
            results,
            null_mut(),
        ) != 0
        {
            return found;
        }
        let mut at = first;
        while let Some(record) = at.as_ref() {
            if record.wType == DNS_TYPE_SRV {
                let target = text(record.Data.SRV.pNameTarget);
                found.push(target.trim_end_matches('.').to_lowercase());
            }
            at = record.pNext;
        }
        DnsFree(first as *const c_void, DnsFreeRecordList);
    }
    found
}
