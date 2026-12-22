# Installing

The short way is in the README: install the package and answer setup's questions. This page has the rest. Its commands are for Windows; [on Debian and Ubuntu](#debian-and-ubuntu) the program is `web-access-proxy` and the folders differ.

## What setup asks

| Question | Answer Enter takes |
|---|---|
| Address | this computer's full name |
| Port | 443, or 8443 when something else has 443 |
| Certificate | one made here, good for 825 days; or a PFX, or PEM files |
| How people sign in | the domain this computer is in; accounts kept on the proxy when it is in none |
| Administrator | the person running setup, when their account is in that domain; `admin` for an account kept on the proxy |
| First computer | none |
| Recovery passphrase | set later, on the Migration tab |

For a domain, setup finds the domain controllers through DNS, connects to one over LDAPS and, given the administrator's password, checks that the account can sign in. The password is used once and not kept. A domain controller whose certificate this computer does not trust needs the certificate of the CA that issued it. That file is copied into the proxy's own folder.

Setup has the service running and the sign-in page answering before it says it is done. If the service does not come up, the config and certificate are put back as they were and the reason is shown.

Run it again to change one answer. It writes a new certificate to new files and keeps the old ones, adds administrators and never removes one, and leaves passwords, people, computers and settings it does not ask about as they are.

## Unattended

    msiexec /i web-access-proxy-<version>.msi /qn /l*v install.log
    "C:\Program Files\web-access\web-access-proxy.exe" setup --answers C:\deploy\web-access.toml --yes

Both need an elevated prompt or a deployment system that runs as SYSTEM. Setup ends with exit code 0 when the proxy is running, and running it again with the same file changes nothing. `setup --check` ends with 0 when everything works.

The answers file is TOML. Every key is optional but the ones a choice needs; on a first setup, what is left out takes the default above; later, a topic the file does not mention stays as it is. A secret is never written in it: a key ending in `_file` gives the full path of a file that holds the secret on one line. A key setup does not ask for is refused.

| Key | |
|---|---|
| `address`, `port` | |
| `certificate` | `self-signed`; `pfx` with `pfx` and `pfx_password_file`; `pem` with `cert` and `key`; `keep`; or `none`, only for a proxy that already serves plain HTTP behind another web server |
| `sign_in` | `local` or `directory` |
| `domain`, `netbios`, `controllers`, `directory_ca` | for `directory`; `controllers` is a list of names, `directory_ca` a PEM file |
| `admin`, `admin_password_file` | the password is needed for a new account kept on the proxy; for a domain account it is optional and only checked |
| `computer` | `name` or `name:port` |
| `computer_certificates`, `computer_ca` | `approve` (the default) or `ca` with a PEM file |
| `recovery_passphrase_file` | used when no passphrase is set yet |

For example:

    address = "access.example.com"
    certificate = "pfx"
    pfx = 'C:\deploy\access.pfx'
    pfx_password_file = 'C:\deploy\pfx-password.txt'
    sign_in = "directory"
    domain = "corp.example.com"
    admin = "jdoe"

## By hand

1. `msiexec /i web-access-proxy-<version>.msi /qn /l*v install.log`, from an elevated prompt.
2. Write `C:\ProgramData\web-access\config.toml`: `listen`, `[https]`, `[tls]`, and either `allow_local_accounts = true` or `admins` and `[directory]`. `C:\Program Files\web-access\config.example.toml` shows every setting, and [configuration.md](configuration.md) explains them.
3. With local accounts, `web-access-proxy.exe local-account C:\ProgramData\web-access\config.toml admin --admin`.
4. `Start-Service WebAccessProxy` and browse to `https://<host>/`.
5. On the Migration tab, set the recovery passphrase, and the service account's password if one is configured.

The service reports running only once it has read the config, opened the database and bound its port; a start that cannot do all three fails where it was started. The reason is in `C:\ProgramData\web-access\web-access-proxy-<yyyy>-<mm>-<dd>.log`, one file per UTC day; the newest 30 are kept.

## HTTPS certificate

`[https]` takes PEM files. The certificate file holds the server certificate first, then any intermediates; the key file holds the unencrypted private key. Setup reads a PFX itself. With OpenSSL:

    openssl pkcs12 -in proxy.pfx -clcerts -nokeys -out proxy-cert.pem
    openssl pkcs12 -in proxy.pfx -cacerts -nokeys -out chain.pem
    openssl pkcs12 -in proxy.pfx -nocerts -nodes -out proxy-key.pem

Append `chain.pem` to `proxy-cert.pem`. Keep the key file in the data directory, whose permissions admit only SYSTEM, Administrators and LocalService, the account the service runs as.

A renewal needs no restart: the files are read again within a minute of changing, and new connections get the new certificate. A pair that does not load (a key that does not match, a half-written file) is refused with an error in the log and the previous certificate stays in use. The log gives the certificate's expiry at start and at each reload, and warns once a day from 30 days before it. A browser that refuses the certificate shows in the log as `TLS handshake failed`, at most one line a minute.

## The MSI

It deploys the way an organization already deploys things (GPO, SCCM, Intune), with a real uninstall and upgrade path. To admit only two subnets:

    msiexec /i web-access-proxy-<version>.msi /qn REMOTE_ADDRESSES="10.20.0.0/16,10.30.0.0/16" /l*v install.log

| | |
|---|---|
| Installs | `%ProgramFiles%\web-access\web-access-proxy.exe`, config to `%ProgramData%\web-access\config.toml`, "Set up web-access" in the Start menu |
| Data directory | `%ProgramData%\web-access`: SYSTEM and Administrators full control, LocalService (the account the service runs as) modify, inherited by the files in it. Each install applies this list again. Kept on uninstall |
| Config | never replaced by an install or an upgrade, and kept on uninstall |
| Runtime | nothing to install: the C runtime is linked into the exe |
| Service | `WebAccessProxy`, auto-start, running as `NT AUTHORITY\LocalService`, restarted a minute after the process ends unexpectedly. The service must run as this account (or another Windows lets turn on the per-connection TCP statistics the proxy reads): under a normal user's account it refuses to start |
| Service arguments | `--service "[ProgramData]\web-access\config.toml"` |
| First install | the service is not started: setup writes the config and starts it. Opened by a person, the package opens setup at the end; installed silently, it does not |
| Upgrade | the new version is installed, then the old one removed; the service is stopped, replaced and started again. A start that fails (a config still to be edited) is in the service log and does not fail the upgrade; an upgrade that fails leaves the old version installed |
| Firewall | one exception, `web-access RDP proxy`, for `web-access-proxy.exe`, not a port, because the port comes from the config. An upgrade keeps it. Remote addresses from `REMOTE_ADDRESSES`: any by default, or a comma-separated list of addresses and subnets; remembered for upgrades and kept on uninstall, so a reinstall uses it too |

## Removing it

Uninstall "web-access proxy" in Windows' installed apps, or `msiexec /x web-access-proxy-<version>.msi /qn`. The service, the program, the firewall exception and the Start menu entry go. `C:\ProgramData\web-access` stays, with the config, the certificate and its key, the database of people, computers and saved passwords, and the logs, so an install later carries on from it. To delete that too, for good, delete the folder.

## Debian and Ubuntu

| | |
|---|---|
| Installs | `/usr/bin/web-access-proxy` and the systemd unit `web-access-proxy.service` |
| Settings | `/etc/web-access/config.toml`, written by setup, readable by root and the service |
| Data | `/var/lib/web-access`: the certificate and its key, the database of people, computers and saved passwords. It belongs to `web-access`, the account the service runs as |
| Log | `journalctl -u web-access-proxy` |
| Service | not enabled until setup has run; restarted a minute after it ends unexpectedly. Its account can open port 443 and has no other privilege |
| Upgrade | `apt install` of the newer package; a running service is restarted on it |
| Firewall | none is changed. With `ufw` on, `sudo ufw allow 443/tcp` |

Setup needs root, and what it asks is the table above. It does not look for a domain by itself: choose the directory and type the domain. The domain controllers are found through DNS where `systemd-resolved` runs, as on Ubuntu; elsewhere setup asks for their names. Unattended:

    sudo apt install -y ./web-access-proxy_<version>-1_amd64.deb
    sudo web-access-proxy setup --answers /root/web-access.toml --yes

A secret file that others on the computer can read is refused: `chmod 600` it first.

`sudo apt remove web-access-proxy` keeps the settings and the data, so an install later carries on from them. `sudo apt purge web-access-proxy` deletes both for good.

`packaging/deb.sh <binary> <output directory>` makes the package from a release build. Build the binary on Debian 12, so that it runs on every newer system; the script refuses one that needs a newer C library.

## Building the MSI

On a Windows host with the Rust MSVC toolchain and the .NET SDK:

    powershell -ExecutionPolicy Bypass -File installer/build.ps1

It builds the proxy, takes the version from `Cargo.toml`, stamps the source revision into the binary, and writes `installer/web-access-proxy-<version>.msi`. It refuses a tree with uncommitted changes unless given `-Dev`. A release is built from its tag, `v<version>`.

`installer/upgrade-test.ps1` checks a package on a clean Windows Server: an upgrade from the previous release with the service running, a rebuild of the same version over a broken config, uninstall, `REMOTE_ADDRESSES`, and setup on a computer that never had it. Its header names the files it expects in `C:\wa`.

