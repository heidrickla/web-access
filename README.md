# web-access

Browser-based RDP with no third party in the session: users sign in with their Active Directory account, see the servers an administrator assigned to them, and click one to get its desktop.

![The server list, grouped](docs/screenshots/servers.png)

The RDP client runs in the browser as WebAssembly. The proxy signs users in, keeps the server lists and saved credentials, and relays sessions. Files crossing the clipboard are held on the proxy until the anti-malware product registered with Windows has scanned them. Run the proxy on an internal network or behind an authenticating front end.

## Quickstart

Try it on one machine, with a local account and no directory, from a clone (Rust 1.98.1, the version CI builds with; the dependency tree is vendored, so the build needs no network):

    cat > config.toml <<'EOF'
    listen = "127.0.0.1:8443"
    allow_local_accounts = true

    [tls]
    verify = "insecure"
    EOF
    cargo run --release -- local-account config.toml devtest --admin
    cargo run --release -- config.toml

The first command asks for the account's password twice. Browse to `http://127.0.0.1:8443/`: the sign-in page appears, and signing in as `devtest` opens the server list, with `/admin` for the administrator pages. `verify = "insecure"` accepts any RDP server certificate and is for trying it out; production uses `verify = "ca"` (see Configuration). If the second command stops with "address already in use", change the port in `listen`. To install on Windows Server, see Installing below.

## Requirements

| | |
|---|---|
| Proxy host | Windows Server for the MSI and the service; Linux builds and runs from source (the Linux CI job covers it) |
| Build from source | Rust 1.98.1; `wasm32-unknown-unknown` and wasm-pack only to rebuild the browser client |
| Directory | Active Directory reachable over LDAPS for password sign-in; optional when local accounts are allowed |
| Single sign-on | a SAML 2.0 identity provider (ADFS, Entra ID) and the directory's service account |
| File scanning | an anti-malware product that registers with AMSI (Trellix, Defender) on Windows, or a scanner command |
| Targets | Windows servers reachable on TCP 3389 from the proxy; nothing installed on them |
| Browsers | a current browser with WebAssembly; nothing installed on the accessing machine |

## Documentation

| Page | Holds |
|---|---|
| `docs/architecture.md` | design record and decisions |
| `docs/bounds.md` | resource bounds, including the kernel send-queue budget per connection slot |
| `docs/client.md` | the browser client, its pinned build and its dependency checks |
| `docs/upgrading.md` | upgrading the MSI, rolling back, and from 0.1 and 0.2 |
| `docs/decisions.md` | what was ruled out, what is settled, and the roadmap |
| `docs/development.md` | building, the gates, and conventions for contributions |
| `CHANGELOG.md` | notable changes by version |
| `LICENSE` | MIT |

## Shape

    browser (ironrdp-web, WASM)  ──HTTPS / WebSocket──>  proxy  ──TCP 3389──>  Windows servers
                                                           │
                                                           └──LDAPS──>  Active Directory

| Piece | Source | Notes |
|---|---|---|
| RDP client in the browser | `ironrdp-web`, MIT OR Apache-2.0 | built to WASM and embedded in the proxy binary |
| RDCleanPath, both ends | `ironrdp-rdcleanpath` | reused |
| Sign-in | `src/directory.rs` | LDAPS simple bind as the user; the proxy host need not be domain-joined |
| Single sign-on | `src/saml.rs`, `src/sso.rs` | SAML 2.0 service provider for the site's identity provider; the account is found by the SID it sends |
| Sessions and connect tickets | `src/auth.rs` | 24-hour persistent sign-in; single-use ticket per connection |
| Server lists, assignments | `src/store.rs`, `src/policy.rs` | SQLite; a user reaches exactly the servers assigned to them |
| Saved credentials | `src/vault.rs` | AES-256-GCM under a master key wrapped by DPAPI (a key file in the data directory off Windows) and by a recovery passphrase |
| Admin pages | `src/admin.rs`, `web/admin.*` | users, servers, groups, activity, settings, migration |
| Export and import | `src/migrate.rs` | a zip that moves everything, saved credentials included, to a new host |
| Relay | `src/proxy.rs` | RDCleanPath handshake, then bytes |
| Wake-on-LAN | `src/wake.rs` | the magic packet to a sleeping server, then its port tried until it answers |
| File scanning | `src/scan/` | files on the clipboard channel held until AMSI (Trellix, Defender) or a scanner command calls them clean |

## Using it

1. Browse to the proxy and sign in with a network account: `jdoe`, `CORP\jdoe` or the account's sign-in name such as `john.doe@example.com`, or with single sign-on where it is offered. Closing the browser does not sign out; the sign-in lasts 24 hours. Opening a server with less than 18 hours left asks to renew the sign-in first, by password or single sign-on. Both are set on the Settings tab.
2. The server list shows the servers assigned to you, in the administrator's groups. Groups collapse and expand; the filter matches names and hosts.
3. Click a server. Enter its credentials, and tick "Save credentials" to be connected in one click next time. Credentials are saved only after the server accepts them. The domain starts as the server's default, when an administrator set one. A server an administrator gave a MAC address is woken if it sleeps. The proxy tries its port when the server is opened; the sign-in shows "Waking <name>…", then "Awake" once it answers, while the credentials are typed. Connect, and the one-click connection with saved credentials, waits for it. A server that does not answer within 90 seconds is not connected to; opening it again sends another wake. A server already awake connects as before.
4. The desktop fills the window. The rail at the left edge carries clipboard, file transfer, Ctrl+Alt+Del, fullscreen and Disconnect. Files dropped on the desktop go to the remote clipboard. A file larger than the limit on the Settings tab is refused, both ways; a drop holding one sends nothing. Every file is scanned on the proxy on the way, both ways, and the rail says when it passed or why it was refused.
5. Disconnecting, or closing the browser, leaves the desktop running on the server. The list marks it Reconnect; clicking the server again returns to the same desktop.

The pages are dark by default; the button beside Sign out switches to a light theme, remembered per browser.

| Sign in | Your servers | Opening a server |
|---|---|---|
| ![The sign-in page](docs/screenshots/sign-in.png) | ![The server list, grouped](docs/screenshots/servers.png) | ![The server sign-in dialog with Save credentials](docs/screenshots/connect.png) |


## Administering it

`https://<proxy>/admin`, for the accounts listed in `admins` in `config.toml` and anyone they grant the administrator flag.

| Tab | Does |
|---|---|
| Users | add users by network username; tick the servers each one gets, with select-all per group and copy-from-user; grant administrator; remove |
| Servers | add, edit and delete servers, each with an optional default domain for its sign-in and an optional MAC address and wake address to wake it; trust or forget a server's own certificate; bulk import from CSV (`name,host,port,group,domain,mac,wake_address`) |
| Groups | create, rename, order and delete the groups users see |
| Activity | sign-ins, refusals, sessions opened, credential saves, servers woken, every admin change; kept `audit_days` (400) |
| Settings | how long a sign-in lasts (24 h) and when opening a server asks for the password again (under 18 h left; 0 never asks); the largest file sent or fetched (0, no limit). Kept in the database, so they move with an export |
| Migration | this proxy's version and counts; recovery passphrase; unlock or reset the credential store; export, import, freeze; the directory service account's password and how its account checks last went; the file scanner and its last check |

| Users | Servers |
|---|---|
| ![The Users tab with a user's server assignments](docs/screenshots/admin-users.png) | ![The Servers tab: the server list, one server with a refused certificate](docs/screenshots/admin-servers.png) |

A user signs in, but sees no servers until an administrator assigns them. Disabling the account in Active Directory stops sign-in; with a service account configured, it also ends that user's sessions at the next check. An account renamed in Active Directory keeps its servers and saved credentials: the proxy follows the account's SID to its row and renames it at the next sign-in.

The account checks run every `check_interval_secs`. When they cannot run (no domain controller answers, the service account is refused), nothing is revoked; the Migration tab says so in red and the Activity tab records `revocation.failing` once, then `revocation.restored`. An account whose lookup fails is skipped and named on the Migration tab; the others are still checked. The domain controller that last answered is tried first.

A server with a MAC address is woken before a connection. The MAC address is written `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or as 12 hex digits. The wake address is an IPv4 address, normally the broadcast address of the server's subnet such as `192.0.2.255`; left empty, it is `255.255.255.255`. A wake address needs a MAC address, and a multicast address is refused. In a CSV, the sixth and seventh columns are the MAC and wake address; a five-column file still imports, keeping what each server has, and an empty MAC column clears both.

| Wake step | |
|---|---|
| Probe | TCP to the server's host and port, resolved as a connection resolves it, 1.5 s; an answer is "awake" and nothing is sent |
| Packets | the magic packet (six 0xFF bytes, then the MAC address 16 times) to UDP port 9 at the wake address, three packets a second apart |
| Wait | the port tried every 2 s for up to 90 s: "woke" with the seconds taken, or "did not answer" |
| Record | one `server.wake` Activity entry for each wake that sent packets, recorded after its network flight without holding a flight place; requests for a server already being woken wait for that wake |

The magic packet is a layer-2 broadcast. It reaches a server from a proxy with a network interface in the server's subnet, or through a router that forwards directed broadcasts to that subnet. Many routers do not: a UniFi gateway drops a directed broadcast routed from another VLAN while it passes routed unicast to the same host. The users' pages are told only whether a server is woken, never its MAC address.

A server whose certificate `[tls] ca_bundle` does not vouch for (self-signed, from another CA, issued for another name, out of its dates) is refused, and the certificate it presented is kept for that server. The page that opened it shows the certificate's subject, issuer, names, validity and SHA-256. An administrator can trust exactly that certificate for that server, from that dialog (Trust and connect, which connects again with the credentials already typed) or from the Servers tab, where the server is marked under its name and its edit form shows the certificate; other users are told to ask one. A trusted certificate is accepted for that server alone, whatever name or dates it carries, while the handshake's signature is still checked against its key. A different certificate is refused and shown again, with the one trusted until then, so a renewal or another machine answering in the server's place asks again rather than connecting. Changing the server's host or port drops the certificate trusted for it. A certificate the CA bundle vouches for needs nothing. The Activity tab records `server.certificate.trust` with the SHA-256, and `server.certificate.forget`. Under `verify = "insecure"` nothing is checked or kept.

Files are scanned by the anti-malware product registered with Windows (AMSI) unless `[scan]` says otherwise. The scanner is shown the EICAR test file and a harmless file at start and hourly; while the last check failed, or is over two hours ten minutes old, every file is refused. The Migration tab shows the scanner, named by its AMSI provider (Trellix registers `MfeAntimalwareProvider Class`), and its last check; the Activity tab records `scan.failing` and `scan.restored`, and one `file.upload` or `file.download` entry per file passed or refused. Each hourly check shows in the anti-malware product's own log as an EICAR detection by `web-access-proxy.exe`, under the name `web-access-check.com`.

## Moving to new hardware

Everything moves in one zip: users, groups, servers, assignments, saved credentials and sign-in sessions. Users signed in before the export stay signed in across the cutover and keep their saved credentials.

1. Install the MSI on the new host. Copy `config.toml`, the HTTPS certificate and key, and every CA bundle the config names (`[tls] ca_bundle`, `[directory] ca_bundle`), to the same paths.
2. `Start-Service WebAccessProxy` on the new host and sign in there as one of the `admins`.
3. Old host, Migration tab: enter the recovery passphrase, tick "Freeze", Export. The zip downloads. Frozen, the old host keeps signing users in and carrying sessions but refuses saved credentials and admin changes, so none of those made after the export is lost. Sign-ins after the export exist only on the old host.
4. New host, Migration tab: upload the zip, check the counts it shows, enter the passphrase, Import. A host that already holds data asks for its own name first, and keeps its database as a backup.
5. Move the DNS name.

## Backups

An export is also the backup: importing last night's export restores a host. Each export opens only with the recovery passphrase that was set when it was made, so keep the passphrase history with the exports.

For a scheduled backup, a task running as SYSTEM with the passphrase in a file SYSTEM and Administrators can read (in the data directory, as below, LocalService can read it too):

    web-access-proxy.exe export C:\ProgramData\web-access\config.toml D:\Backups\web-access-nightly.zip --passphrase-file C:\ProgramData\web-access\backup-passphrase.txt

The export is written beside the target, read back, and only then renamed over it, so a full disk or a dropped share keeps the previous night's file. Rotate the files with the task, for example by putting the date in the file name.

An import keeps the database it replaces as `backup-<time>.db` in the data directory; the newest five are kept. A schema upgrade keeps the database as it was as `backup-schema<N>-<time>.db`. To restore either: stop the service, move `web-access.db`, `web-access.db-wal` and `web-access.db-shm` out of the data directory together, rename the backup to `web-access.db`, start the service. It carries this host's key, so it opens unlocked. The `-wal` and `-shm` files are the write-ahead log of the database being replaced; left beside a restored copy, they would be applied to it.

## The recovery passphrase

The recovery passphrase is set once on the Migration tab. It encrypts exports and lets saved credentials move to a new host.

| Situation | Way out |
|---|---|
| Passphrase known, to be changed | Migration tab, with the current one |
| Passphrase lost, store unlocked on this host | `web-access-proxy.exe set-secret recovery C:\ProgramData\web-access\config.toml --replace`, from an elevated prompt: a new passphrase for the key this host holds. Exports made before it open only with the old one |
| Database moved here from another host, passphrase known | Migration tab, Unlock the credential store, or `web-access-proxy.exe unlock <config>` |
| Store locked and nobody has the passphrase | Migration tab, Reset the credential store, or `web-access-proxy.exe reset-credentials <config>`: a new key; every saved credential and the directory service account's password are deleted; users, servers and assignments stay |

## Command line

From an elevated prompt in `C:\Program Files\web-access`, with `<config>` usually `C:\ProgramData\web-access\config.toml`:

| Command | Does |
|---|---|
| `web-access-proxy.exe --version` | the version and the source revision it was built from |
| `web-access-proxy.exe <config>` | run in the foreground; Ctrl+C stops |
| `web-access-proxy.exe export <config> <out.zip> [--passphrase-file <path>]` | write an export |
| `web-access-proxy.exe import <config> <in.zip> [--replace] [--passphrase-file <path>]` | apply an export, service stopped |
| `web-access-proxy.exe set-secret recovery <config> [--replace]` | set or change the recovery passphrase; `--replace` for a lost one |
| `web-access-proxy.exe set-secret directory <config>` | set the service account's password |
| `web-access-proxy.exe unlock <config>` | unlock a credential store moved here from another host |
| `web-access-proxy.exe reset-credentials <config>` | start a credential store nothing can open over |
| `web-access-proxy.exe local-account <config> <name> [--admin]` | create a local account, or reset its password |

The Windows service runs `web-access-proxy.exe --service <config>`, as `NT AUTHORITY\LocalService`. The proxy counts what each client has acknowledged through the connection's extended TCP statistics, which Windows lets that account and an elevated process turn on; run from a console, it needs an elevated prompt. At start it checks the count over a loopback connection to itself. The five-second deadline includes setup, transfer and exact-count readback, with the synchronous socket checks on a blocking worker.

The write floor is 16 KiB acknowledged per 10 seconds while bytes wait for a client. If no further writes add to Q, then from when Q bytes begin to queue, the queue drains or the connection is cut within (Q + 128 KiB + 16 KiB) / the floor rate plus two 250 ms monitor steps: 250.5 s for a full Linux queue and 260.5 s on Windows. The anonymous connection lease can end it sooner. At most 32 distinct Wake-on-LAN flights run at once; requests for a flight already running join it, and a new distinct wake gets a busy response when all 32 places are taken.

## Local accounts

For testing, and for a proxy with no directory to reach. A local account signs in with a password kept on the proxy (Argon2id hash), never checked against Active Directory, and only while the config has `allow_local_accounts = true`. Create one from an elevated prompt on the proxy host:

    web-access-proxy.exe local-account C:\ProgramData\web-access\config.toml devtest --admin

With `allow_local_accounts = true`, the `[directory]` section may be left out entirely; then only local accounts can sign in. A local account cannot share a name with a directory user. The Users tab marks local accounts, and removing one there deletes it. The directory's periodic account check skips them. After five failed sign-ins within five minutes, the account is refused until the oldest of those failures is five minutes old.

## Configuration

`config.example.toml` is the starting point and is installed as `%ProgramData%\web-access\config.toml`. The service reads it at start; restart the service after changing it. A key the proxy does not read, such as a misspelt `service_acount`, is named in the log at start.

| Key | |
|---|---|
| `listen` | address and port, such as `0.0.0.0:443` |
| `admins` | accounts that are always administrators |
| `data_dir` | database location; defaults to the directory holding the config |
| `allow_local_accounts` | let local accounts sign in; default false |
| `max_connections` | connections served at once, 1 to 4096, default 1024; an RDP session's connection counts for the session's whole life. The application-owned socket bound is 4 x `max_connections` + 64 + 2 x 32, or 4,224 at the default. On Linux the process raises its soft descriptor limit to the hard one and refuses to start, naming the setting, when that is not enough (`LimitNOFILE=` in a systemd unit) |
| `audit_days` | days the activity log keeps an entry, 1 to 1830, default 400 |
| `[https]` | `cert` (PEM, the server certificate first, then its chain) and `key` (PEM, unencrypted) |
| `[tls]` | how RDP servers' certificates are checked: `verify = "ca"` with `ca_bundle`, or `"insecure"`. No default. Under `"ca"`, an administrator can also trust one certificate per server (Administering it) |
| `[scan]` | `scanner`: `"amsi"` (default on Windows), `"command"` or `"off"`; `timeout_secs` (120, at most 3600), `max_staged_mb` (2048, at most 1048576), `check_every_mins` (60, 5 to 1440); for `"command"`, `command` with `{file}`, `clean_exit_codes` and `detected_exit_codes` |
| `[directory]` | `domain`; `urls` (ldaps only, 1 to 8); optional `netbios`, `ca_bundle` (the controllers' certificates are checked against it alone; when omitted, by the operating system's own verification: on Windows with its trusted roots, distrust lists and revocation checking), `base_dn` (derived from `domain` when omitted), `service_account`, `check_interval_secs` (default 600, 30 to 86400), `timeout_secs` (default 10, 1 to 30; a sign-in or lookup takes at most 30 seconds in all, shared among the controllers) and `failed_signins_per_address` (wrong passwords one client address may try in five minutes, default 30, 0 for no limit, at most 100). Each name and URL is at most 256 bytes. Optional when local accounts are allowed |
| `[saml]` | single sign-on: `url` (the https address users open), `idp_metadata` (the identity provider's metadata file); optional `entity_id` (default `<url>/api/saml/metadata`), `sid_attribute` (default ADFS's Primary SID claim) and `clock_skew_secs` (default 180, at most 300). `url` is at most 238 bytes and `entity_id` and `sid_attribute` 256; the metadata pins at most 4 signing certificates. Needs `[directory]` with `service_account` |

Set `netbios` to the domain's NetBIOS name. A sign-in name with a domain in it (`CORP\jdoe`, `john.doe@example.com`) is then checked exactly as typed, a password accepted for an account in another domain is refused, and the account signed in is the one Active Directory says the password was checked for. Without `netbios`, every sign-in name binds as `name@domain`.

## Single sign-on

With `[saml]` configured, the sign-in page offers "Sign in with single sign-on" beside the password. The proxy is a SAML 2.0 service provider for the site's identity provider (ADFS, Entra ID): the browser goes to the identity provider and comes back signed in, without typing a password where the identity provider's own session holds. The account signed in is the directory account whose objectSid the assertion's SID attribute names, read with the service account, so the service account's password must be set (Migration tab).

| IT sets, on the identity provider | |
|---|---|
| Relying party | imported from `https://<proxy>/api/saml/metadata`; identifier `<url>/api/saml/metadata`, assertion consumer `<url>/api/saml/acs`, HTTP-POST |
| SID attribute | ADFS: a claim rule passing Primary SID (`http://schemas.microsoft.com/ws/2008/06/identity/claims/primarysid`). Entra ID: a claim from `user.onpremisessecurityidentifier`, whose name goes in `sid_attribute` |
| Signing | the assertion signed with SHA-256 or stronger; the response may be signed as well |
| Encryption | off for this relying party |

Then export the identity provider's metadata (ADFS: `https://<adfs>/FederationMetadata/2007-06/FederationMetadata.xml`; Entra ID: the enterprise application's Federation Metadata XML), save it where `idp_metadata` names, and restart the service. The metadata is read at start: after the identity provider adds or changes a signing certificate, export it again and restart. During a certificate rollover both certificates are trusted.

The renewal dialog offers single sign-on too; it leaves the page, and the server is opened again after. A refused single sign-on shows why, and the Activity tab records it as `signin.refused`.

## HTTPS certificate

`[https]` takes PEM files. The certificate file holds the server certificate first, then any intermediates; the key file holds the unencrypted private key. From a PFX, with OpenSSL:

    openssl pkcs12 -in proxy.pfx -clcerts -nokeys -out proxy-cert.pem
    openssl pkcs12 -in proxy.pfx -cacerts -nokeys -out chain.pem
    openssl pkcs12 -in proxy.pfx -nocerts -nodes -out proxy-key.pem

Append `chain.pem` to `proxy-cert.pem`. Keep the key file in the data directory, whose permissions admit only SYSTEM, Administrators and LocalService, the account the service runs as.

A renewal needs no restart: the files are read again within a minute of changing, and new connections get the new certificate. A pair that does not load (a key that does not match, a half-written file) is refused with an error in the log and the previous certificate stays in use. The log gives the certificate's expiry at start and at each reload, and warns once a day from 30 days before it. A browser that refuses the certificate shows in the log as `TLS handshake failed`, at most one line a minute.

## Windows installer

`installer/` builds an MSI, deployable the way an organization already deploys things (GPO, SCCM, Intune) with a real uninstall and upgrade path. On a Windows host with the Rust MSVC toolchain and the .NET SDK:

    powershell -ExecutionPolicy Bypass -File installer/build.ps1

It builds the proxy, takes the version from `Cargo.toml`, stamps the source revision into the binary, and writes `installer/web-access-proxy-<version>.msi`. It refuses a tree with uncommitted changes unless given `-Dev`. A release is built from its tag, `v<version>`.

`installer/upgrade-test.ps1` checks a package on a clean Windows Server: an upgrade from the previous release with the service running, a rebuild of the same version over a broken config, uninstall, and `REMOTE_ADDRESSES`. Its header names the files it expects in `C:\wa`.

| | |
|---|---|
| Installs | `%ProgramFiles%\web-access\web-access-proxy.exe`, config to `%ProgramData%\web-access\config.toml` |
| Data directory | `%ProgramData%\web-access`: SYSTEM and Administrators full control, LocalService (the account the service runs as) modify, inherited by the files in it. Each install applies this list again. Kept on uninstall |
| Config | never replaced by an install or an upgrade, and kept on uninstall |
| Runtime | nothing to install: the C runtime is linked into the exe |
| Service | `WebAccessProxy`, auto-start, running as `NT AUTHORITY\LocalService`, restarted a minute after the process ends unexpectedly. The service must run as this account (or another Windows lets turn on the per-connection TCP statistics the proxy reads): under a normal user's account it refuses to start |
| Service arguments | `--service "[ProgramData]\web-access\config.toml"` |
| First install | the service is not started: the config has to be written first |
| Upgrade | the new version is installed, then the old one removed; the service is stopped, replaced and started again. A start that fails (a config still to be edited) is in the service log and does not fail the upgrade; an upgrade that fails leaves the old version installed |
| Firewall | one exception, `web-access RDP proxy`, for `web-access-proxy.exe`, not a port, because the port comes from the config. An upgrade keeps it. Remote addresses from `REMOTE_ADDRESSES`: any by default, or a comma-separated list of addresses and subnets; remembered for upgrades and kept on uninstall, so a reinstall uses it too |

### Installing

From an elevated prompt:

    msiexec /i web-access-proxy-0.3.0.msi /l*v install.log

Silent, admitting only two subnets:

    msiexec /i web-access-proxy-0.3.0.msi /qn REMOTE_ADDRESSES="10.20.0.0/16,10.30.0.0/16" /l*v install.log

Then:

1. Edit `C:\ProgramData\web-access\config.toml`: `listen`, `admins`, `[https]`, `[tls]` and `[directory]`. Put the certificates where the config points.
2. `Start-Service WebAccessProxy` and browse to `https://<host>/`. Sign in as one of the `admins`.
3. On the Migration tab, set the recovery passphrase, and the service account's password if one is configured.
4. Add servers and users on the admin pages.

The service reports running only once it has read the config, opened the database and bound its port; a start that cannot do all three fails where it was started. The reason is in `C:\ProgramData\web-access\web-access-proxy-<yyyy>-<mm>-<dd>.log`, one file per UTC day; the newest 30 are kept.

## Contributing

Build, gates and conventions: `docs/development.md`. Upgrading an installed proxy: `docs/upgrading.md`.

## License

MIT. See `LICENSE`.
