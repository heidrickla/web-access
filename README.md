# web-access

Browser-based RDP with no third party in the session. Users sign in with their Active Directory account, see the servers an administrator assigned to them, and click one to get its desktop. The RDP client runs in the browser as WebAssembly; the proxy signs users in, keeps the server lists and saved credentials, and relays sessions. Files crossing the clipboard are held on the proxy until the anti-malware product registered with Windows has scanned them.

Design record: `docs/architecture.md`.

Run the proxy on an internal network or behind an authenticating front end. A connection slot covers the accepted socket and its RDP or LDAPS leg until both close. The kernel send-queue budget is 512 KiB per slot on Linux and 544 KiB on Windows, or 512 MiB and 544 MiB at the default 1,024 slots and 2 GiB and 2.125 GiB at 4,096. See [Resource bounds](docs/bounds.md).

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
| Saved credentials | `src/vault.rs` | AES-256-GCM under a master key wrapped by DPAPI and by a recovery passphrase |
| Admin pages | `src/admin.rs`, `web/admin.*` | users, servers, groups, activity, migration |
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
| Servers | add, edit and delete servers, each with an optional default domain for its sign-in and an optional MAC address and wake address to wake it; bulk import from CSV (`name,host,port,group,domain,mac,wake_address`) |
| Groups | create, rename, order and delete the groups users see |
| Activity | sign-ins, refusals, sessions opened, credential saves, servers woken, every admin change; kept `audit_days` (400) |
| Settings | how long a sign-in lasts (24 h) and when opening a server asks for the password again (under 18 h left; 0 never asks); the largest file sent or fetched (0, no limit). Kept in the database, so they move with an export |
| Migration | this proxy's version and counts; recovery passphrase; unlock or reset the credential store; export, import, freeze; the directory service account's password and how its account checks last went; the file scanner and its last check |

| Users | Servers |
|---|---|
| ![The Users tab with a user's server assignments](docs/screenshots/admin-users.png) | ![The Servers tab with the add form and CSV import](docs/screenshots/admin-servers.png) |

A user signs in, but sees no servers until an administrator assigns them. Disabling the account in Active Directory stops sign-in; with a service account configured, it also ends that user's sessions at the next check. An account renamed in Active Directory keeps its servers and saved credentials: the proxy follows the account's SID to its row and renames it at the next sign-in.

The account checks run every `check_interval_secs`. When they cannot run (no domain controller answers, the service account is refused), nothing is revoked; the Migration tab says so in red and the Activity tab records `revocation.failing` once, then `revocation.restored`. An account whose lookup fails is skipped and named on the Migration tab; the others are still checked. The domain controller that last answered is tried first.

A server with a MAC address is woken before a connection. The MAC address is written `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or as 12 hex digits. The wake address is an IPv4 address, normally the broadcast address of the server's subnet such as `192.0.2.255`; left empty, it is `255.255.255.255`. A wake address needs a MAC address, and a multicast address is refused. In a CSV, the sixth and seventh columns are the MAC and wake address; a five-column file still imports, keeping what each server has, and an empty MAC column clears both.

| Wake step | |
|---|---|
| Probe | TCP to the server's host and port, resolved as a connection resolves it, 1.5 s; an answer is "awake" and nothing is sent |
| Packets | the magic packet (six 0xFF bytes, then the MAC address 16 times) to UDP port 9 at the wake address, three times a second apart |
| Wait | the port tried every 2 s for up to 90 s: "woke" with the seconds taken, or "did not answer" |
| Record | one `server.wake` Activity entry for each wake that sent packets, recorded after its network flight without holding a flight place; requests for a server already being woken wait for that wake |

The magic packet is a layer-2 broadcast. It reaches a server from a proxy with a network interface in the server's subnet, or through a router that forwards directed broadcasts to that subnet. Many routers do not: a UniFi gateway drops a directed broadcast routed from another VLAN while it passes routed unicast to the same host. The users' pages are told only whether a server is woken, never its MAC address.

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
| `[tls]` | how RDP servers' certificates are checked: `verify = "ca"` with `ca_bundle`, or `"insecure"`. No default |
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

## Build

    cargo check --all-targets
    cargo test
    cargo run -- config.toml

The dependency tree is vendored, so this builds with no network at all. `.cargo/config.toml` points Cargo at `vendor/`; `Cargo.lock` is committed, because vendoring without a lockfile pins nothing.

Two settings keep the vendored tree intact:

| Setting | Without it |
|---|---|
| `!vendor/**` in `.gitignore` | the `*.pem` and `*.key` rules drop vendored files, and Cargo's per-file checksums fail on a fresh clone |
| `vendor/** -text` in `.gitattributes` | `eol=lf` rewrites upstream CRLF files, changing the bytes `.cargo-checksum.json` covers |

After changing dependencies: `cargo vendor`, then `cargo build --offline` and `cargo test --offline` from a fresh clone with the crate cache emptied.

Gates before a push:

| Gate | Command |
|---|---|
| format | `cargo fmt --check` |
| lint | `cargo clippy --offline --workspace --all-targets -- -D warnings`; for the Linux cfg from Windows, `cargo-zigbuild clippy --offline --target x86_64-unknown-linux-musl --all-targets -- -D warnings` |
| test | `cargo nextest run --offline --workspace` |
| page scripts | `bash tests/js/run.sh` |
| dependencies | `cargo deny check` (advisories, licenses, bans, sources; `deny.toml`) |
| patched dependencies | `cargo run --offline -p deny-patched -- --config deny.toml -- --offline`, and `cargo run --offline -p deny-patched -- --metadata deny-client-graph.json --foreign-workspace --config deny-client.toml` for the client |
| mutation | `cargo mutants --in-diff <diff>` for the lines a change touches |

CI (`.github/workflows/ci.yml`) runs format, lint, test, page scripts, dependencies and patched dependencies on Linux, and lint and test on Windows where the host has a Windows runner (GitHub). The Windows job also runs the certificate-store test (`without_a_bundle_a_chain_windows_distrusts_is_refused`, ignored elsewhere): it adds a test root to LocalMachine\Root and its intermediate to LocalMachine\Disallowed, so it runs only on a disposable machine with `WEB_ACCESS_STORE_TEST=1`.

## Why not the obvious things

| Ruled out | Reason |
|---|---|
| Cloudflare Access browser RDP | external dependency; the estate this targets is internal only |
| Apache Guacamole | the Java webapp, database and extension framework are most of it, and none of it is wanted |
| Microsoft RD Web Client | RDS role infrastructure and CALs |
| Teleport | a platform where a component was wanted |
| MeshCentral, Devolutions Gateway as a product | agent-based reach, not the shape being built |

## Settled

- The RDP client runs client-side in WASM, not server-side.
- RDCleanPath is acceptable. Session confidentiality from the proxy is not a requirement on an internal network.
- Direct reach. The proxy opens TCP to the target. No agents, no connectors, nothing installed on any target, so appliances and vendor-supported nodes are in scope.
- Users sign in with their Active Directory accounts, by password or through the site's SAML identity provider; the proxy host is not domain-joined.
- Each user's server list is maintained by hand on the proxy, per user.
- Credentials pass through to the server unless the user saves them; saved ones are kept encrypted on the proxy, per user and per server, and move with an export.
- Files crossing the clipboard are scanned on the proxy, inline, by the anti-malware product registered with Windows; only a clean verdict passes.
- MIT OR Apache-2.0 upstream, so the licence question is closed.

## Roadmap

Future additions. RDP comes first. Design for each is in `docs/architecture.md`.

| Addition | What it takes |
|---|---|
| Linux desktops | the client offers the graphics pipeline (EGFX) that GNOME Remote Desktop, built into Ubuntu, requires, and decodes the RemoteFX Progressive it sends without H.264; H.264 through WebCodecs comes next. xrdp is the alternative |
| SSH | a raw-forward proxy mode; Go's SSH client compiled to WASM, on xterm.js |
| VNC | the same raw-forward mode; noVNC |
| Telnet | the same raw-forward mode; xterm.js plus option negotiation |
| Kerberos for RDP | a KDC proxy endpoint; `ironrdp-web` already takes the URL |
| HTTP(S) web interfaces | a reverse proxy: a new component, not a relay mode |
| Availability under a flood | a ledger of every resource each entry point holds, inside hyper, tokio, rustls and ldap3 as well as this code, each with its bound, and adversarial tests over live sockets in CI |

## Windows installer

`installer/` builds an MSI, deployable the way an organisation already deploys things (GPO, SCCM, Intune) with a real uninstall and upgrade path. On a Windows host with the Rust MSVC toolchain and the .NET SDK:

    powershell -ExecutionPolicy Bypass -File installer/build.ps1

It builds the proxy, takes the version from `Cargo.toml`, stamps the source revision into the binary, and writes `installer/web-access-proxy-<version>.msi`. It refuses a tree with uncommitted changes unless given `-Dev`. A release is built from its tag, `v<version>`.

`installer/upgrade-test.ps1` checks a package on a clean Windows Server: the upgrade from 0.2.0 with the service running, a rebuild of the same version over a broken config, uninstall, and `REMOTE_ADDRESSES`. Its header names the files it expects in `C:\wa`.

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
| Firewall | one exception, `web-access RDP proxy`, for `web-access-proxy.exe`, not a port, because the port comes from the config. An upgrade keeps it; the upgrade from 0.2 removes 0.2's rule, `web-access proxy`. Remote addresses from `REMOTE_ADDRESSES`: any by default, or a comma-separated list of addresses and subnets; remembered for upgrades and kept on uninstall, so a reinstall uses it too |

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

### Upgrading

1. On the Migration tab, export (or stop the service and copy `C:\ProgramData\web-access`).
2. `msiexec /i web-access-proxy-<new version>.msi /qn /l*v upgrade.log`. The new version is installed, the old one removed, and the service started again. A newer schema is applied at its first start, and the database as it was is kept as `backup-schema<N>-<time>.db`.
3. Check the log for the `listening` line and the version on the Migration tab.

To go back: uninstall, install the previous MSI, stop the service, move `web-access.db`, `web-access.db-wal` and `web-access.db-shm` out of the data directory together, rename the `backup-schema<N>-<time>.db` copy to `web-access.db`, and start the service. A database migrated by a newer version is refused by an older one.

Upgrading from 0.2 or earlier keeps `config.toml`: those packages registered the same config component. The program moves from `C:\Program Files (x86)\web-access` to `C:\Program Files\web-access`, so a scheduled task that names the old path needs the new one. From 0.1, add `[directory]`, `admins` and `[https]` to it after the upgrade, then `Start-Service WebAccessProxy`; its `[[target]]` entries are imported once into an "Imported" group, and `[[policy]]` is no longer read.

WiX v5 specifically. v6 and v7 require accepting the Open Source Maintenance Fee EULA, which is a licensing decision with a fee attached for commercial use. v5 is the last version without that gate and uses the same schema. The Firewall and Util extensions must be version-pinned to match the toolset.

## The browser client

"Clientless" means nothing is installed on the accessing machine, not that no client exists. The RDP client is `ironrdp-web` compiled to WebAssembly and delivered by the proxy itself.

| | |
|---|---|
| `web/ironrdp_web_bg.wasm` | the client, built by `scripts/build-client.sh` |
| `web/ironrdp_web.js` | wasm-bindgen glue |
| `web/index.html`, `web/app.js` | sign-in, the server list, the session |
| `web/admin.html`, `web/admin.js` | the admin pages |
| `web/app.css` | every page; dark by default, with a light theme |
| `web/theme.js` | every page: applies the stored theme before the page paints, and the header's theme button |
| `web/notices.html`, `web/notices-client.html` | third-party licences of the proxy and of the client, served at `/notices` and `/notices-client` and installed beside the binary |

The client is built from a pinned IronRDP commit, and the build is reproducible: a clean clone gives the same bytes when the crate cache is at the same path, since the wasm's panic locations name each registry crate's source file under CARGO_HOME. These digests are from a build with CARGO_HOME `/home/lewis/.cargo`. A test checks the committed files against them.

| | |
|---|---|
| IronRDP | `90d07834c674981cb35b50ad3e8634cf978825cb` (2026-12-01), crate `ironrdp-web` |
| Patched | `patches/ironrdp.patch`, with `patches/picky`, `patches/sspi` and `patches/winscard` (below) |
| Toolchain | Rust 1.98.1, target `wasm32-unknown-unknown`, wasm-pack 0.13.1 (`--target web --release`), wasm-bindgen 0.2.126 and wasm-opt 117 |
| `ironrdp_web_bg.wasm` | sha256 `cdde3da177ad48d4501ec91d41930e715647359b8c0adc11d855d204f9cf9a03` |
| `ironrdp_web.js` | sha256 `762bd6c34eacb3be122a2b79aba6cbce73fe7bb1b239acf11c0ff7741b519618` |

`scripts/build-client.sh` (Linux, with cargo-deny and cargo-about) clones that commit, applies the patch, checks the client's wasm32 dependency graph against `deny-client.toml`, keeps the client's built graph as `deny-client-graph.json` with a digest of the inputs it was resolved from and as `client-graph/Cargo.lock`, builds the client, copies it into `web/`, and writes `web/notices-client.html`.

The client's built graph is what `ironrdp-web` compiles for wasm32: the packages `cargo tree -p ironrdp-web --target wasm32-unknown-unknown -e normal,build` reaches, with only those normal and build edges and each package's features as that build has them. `cargo metadata` cannot root its resolve at one member, and IronRDP's whole workspace (every member, dev-dependencies, features unified across members) is about twice the client, so `tools/client-graph` reduces the workspace's metadata to the tree: at IronRDP 90d07834 that is 262 packages of 569. A path package and a crates.io release of the same name and version (`ironrdp-error` 0.2.1, a member and the release `now-proto-pdu` uses) are told apart by the directory cargo tree prints for the path one. The graph is the one source for both files: `deny-client-graph.json` is the metadata the advisory check reads, and `client-graph/Cargo.lock` is the same packages with name, version, source and checksum from the patched workspace's lock, which the security watch reads as data, so it audits the crates the client is built from and none of IronRDP's other crates.

cargo deny matches advisories and yanks only to crates.io packages, so a crate taken from a path or a git source drops out of its advisory check: `patches/tsp-ltv` and the IronRDP git crates in the proxy, and `patches/picky`, `patches/sspi` and `patches/winscard` in the client. IronRDP's own crates drop out too in the client, where they are the workspace the graph is resolved in. `tools/deny-patched` runs `cargo deny check advisories` again on the graph's `cargo metadata` with each such crate given the crates.io source, so it is checked as the release of the same name and version. It reads which crates those are from the resolve graph on every run: a crate that a dependency asks for from crates.io or git and that resolves to a path is a patch, and a crate that resolves to a member of our own workspace that way is refused, since it would go unchecked. So a new or bumped patch needs no change to it. For the client it reads `deny-client-graph.json`, written by the build that made the served files, with the build machine's paths replaced, and `--foreign-workspace` checks IronRDP's workspace members as their releases too; where cargo-deny finds no crates.io index entry for a member (`ironrdp-web` 0.0.0 was never published, and cargo-deny 0.20.2 looks only in the machine's index cache) it warns `index-failure` for the yank check alone, and the member's advisories are matched by name and version as for any other crate. CI checks both graphs on every push. `tests/patched_crates.rs` fails when a crate in `patches/` is not at the version one of the two graphs uses, and when the digest `deny-client-graph.json` records (the IronRDP commit, `patches/ironrdp.patch` and every file of the client's patched crates) differs from the committed inputs, which is how a client patch or commit changed without rebuilding the client shows. It also fails when `client-graph/Cargo.lock` holds other packages than `deny-client-graph.json`. `scripts/build-client.sh --graph-only` writes both files again, and runs both checks, without building the client: resolving the graph needs no build.

The patch keeps the client out of the advisories its pinned dependencies carry, so `deny-client.toml` ignores none. It reports unsound and unmaintained crates anywhere in the client's graph, not only those an IronRDP crate depends on directly, as the security watch does. picky 7.0.0-rc.27, sspi 0.23.1 and winscard 0.4.1, the releases IronRDP pins, hold rsa at 0.10.0-rc.18 (RUSTSEC-2023-0071, RSA timing). `patches/picky`, `patches/sspi` and `patches/winscard` are the published sources of those releases, moved to rsa 0.10.0. They are copied without the published lock, changelog and agent files. sspi and winscard change only manifests: the rsa requirement, sspi's macOS-only pkcs1 pin to 0.8.0, winscard's use of the now opt-in `pkcs1v15` feature (rsa #778), and winscard's iso7816 requirement from 0.1 to 0.2, which takes heapless 0.9.4 in place of 0.7.17 (RUSTSEC-2026-0574 to RUSTSEC-2026-0582, unsound). iso7816 0.2.0 changed only its heapless; the `Aid`, `Command` and `Instruction` API winscard uses is the same, and 0.2.2 made `Aid::matches` refuse an AID whose bytes past the truncated prefix differ, and winscard's tests (`select_command`, `invalid_select_command` and the other 12) pass on it. picky also takes pkcs1 0.8.0 and the `pkcs1v15` feature, copies the primes out of the `Odd<BoxedUint>` that `primes()` now returns in its SSH encoder and key generator (rsa #735), and expects only an error, not a particular one, from its test that decrypts a JWE with the wrong RSA key, since PKCS#1 v1.5 decryption now returns a synthetic key instead of a padding error (rsa #726). The patch adds IronRDP's `[patch.crates-io]` pointing at them and carries the lock change: rsa 0.10.0-rc.18 to 0.10.0, pkcs1 0.8.0-rc.4 to 0.8.0, crypto-bigint 0.7.10 to 0.7.11 and ctutils 0.4.6 to 0.4.8; rsa's new dependencies on hmac 0.13.0, sha2 0.11.1 and crypto-common 0.2.2, and zeroize under block-buffer 0.12.1 and digest 0.11.3; iso7816 0.1.4 to 0.2.3, heapless 0.7.17 to 0.9.4 and hash32 0.2.1 to 0.3.1, with atomic-polyfill and spin's lock_api edge removed; curve25519-dalek 5.0.0 to 5.1.0 (RUSTSEC-2026-0620); url 2.5.8 to 2.5.9 and form_urlencoded 1.2.2 to 1.2.3 (RUSTSEC-2026-0592); picky, sspi and winscard as path packages; and chrono with iana-time-zone, iana-time-zone-haiku and android_system_properties removed. Cargo's re-resolve also moved the windows-sys and socket2 edges of errno, nu-ansi-term, quinn, quinn-udp, rustix, tempfile, winapi-util and winreg; those were set back to IronRDP's, and `cargo metadata --locked` accepts the lock. Apart from iso7816 0.2.3, heapless 0.9.4 and hash32 0.3.1, every crate the new edges reach was in the lock already. It also drops chrono (RUSTSEC-2026-0543, unmaintained), which `ironrdp-web` named only to set a feature no other crate in its graph reads. The client's exports are unchanged. `tests/client-rsa/run.sh` (Linux x86_64) builds one harness against both graphs, each from a committed lock, and compares what it prints: the certificate parse `ironrdp-web` does (x509-cert, then the key bytes it hands to CredSSP) and picky's, on 16 certificates with every truncation and single-bit flip; picky's PKCS#1 v1.5 signing and verification with four hashes, and its certificate building and chain verification, on ten 2048- and 4096-bit keys; rsa's PKCS#1 v1.5 and OAEP encryption and decryption; the raw private operation winscard's emulated card signs with, called through rsa's hazmat API as winscard calls it; picky's two edited paths, key generation and the SSH private-key encoder; and a key with 768- and 1280-bit primes, imported as winscard imports a card key. It builds neither sspi nor winscard and runs nothing as wasm32. At IronRDP 90d07834, of its 44,551 lines (44,550 after), 277 differ. Five are the one behavior change for smart-card keys: rsa 0.10.0 takes a two-prime private key only when each prime fits in half the modulus, so a card key with unbalanced primes no longer imports and cannot sign, where 0.10.0-rc.18 took it. rsa 0.10.0 also refuses an even prime and returns a failed precomputation as an error, which rc.18 ignored; no key in the harness reaches either. The other 272 come from fixes in the new releases: a PKCS#1 v1.5 decryption with a wrong key or a damaged ciphertext returns a synthetic plaintext (rsa #726), a signature one or two bytes short of the modulus no longer verifies (rsa #722), and picky refuses a 512-bit RSA certificate key as an RSA key (rsa #576). IronRDP itself now locks der 0.8.3, so the certificate parse no longer differs. Every unaltered certificate, every truncation, every signature, every ciphertext, every OAEP result and every line of picky's edited paths is the same. `scripts/notices.sh` writes `web/notices.html` from this crate's graph; run it after changing dependencies.

The client resolves curve25519-dalek 5.1.0 through its existing picky and sspi patches. Its Ed25519 and X25519 producer versions, Rust implementation, features and public exports are unchanged. The client lock, recorded graph and served files are generated together.

Every page asset is a separate file: the proxy sends `default-src 'self'`, which forbids inline `<style>`, `<script>`, style attributes and event handlers. A test asserts no page carries one. All are embedded with `include_bytes!`, so a deployment is one MSI and one service, and the served client cannot drift from the proxy it talks to.

`build.rs` gzips each asset and names it by a hash of its content. The proxy sends the gzip to a browser that accepts it, with an ETag and `Cache-Control: no-cache`: every load asks again, so an upgrade is picked up at once, and an unchanged asset costs a 304. API answers are `no-store`.

The client's API maps onto the proxy's design: `SessionBuilder.destination()` carries the server id, never an address, and `authToken()` carries the single-use connect ticket.

Keyboard: a character typed alone goes through `unicodePressed`, so the remote's layout does not matter. A shortcut (Ctrl, Alt or Meta held, without AltGr) and every non-printable key go by scancode from the key's position, and a key is released by the route that pressed it. Lock keys are synchronised on the first key after the desktop takes focus. Fullscreen requests keyboard lock, so Esc and Windows-key shortcuts reach the remote. A key in no table is dropped rather than guessed at.

Errors: the proxy reports a server it could not reach as the Windows socket error and a refused certificate as its TLS alert, over RDCleanPath; the page names both. The proxy log carries the full reason.

## Conventions

- No credential, host address or site detail belongs in this repository. It is a general tool and the network it might be deployed into is not described here.
- Upstream is `Devolutions/IronRDP`, MIT OR Apache-2.0. Reuse the crates. Do not vendor a fork without writing down why, in `docs/architecture.md`.
- Commit subjects are declarative sentences, no prefixes.
- LF only.
- Docs describe design, build and use. What is broken, missing, untested or weak goes stale within hours on a moving project, so it does not go in these files.

## Licence

MIT. See `LICENSE`.
