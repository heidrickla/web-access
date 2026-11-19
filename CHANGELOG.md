# Changelog

Notable changes, newest first. Versions follow semantic versioning; the MSI and the binary carry the same version, and a release is tagged `v<version>`.

## [0.3.0] - Unreleased

### Added

- Single sign-on through the site's SAML 2.0 identity provider (ADFS, Entra ID), beside the password sign-in: `[saml]` in `config.toml`, a button on the sign-in page and in the renewal dialog, and `/api/saml/metadata` for IT to import. The account signed in is the directory account whose SID the assertion carries.
- Files crossing the clipboard channel, both ways, are held on the proxy and scanned by the anti-malware product registered with Windows through AMSI (Trellix, Defender), or by a scanner command. Only files called clean are passed on; an offer with one file refused is refused whole. The user's page says what was decided, and the Activity tab has an entry per file. On by default on Windows; `[scan]` in `config.toml`.
- The scanner is checked with the EICAR test file and a harmless one at start and hourly, and files are refused while the check fails. The Migration tab shows the scanner and its last check; the Activity tab records `scan.failing` and `scan.restored`.
- A Settings tab: how long a sign-in lasts, when opening a server asks for the password again, and the largest file sent or fetched over the clipboard. A larger file is refused.
- A default domain per server, set on the Servers tab or as the fifth CSV column, filled into the server sign-in.
- Wake-on-LAN: a server with a MAC address, and optionally a wake address, set on the Servers tab or as the sixth and seventh CSV columns, is sent the magic packet when it is opened and does not answer, and the connection waits up to 90 seconds for it. The server sign-in shows the wake's progress; the Activity tab records `server.wake`.
- A light theme beside the dark default, a phone layout, server tiles whose whole area opens the server, and a refreshed look on both pages.
- `--version`, and the version with its source revision at the start of each run in the log and on the Migration tab.
- Recovery without the passphrase: `set-secret recovery --replace` gives the key this host holds a new passphrase, and Reset the credential store (Migration tab, or `reset-credentials`) starts a store nothing can open over. `unlock` on the command line.
- `--passphrase-file` for `export` and `import`, so a scheduled task can take backups.
- The MSI's firewall rule takes its remote addresses from `REMOTE_ADDRESSES`, any by default, and remembers them for upgrades.
- The service is restarted a minute after the process ends unexpectedly.
- Opening a server when the sign-in has less than 18 hours left asks for the password again, so a desktop is not cut off mid-shift.
- Mouse-wheel scrolling on the desktop. Files dropped on the desktop go to the remote clipboard.
- A page that cannot reach the proxy says so and tries again every ten seconds.
- `audit_days` (default 400): older activity is removed hourly.
- The service log is one file per UTC day, `web-access-proxy-<date>.log`, and the newest 30 are kept.
- The HTTPS certificate is read again when its files change; its expiry is logged, with a daily warning from 30 days out.
- The Migration tab shows how the directory account checks last went; the Activity tab records when they start failing and when they recover.
- Cancel on an uploaded import releases it on the proxy.
- Third-party licence pages for the proxy and the browser client, at `/notices` and `/notices-client`, linked from every page and installed beside the binary with `LICENSE.txt`.
- `scripts/build-client.sh` rebuilds the browser client from a pinned IronRDP commit and checks its wasm32 dependencies against `deny-client.toml`; the build is reproducible and a test checks the committed files against the recorded digests. The build keeps the client's graph as `deny-client-graph.json`, and CI checks it and the proxy's graph for advisories on every push with each patched or git crate, and IronRDP's own crates, as its crates.io release (`tools/deny-patched`), which plain `cargo deny` skips; a test fails when the graph was resolved from other inputs than the committed ones.
- The Activity tab has a filter over who, what and detail.
- CI runs the page scripts, and a Windows job on GitHub; the forge runs the Linux job from `.gitea/workflows`.

### Changed

- With file scanning on, the clipboard channel is not compressed, clipboard locking is not offered, and only SSL, HYBRID and HYBRID_EX security are relayed.
- With `netbios` set, a sign-in name with a domain in it is checked as typed, a password accepted for an account in another domain is refused, and the account signed in is the one Active Directory says the password was checked for. Without it, every name binds as `name@domain`, as before.
- The directory account checks find an account by its SID, so an account renamed in the directory keeps its sessions; a pass in which no account could be looked up counts as failing.
- An account renamed in Active Directory keeps its row, servers and saved credentials.
- The service reports running only after it has read its config, opened the database and bound its port, and reports stopping while it drains.
- An upgrade starts the service again; a first install still leaves it stopped.
- A schema upgrade keeps the database as it was, as `backup-schema<N>-<time>.db`.
- A command-line export is written beside its target, read back and renamed over it.
- The newest five import backups are kept; temporary files an interrupted export or import left are removed at service start.
- The installer builds the proxy itself and takes its version from `Cargo.toml`.
- The MSI is a 64-bit package and installs to `%ProgramFiles%\web-access`; 0.2's x86 package used `%ProgramFiles(x86)%\web-access`, and the upgrade removes that copy. The proxy is built with the MSVC toolchain with the C runtime linked in, so no Visual C++ Redistributable is needed.
- The page names why a server could not be reached (unknown name, refused, timed out, unreachable) or why its certificate was refused (untrusted issuer, expired, revoked).
- Active Directory refusals are named once the password is proven: password expired or must change, restricted hours or workstation, disabled, expired. A lockout is logged and reported as an ordinary refusal.
- Shortcuts reach the remote by key position, so Ctrl+C is Ctrl+C whatever the layouts. Lock keys are synchronised when the desktop takes focus, and fullscreen captures Esc and Windows-key shortcuts.
- The desktop renders at the screen's pixel density.
- A refresh does not replace a message said in the last eight seconds; an error wraps rather than being cut off; during a session the rail repeats messages and its button marks a new one.
- Saved credentials are asked for again only when the server refused them.
- Admin user rows are selectable from the keyboard.
- The database runs in WAL mode, and an export copies it on a connection of its own, so an export no longer holds up sign-ins and edits. An import refuses to swap while another process has the database open.
- Page assets are gzipped at build time and served with an ETag and `no-cache`, so a repeat load of the client is a 304.
- One account that cannot be looked up no longer stops the account checks for everyone else.
- The domain controller that last answered is tried first.
- Both legs of a relay use TCP keepalive and no-delay, so a vanished peer is found in about three minutes; writes to the server are flushed at once.
- A config key the proxy does not read is named in the log at start.
- A failed TLS handshake is logged at info, at most one line a minute.
- At most two uploaded imports are held, and unconfirmed ones are dropped after 30 minutes.
- The browser client is the optimised build (4.6 MB, 1.6 MB gzipped); the one shipped before was the same client without its wasm-opt pass.
- A CSV import leaves a server's port and group as they are when the file has no column for them; an empty group cell still ungroups.
- Removing servers from a user asks first, naming what goes with them; switching user, tab or page with unsaved ticks asks before discarding them; unticking your own administrator flag asks first.
- The admin lists draw at most 500 rows, and their filters wait for a pause in typing; the user detail pane stays in view beside a long list.
- An HTTPS listener sends `Strict-Transport-Security: max-age=31536000`. The pages' CSP allows connections to their own origin only.
- Directory sign-ins are limited per client address: `failed_signins_per_address` in `[directory]`, wrong passwords in five minutes, default 30.
- Without `[directory] ca_bundle`, Windows' own certificate verification checks the domain controllers' certificates, with the machine's trusted roots, its Disallowed store and revocation checking (`rustls-platform-verifier`). Linux still checks them against the system's CA certificates. A `ca_bundle` is used as before.

### Fixed

- The SAML signature crates are bergshamra 0.12.0 over uppsala 0.12.1, on rsa 0.10 and ecdsa 0.17, so RUSTSEC-2023-0071 (RSA timing) and RUSTSEC-2026-0387 (crypto-bigint 0.5 timing) are out of the build, where they had been accepted as verification-only exposures. An identity provider signing certificate with an RSA key under 1024 bits is refused at start; keys up to 8192 bits are read.
- The browser client is out of RUSTSEC-2023-0071 (RSA timing), RUSTSEC-2026-0387 and RUSTSEC-2026-0385 (crypto-bigint and ctutils constant-time faults) and RUSTSEC-2026-0543 (chrono unmaintained), and `deny-client.toml` ignores no advisory. picky, sspi and winscard, at the releases IronRDP pins, are patched from rsa 0.10.0-rc.18 to 0.10.0 (`patches/`), the client's chacha20 moves from the yanked 0.10.1 to 0.10.2, and `ironrdp-web` no longer names chrono, which it used for nothing. The client's exports are unchanged; it is 4,609,840 bytes, 20,415 more. It refuses a server certificate with trailing data inside a nested field, which the old build parsed (der 0.8.2), and a smart-card private key whose two primes do not each fit in half the modulus, which the old build imported (rsa 0.10.0); `tests/client-rsa/run.sh` lists every other difference between the two builds. Before this build is deployed, a live sign-in through the proxy must show: an NLA (CredSSP) sign-in with a password to a Windows server reaching the desktop, which with no KDC proxy configured is NTLM through Negotiate; a wrong password refused with the same message as before; the server's certificate accepted as before; and keyboard, clipboard and a resize working in the session.
- chrono is out of the build (RUSTSEC-2026-0543: unmaintained, no patched release). It came only through tsp-ltv 0.6.1, which the SAML signature crates take; `patches/tsp-ltv` is that release on jiff instead, with the same parsing, checks and messages.
- SQLite is 3.54.1 (rusqlite 0.41, libsqlite3-sys 0.39), out of RUSTSEC-2026-0459: earlier bundled SQLite could return uninitialized page-cache memory for a database opened beside a `-wal` file of another page size, the shape a restore or an imported database can take.
- An upgrade or an uninstall does not delete `config.toml`, including the upgrade from 0.2: the old version is removed after the new one is installed, and the config is kept on uninstall.
- The firewall exception is scoped to `web-access-proxy.exe`; it had no program, so it admitted every inbound TCP port from its remote addresses. It is named `web-access RDP proxy`, and the upgrade from 0.2 removes 0.2's rule, `web-access proxy`.
- A failed service start during an upgrade no longer fails the upgrade, a failed upgrade leaves the old version installed, and a rebuild of the same version upgrades in place.
- `REMOTE_ADDRESSES` is kept on uninstall, so a reinstall or a rollback keeps the same firewall scope.
- Cancelling an uploaded import could hold every request for up to two minutes while an export or import waited.
- The desktop follows remote resizes and fullscreen, and the display scale is sent once the session can take it.
- A dead key on the local keyboard no longer sends a stray character ahead of the one it composes.
- A server that refuses the requested security protocol is reported as such, and a connection lost during the TLS handshake as the socket error.
- A refused import swap no longer pushes out older backups, and the start-up sweep removes the SQLite files an interrupted import or export left.
- Unsaved ticks survive a refresh of the same user, Add User asks before discarding them, overlapping activity searches no longer mix their rows, a skipped renewal clears the typed password, a status from before the server list no longer lingers, fullscreen hands the keyboard to the desktop and ends with the session, and an error with no named kind shows its own message.
- A damaged or truncated export is reported as damaged instead of as a server error.
- A `[tls] ca_bundle` that holds no certificate is refused at start instead of every server being refused, and a missing one is named in the error.
- A host entered as `host:port` is refused with a pointer to the port field, instead of failing at connect.
- The page header stays at the top of a long page.
- A database that does not reopen after an import's swap stops the service instead of serving an empty one.
- Pressing a server tile outside its name opened nothing; opening a server said nothing while the client loaded.
- Enter in the server sign-in dialog cancelled it instead of connecting.
- The server password field and the rail's clipboard text are cleared when their dialog or session ends; signing out reloads the page.

## [0.2.0] - 2026-09-24

Directory sign-in, per-user server lists, saved credentials, admin pages, export and import, and the MSI.

## [0.1.0] - 2026-09-23

The relay, a fixed list of targets, and the first MSI.
