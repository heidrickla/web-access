# Administering web-access

`https://<proxy>/admin`, for the accounts listed in `admins` in `config.toml` and anyone they grant the administrator flag.

| Tab | Does |
|---|---|
| Users | add users by network username; tick the servers each one gets, with select-all per group and copy-from-user; grant administrator; remove |
| Servers | add, edit and delete servers, each with an optional default domain for its sign-in and an optional MAC address and wake address to wake it; trust or forget a server's own certificate; bulk import from CSV (`name,host,port,group,domain,mac,wake_address`) |
| Groups | create, rename, order and delete the groups users see |
| Activity | sign-ins, refusals, sessions opened, credential saves, servers woken, every admin change; kept `audit_days` (400) |
| Settings | how long a sign-in lasts (24 h) and when opening a server asks for the password again (under 18 h left; 0 never asks); the largest file sent or fetched (0, no limit). Kept in the database, so they move with an export |
| Migration | this proxy's version and counts; recovery passphrase; unlock or reset the credential store; export, import, freeze; the directory service account's password and how its account checks last went; the file scanner and its last check |

A user signs in, but sees no servers until an administrator assigns them. Disabling the account in Active Directory stops sign-in; with a service account configured, it also ends that user's sessions at the next check. An account renamed in Active Directory keeps its servers and saved credentials: the proxy follows the account's SID to its row and renames it at the next sign-in.

The account checks run every `check_interval_secs`. When they cannot run (no domain controller answers, the service account is refused), nothing is revoked; the Migration tab says so in red and the Activity tab records `revocation.failing` once, then `revocation.restored`. An account whose lookup fails is skipped and named on the Migration tab; the others are still checked. The domain controller that last answered is tried first.

## Wake-on-LAN

A server with a MAC address is woken before a connection. The MAC address is written `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or as 12 hex digits. The wake address is an IPv4 address, normally the broadcast address of the server's subnet such as `192.0.2.255`; left empty, it is `255.255.255.255`. A wake address needs a MAC address, and a multicast address is refused. In a CSV, the sixth and seventh columns are the MAC and wake address; a five-column file still imports, keeping what each server has, and an empty MAC column clears both.

| Wake step | |
|---|---|
| Probe | TCP to the server's host and port, resolved as a connection resolves it, 1.5 s; an answer is "awake" and nothing is sent |
| Packets | the magic packet (six 0xFF bytes, then the MAC address 16 times) to UDP port 9 at the wake address, three packets a second apart |
| Wait | the port tried every 2 s for up to 90 s: "woke" with the seconds taken, or "did not answer" |
| Record | one `server.wake` Activity entry for each wake that sent packets, recorded after its network flight without holding a flight place; requests for a server already being woken wait for that wake |

The magic packet is a layer-2 broadcast. It reaches a server from a proxy with a network interface in the server's subnet, or through a router that forwards directed broadcasts to that subnet. Many routers do not: a UniFi gateway drops a directed broadcast routed from another VLAN while it passes routed unicast to the same host. The users' pages are told only whether a server is woken, never its MAC address.

## Server certificates

A server whose certificate `[tls] ca_bundle` does not vouch for (self-signed, from another CA, issued for another name, out of its dates; under `verify = "approve"`, every one) is refused, and the certificate it presented is kept for that server. The page that opened it shows the certificate's subject, issuer, names, validity and SHA-256. An administrator can trust exactly that certificate for that server, from that dialog (Trust and connect, which connects again with the credentials already typed) or from the Servers tab, where the server is marked under its name and its edit form shows the certificate; other users are told to ask one. A trusted certificate is accepted for that server alone, whatever name or dates it carries, while the handshake's signature is still checked against its key. A different certificate is refused and shown again, with the one trusted until then, so a renewal or another machine answering in the server's place asks again rather than connecting. Changing the server's host or port drops the certificate trusted for it. A certificate the CA bundle vouches for needs nothing. The Activity tab records `server.certificate.trust` with the SHA-256, and `server.certificate.forget`. Under `verify = "insecure"` nothing is checked or kept.

## File scanning

Files are scanned by the anti-malware product registered with Windows (AMSI) unless `[scan]` says otherwise. The scanner is shown the EICAR test file and a harmless file at start and hourly; while the last check failed, or is over two hours ten minutes old, every file is refused. The Migration tab shows the scanner, named by its AMSI provider (Trellix registers `MfeAntimalwareProvider Class`), and its last check; the Activity tab records `scan.failing` and `scan.restored`, and one `file.upload` or `file.download` entry per file passed or refused. Each hourly check shows in the anti-malware product's own log as an EICAR detection by `web-access-proxy.exe`, under the name `web-access-check.com`.

## Moving to new hardware

Everything moves in one zip: users, groups, servers, assignments, saved credentials and sign-in sessions. Users signed in before the export stay signed in across the cutover and keep their saved credentials.

1. Install the MSI on the new host and close setup when it opens. Copy `config.toml`, the HTTPS certificate and key, and every CA bundle the config names (`[tls] ca_bundle`, `[directory] ca_bundle`), to the same paths.
2. `Start-Service WebAccessProxy` on the new host and sign in there as one of the `admins`.
3. Old host, Migration tab: enter the recovery passphrase, tick "Freeze", Export. The zip downloads. Frozen, the old host keeps signing users in and carrying sessions but refuses saved credentials and admin changes, so none of those made after the export is lost. Sign-ins after the export exist only on the old host.
4. New host, Migration tab: upload the zip, check the counts it shows, enter the passphrase, Import. A host that already holds data asks for its own name first, and keeps its database as a backup.
5. Move the DNS name.

## Backups

An export is also the backup: importing last night's export restores a host. Each export opens only with the recovery passphrase that was set when it was made, so keep the passphrase history with the exports.

For a scheduled backup, a task running as SYSTEM with the passphrase in a file SYSTEM and Administrators can read (in the data directory, as in this example, LocalService can read it too):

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
| `web-access-proxy.exe setup` | ask the setup questions, or what to change once it is set up |
| `web-access-proxy.exe setup --check` | say whether everything works, and end with an error when something does not |
| `web-access-proxy.exe setup --answers <file> --yes` | set up without asking (`docs/install.md`) |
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
