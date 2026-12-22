# web-access

Remote Desktop in the browser, served from your own network: people sign in with their Active Directory account, see the servers an administrator assigned to them, and click one to get its desktop.

![The server list, grouped](docs/screenshots/servers.png)

The RDP client runs in the browser as WebAssembly, so nothing is installed on the computer people use or on the servers they reach. The proxy signs people in, keeps the server lists and saved credentials, and relays the sessions. No third party is in the path. Run it on an internal network or behind an authenticating front end.

## Install

### Windows Server

1. Download [web-access-proxy-0.3.0.msi](https://github.com/heidrickla/web-access/releases/download/v0.3.0/web-access-proxy-0.3.0.msi) and open it. It is not signed, so Windows shows an unknown publisher; the [release](https://github.com/heidrickla/web-access/releases/tag/v0.3.0) has its SHA-256 to compare.
2. Setup opens when it is installed, and asks for the address people will type, the HTTPS certificate, how people sign in, the first administrator and a first computer. Enter takes the answer in brackets. It shows what it will change and changes nothing before a yes.
3. Your browser opens at the proxy. Sign in as the administrator you named; the first computer is there to click.

To change one answer later, or to check that everything works, open "Set up web-access" in the Start menu.

### Debian 13 and Ubuntu 24.04

```bash
curl -fLO https://github.com/heidrickla/web-access/releases/download/v0.3.0/web-access-proxy_0.3.0-1_amd64.deb
sudo apt install ./web-access-proxy_0.3.0-1_amd64.deb
sudo web-access-proxy setup
```

Setup asks the same questions, starts the service and shows the address to open. Run it again to change one answer.

A computer in a Windows domain offers that domain's accounts and finds its domain controllers; on Linux you type the domain. Otherwise accounts are kept on the proxy, and nothing else is needed. Unattended installation, certificates and removal: [docs/install.md](docs/install.md). Coming from an earlier version: [docs/upgrading.md](docs/upgrading.md).

## Give someone a server

1. Open `https://<proxy>/admin` and, on the Servers tab, add the server: a name and its host, such as `files01` and `files01.example.com`.
2. On the Users tab, add the person by network username, such as `jdoe`, and tick the server.
3. They sign in at `https://<proxy>/`, click `files01`, and type the credentials for it once. "Save credentials" makes it one click next time.

The first time a server shows a certificate that the proxy cannot verify, an administrator sees it and chooses "Trust and connect".

| Sign in | Opening a server |
|---|---|
| ![The sign-in page](docs/screenshots/sign-in.png) | ![The server sign-in dialog with Save credentials](docs/screenshots/connect.png) |

| Users | Servers |
|---|---|
| ![The Users tab with a user's server assignments](docs/screenshots/admin-users.png) | ![The Servers tab: the server list, one server with a refused certificate](docs/screenshots/admin-servers.png) |

## Features

| Area | What it does |
|---|---|
| Sign-in | Active Directory over LDAPS, SAML 2.0 single sign-on (ADFS, Entra ID), or accounts kept on the proxy |
| Access | A person reaches only the servers assigned to them; disabling the account in the directory ends it |
| Saved credentials | Encrypted on the proxy, per person and server, and saved only after the server accepts them |
| Desktop | Fills the window at the screen's resolution, with fullscreen, clipboard and Ctrl+Alt+Del; closing the browser leaves it running to return to |
| Files | Copied both ways through the clipboard, each scanned first by the anti-malware product registered with Windows, or by a scanner command |
| Server certificates | Checked against your CA, or approved one by one by an administrator |
| Wake-on-LAN | Wakes a sleeping server when it is opened |
| Administration | Users, servers, groups, CSV import, an activity log, session and file limits |
| Moving and backup | One zip moves everything to a new host, saved credentials included |
| Encryption | HTTPS and server connections prefer post-quantum hybrid key exchange |

## Requirements

| Item | Needs |
|---|---|
| Proxy host | 64-bit Windows Server, Debian 13 or Ubuntu 24.04 |
| Servers | Windows, reachable from the proxy on TCP 3389 |
| Browser | A current one with WebAssembly |
| Directory sign-in | Domain controllers reachable over LDAPS |
| Single sign-on | The directory and a service account in it |
| File scanning | On Windows, a product that registers with AMSI, such as Defender or Trellix. On Linux files are not scanned unless `[scan]` names a scanner |

## Troubleshooting

| Symptom | Fix |
|---|---|
| The browser warns about the certificate | Setup made one for you. Run setup again and give it one from your own authority. |
| Setup or the page does not work | `web-access-proxy setup --check` says which part does not and why. |
| Someone signs in and sees no servers | Assign them on the Users tab. |

## Documentation

| Page | Holds |
|---|---|
| [docs/install.md](docs/install.md) | Unattended setup, setup by hand, certificates, the packages, removal |
| [docs/using.md](docs/using.md) | Signing in, desktops, files |
| [docs/administering.md](docs/administering.md) | The admin pages, Wake-on-LAN, moving, backups, the recovery passphrase, the command line |
| [docs/configuration.md](docs/configuration.md) | Every setting, and single sign-on |
| [docs/upgrading.md](docs/upgrading.md) | Upgrading and going back |
| [docs/architecture.md](docs/architecture.md), [docs/decisions.md](docs/decisions.md) | Design and roadmap |
| [docs/bounds.md](docs/bounds.md), [docs/client.md](docs/client.md) | Resource bounds; the browser client's build |
| [docs/development.md](docs/development.md) | Contribution guide: building, gates, conventions, releases |
| [CHANGELOG.md](CHANGELOG.md) | Changes by version |
| [LICENSE](LICENSE) | MIT |
