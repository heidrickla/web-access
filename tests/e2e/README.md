# End-to-end tests

A throwaway Samba AD domain controller and an xrdp server in containers, up to three proxies built from this tree, at most two at a time, and headless Chromium driving the real pages. Linux host with Docker and sudo (for an `/etc/hosts` entry). Fixture passwords are generated into `fixtures.env` and never printed.

`./all.sh` runs every stage in order and exits nonzero if any fails; `./background.sh` runs it detached, logging to `all.log` (`./background.sh stop` ends it). Every script exits nonzero on a failed check.

| Step | Command | Covers |
|---|---|---|
| Fixtures | `./up.sh` | domain `CORP.TEST` on `ldaps://dc1.corp.test:1636` with its own CA; users `jdoe`, `boss`, `asmith`, disabled `gone`, service account `svc-webaccess`; xrdp on `127.0.0.1:13389`, user `ops` |
| Build | `cargo build --release` at the repo root | |
| Page scripts | `bash tests/js/run.sh` at the repo root, in the Playwright image for its node | functions from the pages run against stand-ins: work started for one RDP session never reaches the next (`sessions.mjs`); both pages carry the data instance and reload when it changes (`instance.mjs`); then each guard broken in a copy must turn a check red |
| Proxy | `./proxy.sh start 1` | `proxy1.toml` on `127.0.0.1:8443`, bootstrap admin `boss` |
| API | `./smoke.sh` | sign-in refusals, both username forms, service account, adding users, CSV import, a change carrying another data instance, assignments, recovery passphrase, tickets, non-admin and cross-origin refusals. Changes send the `X-Data-Instance` read after sign-in |
| Local accounts | `./smoke-local.sh` | a proxy with no directory (`proxy3.toml`): `local-account` on the command line, sign-in, admin, assignment, connect ticket |
| Browser 1 | `./run-e2e.sh e2e1` | sign-in page, grouped list, filter, collapsed state, a credentials dialog left open past a ticket's lifetime, connect and save, one-click reconnect, browser restart and reconnect, forget, a second server clicked while one is opening, admin tabs, a slow answer to an earlier admin click, Add User during a slowed refresh, non-admin denial |
| Browser 2 and 3 | `./phases23.sh` | disabling the account ends the live session and the sign-in; export and freeze, frozen refusals, import on a second proxy, an admin page loaded before the import reloading, the user still signed in with the saved credential after cutover |
| File scanning | `./scan.sh` | a real Windows server with NLA, named in `fixtures.env` by `WIN_HOST`, `WIN_USER`, `WIN_PASS` and `WIN_KEY` (an SSH key for that account); skipped without `WIN_HOST`. `proxy4.toml` with a stand-in command scanner that calls the EICAR test file malware. A file dropped on the page reaches the remote clipboard only after its scan, and the shell's Paste on the remote writes the same bytes; a file copied on the remote reaches the page only after its scan and downloads byte for byte; the EICAR test file is refused both ways and never reaches the other side; Activity and Migration record both. Steps in the remote's RDP session run as scheduled tasks, asked for by the browser test through `remote/` |
| Keycloak response | `./saml-capture.sh`, after `./saml.sh` | signs jdoe in with curl and keeps Keycloak's signed SAMLResponse and metadata, the source of `tests/fixtures/saml/keycloak-*.xml`; posts the response to the proxy and prints the signing key size |
| Guards | `./mutate.sh` | breaks each guard in a scratch copy; the mutant must compile and its named test must fail |

xrdp is not an NLA server and the browser client does not send autologon, so the browser tests type the fixture password into xrdp's own login box. xrdp's `/var/log/xrdp-sesman.log` in the `wa-rdp` container records `reconnected session` when a reconnect returns to the same desktop.

Screenshots land in `shots/`. `docker rm -f wa-dc wa-rdp` removes the fixtures.
