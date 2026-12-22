# Configuration

Setup writes `%ProgramData%\web-access\config.toml`, and leaves alone what it did not ask about. `config.example.toml`, installed beside the program, shows every setting. The service reads the config at start; restart the service after changing it. A key the proxy does not read, such as a misspelt `service_acount`, is named in the log at start.

| Key | |
|---|---|
| `listen` | address and port, such as `0.0.0.0:443` |
| `admins` | accounts that are always administrators |
| `data_dir` | database location; defaults to the directory holding the config |
| `allow_local_accounts` | let local accounts sign in; default false |
| `max_connections` | connections served at once, 1 to 4096, default 1024; an RDP session's connection counts for the session's whole life. The application-owned socket bound is 4 x `max_connections` + 64 + 2 x 32, or 4,224 at the default. On Linux the process raises its soft descriptor limit to the hard one and refuses to start, naming the setting, when that is not enough (`LimitNOFILE=` in a systemd unit) |
| `audit_days` | days the activity log keeps an entry, 1 to 1830, default 400 |
| `allow_plain_http` | serve plain HTTP when there is no `[https]`, for a proxy behind another web server that does HTTPS; default false, and the proxy then refuses to start without `[https]`. A proxy installed before this setting goes on serving plain HTTP and says so in its log and on the admin pages |
| `[https]` | `cert` (PEM, the server certificate first, then its chain) and `key` (PEM, unencrypted) |
| `[tls]` | how RDP servers' certificates are checked: `verify = "approve"`, only certificates an administrator approved; `"ca"` with `ca_bundle`; or `"insecure"`. No default. Under `"approve"` and `"ca"`, an administrator can trust one certificate per server ([Server certificates](administering.md#server-certificates)) |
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
