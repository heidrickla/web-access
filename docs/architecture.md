# Architecture

Design record, settled 2026-09-23 after building the Cloudflare version of the same thing and taking it apart, with the decisions made since.

## The problem

Reach a Windows desktop from a browser, with nothing installed on the accessing machine, on an internal network with no third party in the path.

## Why a browser cannot do this by itself

RDP is binary over TCP 3389 with its own TLS and CredSSP handshake. A browser exposes no raw TCP socket API. So something must be a real RDP client, and the only question is where that client runs.

| Client location | Consequence |
|---|---|
| Server-side | the gateway decodes RDP and re-emits drawing operations; every channel is re-implemented by hand (Apache Guacamole) |
| Client-side, WASM | the browser is the RDP client; the server is a byte relay (Cloudflare) |

This repository takes the second.

## What Cloudflare does, since it was the reference

From their engineering blog, "RDP without the risk", 2025-03-21:

- The client is IronRDP compiled to WebAssembly, running in the browser. The post names Apache Guacamole as the alternative they rejected, for being Java.
- The client wraps the RDP session in a WebSocket, because browsers cannot speak TCP.
- `RDCleanPath` removes the inner RDP TLS, on the grounds that the WebSocket is already TLS to Cloudflare. That is what makes the session readable inside their network.
- Their server half is Cloudflare-specific: a Workers-based WebSocket proxy handing off to an internal routing service, then out through Cloudflare Tunnel. None of it is needed here.

Their feature limits (no audio, a 500 KB text-only clipboard, PDF-only printing, file transfer as a separate panel) look like the symptoms of a server-side re-encoding design. They are product decisions: `ironrdp-rdpsnd` and `ironrdp-rdpdr` exist upstream, so audio and drive redirection are implemented in the library and not exposed. A limitation list is evidence about a product, not about its architecture.

## What is reused

Upstream is `Devolutions/IronRDP`, MIT OR Apache-2.0.

| Crate | Role |
|---|---|
| `ironrdp-web` | the WASM browser build; the client half, served by the proxy |
| `ironrdp-rdcleanpath` | the protocol between browser and proxy |
| `ironrdp-cliprdr` | clipboard text and files in the client; the clipboard PDUs the proxy's file scan reads and writes |
| `ironrdp-pdu`, `ironrdp-svc` | framing, the MCS connection sequence and virtual-channel chunks, for the file scan |
| `ironrdp-rdpsnd`, `ironrdp-rdpdr` | audio and drives in the client, available if wanted |

The proxy's own transport is tokio, `tokio-rustls` for TLS to the target and on the listener, and `tokio-tungstenite` for the WebSocket. Devolutions Gateway is the reference implementation of the proxy half.

The HTTPS listener selects the AWS-LC rustls provider and prefers the hybrid X25519MLKEM768 TLS 1.3 key exchange. Clients that do not offer it can still negotiate X25519. The existing ECDSA certificate and renewal path remain in use; the hybrid key exchange does not require a new long-lived key. RDP and directory TLS clients select the ring provider explicitly so the listener's provider choice cannot change their outbound handshakes.

## What is written here

A gateway with a relay at its centre:

1. Sign the user in against Active Directory and keep that sign-in for a shift.
2. Show the user the servers assigned to them.
3. On a click, mint a single-use ticket for that user and that server, and hand the user's saved credential, if any, to their browser.
4. Take the WebSocket, check the cookie and the ticket, read the RDCleanPath request, open TCP to the server, send the client's X.224 request, perform the TLS handshake on the client's behalf, return the server's confirm and certificate chain.
5. Pipe bytes until the session ends. With file scanning on, files on the clipboard channel are held until scanned.

The proxy decides who may reach which server, and relays. It decodes RDP only as far as the file scan needs: it frames the stream and reads the clipboard channel, and every other byte passes as it arrived.

## Decisions

| Decision | State |
|---|---|
| Client-side WASM rather than server-side rendering | settled |
| RDCleanPath, accepting that the proxy can read the stream | settled: internal network, not a concern (Lewis, 2026-09-23) |
| Direct reach: the proxy opens TCP to the target, no agents anywhere | settled (Lewis, 2026-09-23) |
| Pass-through unless the user saves: the user's own credentials go to the server; a user may save them on the proxy, per server | settled (Lewis, 2026-09-23); saving reverses pass-through for that user and server only |
| Sign-in: Active Directory over LDAPS, a simple bind as the user; the proxy host is not domain-joined | settled (Lewis, 2026-09-23) |
| Single sign-on: the proxy is a SAML 2.0 service provider for the site's identity provider, beside the password sign-in; the account is the one whose objectSid the assertion's SID attribute names | settled: the site's IT runs SAML (Lewis, 2026-10-08), which replaced the Kerberos plan (an SPN and keytab, accepted with `sspi`); see Single sign-on below |
| Local accounts for testing: an Argon2id hash in the database, created on the command line, signing in only with `allow_local_accounts = true`; the directory section becomes optional | settled (Lewis, 2026-09-24) |
| Saved credentials live in a proxy-side encrypted store, per user and per server | settled (Lewis, 2026-09-23); see below |
| Server lists are maintained by hand on the proxy, per user; IT revokes access by disabling the account | settled (Lewis, 2026-09-23) |
| A sign-in lasts 24 hours and survives a browser restart; opening a server with under 18 hours left asks for the password again. Both are defaults an administrator changes on the Settings tab | settled: shifts run 9 to 18 hours (Lewis, 2026-09-23 and 2026-09-29); configurable (Lewis, 2026-09-30) |
| Migration: saved credentials move with the database, by export and import in the admin pages | settled: about 3000 users and 4 administrators, so re-entry is not an option (Lewis, 2026-09-23) |
| The client sends a target id, never an address | settled by design. Cloudflare's `/rdp/<vnet>/<ip>/<port>` lets the browser name the destination, so the allowlist is all that stands between a crafted request and an unlisted host. An opaque id makes reaching an arbitrary host inexpressible rather than forbidden |
| Resolve by name, not by address | settled (Lewis, 2026-09-23) |
| Verify the target's certificate against an internal CA | per deployment: `tls.verify`, which has no default, and is coupled to the row above |
| A certificate the CA does not vouch for is shown, and an administrator trusts exactly it, by SHA-256, for that server alone; a different one later asks again | settled (Lewis, 2026-12-22: "I need you to allow web-access to import the certificate when connecting to a new system."). A pin, not a trust anchor: it vouches for one server, not for anything that certificate might sign |
| Session recording | outside the proxy: the proxy reads only the clipboard channel, so recording comes from the target or from a gateway that decodes all of RDP |
| Wake-on-LAN: a server with a MAC address is probed when it is opened and, when its port does not answer, sent the magic packet from the proxy, which waits for the port before the browser connects | settled (Lewis, 2026-11-13); see Wake-on-LAN below |
| Files crossing the clipboard channel are scanned on the proxy, inline and enforced, by the anti-malware product registered with Windows through AMSI (Trellix, Defender); only a clean verdict passes | settled (Lewis, 2026-09-30); see File scanning below |

### Resolving by name puts DNS in the trust chain

The target entry carries a host name and the proxy resolves it at connection time, not at startup, so a re-addressed host is picked up without a restart. DNS decides which machine a target id reaches. Name resolution answers where; certificate validation answers who, which is why the certificate row is the other half of this control.

- The name and the address it resolved to are logged together.
- A resolution failure fails the connection; there is no cached address to fall back to.
- A name resolving to several addresses is refused rather than picked from.

### What direct reach makes load-bearing

With no agents, nothing outside the proxy constrains which hosts it opens a socket to except network policy. So a user's assignments are a security control: default-deny, explicit and reviewable. `policy::resolve` and `policy::permitted` share one predicate, an assignment row, so the list a user sees and the connections they can open cannot disagree.

### Sign-in and sessions

- A password sign-in is an LDAPS simple bind as the user. With `netbios` set, a name with a domain in it (`CORP\jdoe`, `john.doe@example.com`) is bound exactly as typed and a bare name as `NETBIOS\name`. Without `netbios`, every name binds as `name@domain`: nothing would check the domain of a name bound as typed, so another domain's `jdoe` could sign in as this one's. An empty password is refused before the bind: LDAP treats it as an anonymous bind.
- The domain controllers' certificates are checked by webpki against `[directory] ca_bundle` alone when it is set. Without it, the operating system checks them through `rustls-platform-verifier`. On Windows that is the CryptoAPI chain engine: the machine's trusted roots, its Disallowed store, and revocation of the controller's certificate by OCSP or CRL. A revocation server that does not answer is waited on for up to 10 seconds and does not refuse the controller. On Linux it is webpki over the system's CA certificates, read at start; with none the proxy does not start. The check runs under `block_in_place`, so a wait holds that sign-in and not a runtime worker. An address in `urls` is matched against the certificate's IP addresses, a name against its DNS names.
- After the bind, LDAP WhoAmI names the account the password was checked for, and that account is the one signed in. With `netbios` set, an account in another domain is refused.
- Active Directory refuses the bind for a disabled, expired, locked or restricted account, or one whose password must change. The `data <code>` in its answer is read: codes it returns only for the right password (532, 773, 530, 531, 533, 701) are named to the user; a lockout (775) is returned whatever password was typed, so it is logged and reported as an ordinary refusal.
- Each client address (an IPv6 client by its /64) may try `failed_signins_per_address` wrong passwords in five minutes, default 30; after that its sign-ins are refused without a bind until the window passes. An attempt is counted before its bind and given back unless the answer was a wrong password or a lockout, so binds in flight at once cannot overrun the budget. A local account is counted by username instead, five in five minutes.
- A sign-in finds its row by username, then by SID, so an account renamed in the directory keeps its row, servers and saved credentials. The SID is bound at first sign-in; a different account arriving under a bound username is refused and flagged to administrators, so a reused username inherits nothing.
- The session is a random token in an `HttpOnly; SameSite=Strict` cookie, persistent for as long as the sign-in lasts. The length is read from the Settings tab at each sign-in or renewal; a sign-in already made keeps its expiry. The database keeps its SHA-256, so sessions survive a service restart and move with an export. `/api/me` reports the seconds left, counted on the proxy.
- With a service account configured, signed-in accounts are re-checked every `check_interval_secs`. An account that is disabled, expired, gone or re-created loses its sessions and its live RDP connections. A lookup that fails skips that account only; a pass that cannot run revokes nothing. The last pass's outcome is kept for the Migration tab, and the Activity log records when checks start failing and when they recover. The domain controller that last answered is tried first.
- A click mints a connect ticket: 60 seconds, single use, bound to the user and the server. The WebSocket must carry the session cookie of the same user and a same-origin `Origin`; the ticket travels in the RDCleanPath request and is checked with the cookie and the assignment at admission. The browser takes its ticket after the credentials dialog closes, immediately before connecting.
- A connection is registered at upgrade, before anything is read, and belongs to the sign-in it was opened under. Admission re-checks that sign-in, the ticket and the assignment. Revocation, sign-out, the sign-in expiring, the assignment or server being removed, or an import ends it at any stage, setting up or established. Each setup stage has a deadline.

### Single sign-on

`src/saml.rs` checks the protocol; `src/sso.rs` signs the account in through the same `finish_directory` and `start_session` as a password sign-in, so the SID binding, renames and the account re-checks apply unchanged.

| Step | Design |
|---|---|
| Start | `GET /api/saml/start` sends an unsigned AuthnRequest by the HTTP-Redirect binding. Service-provider-initiated only: a response must answer a request this proxy made |
| Flow cookie | `wa_saml`: the request ID, its expiry (`FLOW_SECS`, 300 seconds) and an HMAC under a key made at start, `SameSite=None; Secure; HttpOnly`, path `/api/saml`. Nothing is stored per started sign-in, so starts cannot fill a table. It ties the response to the browser that started it, which stops a login-CSRF that plants another person's assertion |
| Return | `POST /api/saml/acs`, HTTP-POST binding. Exempt from the Origin and data-instance checks a page's request carries: what stands in for them is a signed assertion answering the request the flow cookie names |
| Parsing | no DTD; depth `MAX_DEPTH` (64); at most `MAX_RESPONSE_BYTES` (256 KiB); at most `MAX_ATTRIBUTES` (64) attributes on an element and `MAX_NAMESPACES_IN_SCOPE` (64) namespace declarations in scope (uppsala finds a duplicate attribute and resolves a prefix by scanning those, so the limits keep each scan under 64 entries); namespace URIs of at most `MAX_NAMESPACE_URI_BYTES` (256) bytes; and at most the response's own length kept in decoded strings: uppsala copies a namespace URI written with a character reference onto every element and attribute in its scope, and a decoded value is never longer than its source, so only such copies can pass the limit. At most one node per `BYTES_PER_NODE` (6) bytes of the response, plus one, with uppsala's node arena reserved for that once and never grown, so the arena is 36 bytes per byte of response whatever its shape (uppsala's own sizing estimate and doubling would let it grow far past that); identity providers' fixtures write at most one node per 38 bytes (SimpleSAMLphp's). Comments and processing instructions are refused, since exclusive c14n drops a comment and it could change what is read without changing what is signed. Element text must be text alone. Each figure is held at its limit by a test that uses its constant, and `the_stated_figures_are_their_constants` holds each constant to the figure given here |
| Signature | `bergshamra-dsig` with trusted keys only, every signing certificate in the metadata in one key manager, so each signature is canonicalized and digested once and each certificate tried on it; an ID on two elements is refused. At most one signature on the Response and one on the Assertion, nowhere else; each must verify and have its one Reference resolve to the element that holds it, and the one in the Assertion is required. Before bergshamra reads a signature it must match one exact shape, element by element (`check_signature_shape` lists it): SignedInfo, SignatureValue and an optional KeyInfo; exclusive c14n, RSA-SHA256/384/512, SHA-256/384/512, transforms enveloped-signature then exclusive c14n, a `#id` reference; at most one `ec:InclusiveNamespaces` carrying only a `PrefixList` of at most `MAX_INCLUSIVE_PREFIXES` (8) distinct prefixes, each `#default` or an NCName of at most `MAX_PREFIX_BYTES` (64) bytes, under each exclusive c14n step (exclusive c14n takes every listed prefix at every element it renders, before any signature value is checked); KeyInfo holding at most a KeyName, an X509Data of X509Certificate, X509SubjectName, X509SKI and X509IssuerSerial (X509IssuerName then X509SerialNumber), as Google Workspace sends a subject name before the certificate, and an RSA KeyValue. None of KeyInfo supplies a key: with trusted keys only, bergshamra uses KeyName, X509Certificate and X509IssuerSerial to order the pinned keys it tries, and nothing else. Each element has only its listed attributes and children, with whitespace between them; anything else, a comment, a processing instruction or stray text is refused. No attribute with a namespace prefix is accepted: bergshamra reads an attribute by its local name in any namespace, so a prefixed `URI` or `Algorithm` would be the one it acted on. With that, no reference reads a file or a URL, no transform runs a stylesheet or an XPath, and each signature costs one canonicalization and digest of its element. The forms AD FS 2.0 to 4.0 and Entra ID write pass it, checked on their own signed documents in Microsoft's IdentityModel test data and on a Keycloak 26.2.5 response |
| Canonical bytes | one canonicalization per signature is not linear in the response's size by itself: exclusive c14n writes a namespace declaration again on every element that uses its prefix, so one declaration used by thousands of siblings is written thousands of times. Every canonical byte of a response, each signed element and each SignedInfo over all its signatures, comes out of one budget of `C14N_BYTES_PER_BYTE` (10) bytes per byte of the response plus `C14N_BASE_BYTES` (16 KiB), 2,637,824 bytes at `MAX_RESPONSE_BYTES`, derived rather than fitted: a response is canonicalized at most twice, and an element comes out at most as long as it went in plus its end tag and the declarations it uses, so SimpleSAMLphp's null value `<AttributeValue xsi:nil="true"/>`, 32 bytes, becomes 102, 6.4 per byte under two signatures. bergshamra stops at the node where it runs out and the response is refused, before anything more is hashed, and a reference whose transforms its streaming path does not take is refused while a budget is set. Measured: SimpleSAMLphp's fixture of 249 KB, both signed, xsi on the Assertion, 2,500 typed and 1,500 null values, uses 4.0 bytes per byte and signs in, a response of nothing but null values 6.2, and the other fixtures, the Keycloak capture included, at most 1.3, each asserted by the test that measures it |
| Checks | a response is checked on a blocking thread, `CHECKS_AT_ONCE` (2) at a time, with at most `CHECKS_WAITING` (16) more waiting; past that a response is answered 503 at once, so the bound holds whatever a check takes. The slowest of 20 checks took 12.3 to 14.6 ms (SimpleSAMLphp's fixture) and 22.8 to 23.75 ms (the c14n amplification form) over two runs of a release build on buildbox, 4 vCPU, on 2026-11-18 (`how_long_a_check_takes`, ignored unless asked for), so a full queue clears in about 190 ms. The permit belongs to the blocking thread, so an abandoned request holds it until its check ends. While a response is checked, `accept` holds at most `HEAP_PER_BYTE` (88) bytes per byte of it plus `HEAP_BASE_BYTES` (1 MiB) on the heap, 24,117,248 bytes at `MAX_RESPONSE_BYTES`, derived from uppsala's and bergshamra's sizes rather than fitted (the tests measure the densest form of each thing kept: nodes, attributes, ID attributes, declarations, decoded values, and a SignedInfo whose Id is quotes, which c14n writes `C14N_MAX_GROWTH` (6) times as long); the most measured is 56.3 per byte |
| Form | the POST's form is read before its check is queued and is at most `ACS_BODY_LIMIT` (1,082,380 bytes: the largest response's 349,528 base64 characters, a CRLF every 64, every character form-encoded as three, and 1 KiB for RelayState), or 413 before a byte is read when its Content-Length says more, within `ACS_BODY_DEADLINE` (67 seconds: that limit at `ACS_MIN_BYTES_PER_SEC`, 16 KiB a second, the slowest upload a sign-in is made over), or 408. It is read into one buffer reserved once, at the Content-Length or else the limit, and never grown (a body longer than its Content-Length is refused), and the SAMLResponse value is decoded where it lies, each escape no longer than what it came from; that buffer, cut to the value, moves to the check. So the read holds at most `acs_read_held`: the limit plus the one chunk being copied (the transport's: hyper's HTTP/1 read buffer, `server::CONNECTION_BUFFER_BYTES` and at most twice it, 128 KiB, on every connection), 1,098,764 bytes in 16 KiB chunks, which a test holds a plain form, one with an escape and one of escapes and spaces to; a waiting request holds the buffer once. Before a byte is read the buffer's room is taken from `App::bodies`, `bodies::BODIES_HELD_MAX_BYTES` (38,965,680) shared by every body read before its sender is known, and goes with the buffer to the check; a POST that finds it taken is answered 503 at once with the flow cookie kept |
| Deadline and stops | the whole POST runs under `ACS_DEADLINE` (110 seconds: the form's 67, a wait and a check under a second, and one directory lookup, connect across every domain controller, bind and search together within `directory::CALL_BUDGET`, 30, whatever `timeout_secs` and `urls` say), under `REQUEST_DEADLINE` (120), so the outer deadline never answers this route: nothing acs does once its own deadline passes waits, and a tokio timeout polls what it wraps before its own clock. A stop is transient or terminal, decided where it is made, and before anything is waited on after it: transient when nothing was spent and the same POST could pass again (the check queue or the spent table full, the sender over its budget, the form arriving past its deadline, `ACS_DEADLINE` passing before the response was spent), and the flow cookie is kept so the browser can send the form again; terminal otherwise (a refusal, a check that panics, since it would panic again, or anything after the response passed and was spent, `ACS_DEADLINE` included, which is recorded as timed out), and the cookie is cleared. The check asks, as it spends the response, whether the deadline has passed, so a response is never spent after its answer said to try again |
| Budget per address | each client address (an IPv6 client by its /64) may have `failed_signins_per_address` responses refused in `THROTTLE_WINDOW` (five minutes), the password sign-in's budget, `DEFAULT_FAILED_SIGNINS_PER_ADDRESS` (30) by default, and counted without a directory too. A response is counted before its check and given back unless it was refused, so checks in flight at once cannot overrun the budget. Past it, the address's responses are answered 429 unchecked and with no row, keeping the flow cookie, and the budget being spent is recorded once a window |
| Assertion | exactly one in the document, none encrypted. Issuer is the metadata's entityID; IssueInstant not past now plus skew; a bearer confirmation with Recipient the assertion consumer URL, InResponseTo the request, NotOnOrAfter in force and no NotBefore; Conditions in force, every AudienceRestriction naming this proxy, no condition but OneTimeUse and ProxyRestriction; an AuthnStatement whose SessionNotOnOrAfter has not passed; Status Success; Response Destination, when present, the assertion consumer URL |
| Replay | the request ID and the assertion ID are spent by the first response that passes, until they could no longer be accepted. A restart makes a new flow key, which ends sign-ins in progress, so the in-memory table is enough |
| Account | the SID attribute, exactly one value, looked up as objectSid with the service account; the directory must return that SID. A name is never matched: short names repeat across domains, and another domain's `jdoe` must not become this one's |
| Refusals | the user's page and the activity log, kept `audit_days` days, say why. A refusal's row goes to the activity log through a queue of `REFUSALS_WAITING` (1,024) rows drained by one writer under the gate, so a refusal is answered whatever holds the gate; a row is at most `REFUSAL_ROW_MAX_BYTES` (4,728) and cut to it as it is queued, so the queue at most `REFUSALS_HELD_MAX_BYTES` (4,841,472). The writer takes at most `REFUSAL_BYTES_PER_HOUR` (128 KiB) of rows an hour, each costing its text and `ROW_STORED_BYTES` (64); past it a refusal is answered and counted. The per-address budget keeps one sender from filling it: that takes 34 addresses in one window. A refusal that finds it full is answered all the same and counted, and the writer records the count as a row of its own, "N refusals not recorded between T1 and T2", and logs it as an error. Text from the response in a refusal (the Destination, the status codes and message, the SID value, the parser's and bergshamra's errors) and the name the activity log records go through `quoted`: in quotes, at most `QUOTED_CHARS` (100) characters, each kept only if it is printable ASCII other than the quote and the backslash, everything else written as `\u{..}`, then the length cut off, at most `QUOTED_MAX_BYTES` (1,034); a refusal holds at most 3 such quotes and one setting, each setting at most `config::SETTING_MAX_BYTES` (256) at load, `REFUSAL_MAX_BYTES` (3,614). A list of what passes rather than of what is escaped: the escaped list had let marks, zero-width characters, the byte-order mark, the soft hyphen and tag characters through |
| Answer | a page that moves on by itself: the session cookie is `SameSite=Strict`, set on the response to the identity provider's cross-site POST, and a redirect continuing that navigation would not carry it to the list. The page's script (`/saml-done.js`, as the CSP allows only `'self'`) navigates to `/`, a same-site navigation, with a link for a browser without scripts |

Refused in this version: identity-provider-initiated responses, EncryptedAssertion, single logout. AuthnRequests are unsigned, which ADFS and Entra ID accept by default. Renewal under single sign-on is a full-page round trip through `/api/saml/start`.

`patches/bergshamra-keys` is the published bergshamra-keys 0.12.0 crate (SHA-256 `50bbf43c1e886fd5db71da6e621059156f6d9e84708af38044b9e3f7acca3d09`, upstream commit `9fcc0c1e1cc0145fb0b8cf417aaa694a635f212c`) with its Ed25519 and X25519 requirements moved to stable 3.0. Its Rust implementation is unchanged. The patch removes the last dependency on curve25519-dalek 4.1.3; the proxy resolves curve25519-dalek 5.1.0, patched for RUSTSEC-2026-0620. It uses the root lockfile, and the original vendored release and its checksums remain unchanged. Remove the patch once the published producer uses the same stable dependencies. The XML signature policy, pinned RSA certificates and SAML acceptance rules stay unchanged.

The signature crates are `bergshamra-dsig` and `bergshamra-keys` =0.12.0 over `uppsala` =0.12.1: rsa 0.10 and the 0.14 elliptic-curve line (`ecdsa` 0.17, `crypto-bigint` 0.7), so RUSTSEC-2023-0071 (RSA timing) and RUSTSEC-2026-0387 (crypto-bigint 0.5 timing) are not in the build and `deny.toml` ignores no advisory. The signing certificate of each signing `X509Data` in the metadata is its first `X509Certificate`; any after it are its chain and are neither checked nor pinned. It must hold an RSA key of `MIN_RSA_BITS` (2048) to `MAX_RSA_BITS` (8192) bits, or the proxy refuses to start and says why: kryptering verifies with no RSA key under 2048 bits, and rsa 0.10 reads none over 8192, so any other key would load and then fail every sign-in.

`bergshamra-keys` =0.12.0 takes `tsp-ltv` 0.6.1, which keeps time with chrono, unmaintained (RUSTSEC-2026-0543) with no patched release. `patches/tsp-ltv` is tsp-ltv 0.6.1 with chrono replaced by jiff 1.0, applied by `[patch.crates-io]` in `Cargo.toml`; its source is the forge repository `heidrickla/tsp-ltv`, commit `2e4e48f`, whose parent is the published 0.6.1 crate. It is the change first made to 0.5.0 (`e752a4f`), whose time parsing, freshness checks and messages were checked equal to the published crate's on the same inputs; 0.6.1 changed none of the files it touches, and the time text it prints is pinned to chrono 0.4.45's. bergshamra reads none of tsp-ltv's time types. The patch goes once a bergshamra release takes a tsp-ltv without chrono.

`patches/uppsala` is uppsala 0.12.1, applied by `[patch.crates-io]`: the published crate in one commit, then two parser options, `with_max_attributes` and `with_max_namespace_bindings`, unlimited unless set. uppsala checks each attribute against the element's earlier ones and resolves each prefixed name against the declarations in scope by linear scans, so one start tag of many attributes, or many declarations followed by many prefixed names, cost the square of the input; with the options a scan never passes the limit. The SAML parser sets them to `MAX_ATTRIBUTES` and `MAX_NAMESPACES_IN_SCOPE`, 64 each. Two more options bound what the document keeps: `with_max_namespace_uri_bytes` refuses a declaration whose decoded URI is longer, and `with_max_retained_bytes` refuses a document once its owned strings (decoded text, values and names, and the copies of a URI written with a reference) pass the limit, checked by `Parser::parse` after each token. The SAML parser sets `MAX_NAMESPACE_URI_BYTES` (256) and the input's length. `with_max_nodes` refuses a document past that many nodes and, when set, reserves the node arena once for exactly that many (and two more), so it never grows; uppsala otherwise sizes it from the input's length, one node per 40 bytes below 256 KiB and per 14 from it, and doubles. `uppsala::dom::NODE_BYTES` is a node's size, 216 bytes on a 64-bit target (`the_heap_bound_was_derived_for_this_uppsala` holds it), and `Document::node_capacity` the arena's room. The SAML parser sets one node per `BYTES_PER_NODE` (6) bytes. Nothing was sent upstream.

`patches/bergshamra-c14n` and `patches/bergshamra-dsig` are bergshamra 0.12.0, applied the same way: the published crates in one commit, then an output budget. `C14nBudget` counts canonical bytes; `Bounded` passes bytes to a sink while the budget lasts and drops the rest; a sink says it is exhausted, and inclusive and exclusive c14n check that before each node and return an error, so no further node is rendered. `DsigContext::c14n_budget`, `None` unless set, sends every canonicalization of a verification, the SignedInfo and each reference, through one budget, and refuses a reference that would take the generic transform pipeline. Nothing was sent upstream.

### Imports and freezes

Requests hold a shared gate; an import and a freezing export hold it exclusively. An import waits for requests in flight, swaps the database and its key together, and ends every connection, since their identities came from the database it replaced. A freezing export freezes and snapshots with no request in flight, so nothing acknowledged is missing from it.

| Rule | Why |
|---|---|
| Slow work runs outside the gate: sign-in's password hash or directory bind, the directory checks behind Add User and the service-account password, the periodic account check | a slow directory never holds up an import, or every request queued behind it |
| Work that left the gate re-reads the database generation when it returns, and discards its result if an import replaced the database meanwhile | a result is only applied to the database it was computed from |
| Routes that take the gate themselves re-check the caller's session and administrator status once they hold it | authorization comes from the database as it is when the work runs |
| Import and export run in a task of their own that the request awaits. A request that ends before the task has the gate abandons it; once the task has the gate, it runs to the end | the gate is never released partway through a swap |
| An export verifies the passphrase against the recovery wrap inside its own snapshot | the archive always opens with the passphrase it was made under |
| Exports run one at a time. One that fails, or whose archive is not delivered, lifts only a freeze it set, and only in the database it set it in | a failed export cannot undo another export's freeze |
| A connection records the database generation it was admitted under. Its opening and its end are recorded only in that database | identities from a replaced database never land on another user's history |
| User, server and group ids are never reused (`AUTOINCREMENT`, schemas 4 and 5) | an id kept anywhere, in a session, a live connection or an admin page, names that row or nothing |
| Every response from a handler carries `X-Data-Instance`, a value an import changes; the refusals before one (cross-origin, too large, too slow) do not. A change must carry the instance the page loaded from, except sign-out, sign-in, Add User and the directory password, which name no row by id, and the routes under `/api/admin/migration/` (recovery passphrase, unlock, reset, export, unfreeze, import), which act on the database as a whole. A page that sees another instance reloads | an import brings back the ids its archive had, so a page loaded before it cannot act on rows that took them since |
| An account is bound to the directory SID of its first sign-in, and the binding is written only if the row is unbound or bound to that SID | two first sign-ins from different directory accounts cannot share one row |
| Each user and server row carries a random incarnation set on insert. A sign-in records its login and creates its session only on the row it authenticated, by id and incarnation; a connection's end is written only if its user and server rows still carry the incarnations seen at admission | a row that ever arrived on an old id would still be told apart |
| The serving process reads its configuration once, locks `serving.lock` in that data directory before it builds its runtime or opens the database, and releases it after the runtime has shut down and its blocking work has finished. A second serving process on the same data directory is refused; command-line tools do not take the lock | one database has one server, the directory locked is the directory served, and no second process settles state the first is still using |
| A freeze an export set travels with its archive: an archive dropped before the response takes it lifts the freeze, and the next export waits until it has | a cancelled export leaves no freeze, whichever step it was cancelled at, and cannot take a later export's freeze with it |
| A freeze an export set is marked pending in the database until the archive is handed over; a pending freeze found when the service starts is lifted. Command-line tools leave it alone | a stop, crash or power loss mid-export does not leave the proxy frozen, and a tool run during an export cannot lift its freeze |
| An import swaps the file only when no other process has the database open (no write-ahead log left once its own connection closes) | another process's log would otherwise be replayed onto the new file |

### Storage

SQLite in WAL mode, one connection behind a mutex for requests. A reader and the writer do not block each other, so an export's snapshot (`VACUUM INTO`, on a connection of its own) or a command-line export in another process runs while sign-ins and edits go on. The write-ahead log and shared-memory files sit beside the database while it is open; a clean stop removes them.

| What | Kept |
|---|---|
| Activity log | `audit_days` (400 by default, at most `AUDIT_DAYS_MAX`, 1,830), pruned hourly, 1000 rows per batch |
| Service log | one file per UTC day, the newest 30, each at most `LOG_DAY_MAX_BYTES` (32 MiB) and two notes of the lines left out past it |
| Import backups | the newest 5 |
| Schema backup | one per upgrade that changes the schema |
| Settings | one JSON value in `meta`, written whole; a stored value that fails the checks reads as the defaults. The file-size limit is kept by the page, and by the proxy for the files it scans: its purpose is sparing the network |
| Uploaded imports awaiting confirmation | at most 2, each for 30 minutes |
| Sign-in sessions | until they expire, purged every 30 seconds |

### Connections

[bounds.md](bounds.md) lists every piece of state, file and config value with what bounds it, against an unauthenticated sender on the open internet.

The listener closes connections beyond `max_connections` on accept, and a TLS handshake not finished within 10 seconds. A WebSocket keeps its connection's place under the limit for the connection's whole life, its established RDP session included, since the browser leg's kernel queue is the slot's to bound. A request head must arrive whole within `HEAD_DEADLINE` (10 seconds) and fit hyper's buffer, `CONNECTION_BUFFER_BYTES` (64 KiB, refused 431 past twice it); hyper starts that timer when it begins reading a head. For the first head that is at accept over HTTP and at the end of the TLS handshake over HTTPS, so within 20 seconds of accept there; on a kept-alive connection it is as soon as the previous response is written, so it is also the longest a connection waits idle between requests. A request completes within 2 minutes; exports, import uploads and import confirmations get 30 minutes. Both legs of a relay use TCP keepalive (60 seconds idle, then every 10) and no-delay; each write to the target is flushed.

Each accepted connection has a monitor, `monitor::Monitor`, a task of its own apart from the task serving the connection. It shares the connection's slot and owns a duplicate of its socket handle and its lease, and every `MONITOR_STEP` (250 ms), on a fixed clock that requests moving the lease do not put off, for the connection's whole life, it reads the kernel's figures for the socket: what is queued for the client, sent or not (`SIOCOUTQ` on Linux; on Windows what the proxy wrote less what was acknowledged), and what the client acknowledged, exactly (`tcpi_bytes_acked` from `TCP_INFO` on Linux; on Windows ThruBytesAcked from the connection's RFC 4898 extended statistics, whose collection the accept loop enables before the first byte is written, read only while collection is on). A connection whose count cannot be enabled is closed unserved, and one whose figures cannot be read is aborted, so no floor runs on another figure. Windows lets the service's account, `NT AUTHORITY\LocalService`, and an elevated process enable the statistics; at start the proxy enables them on a loopback connection to itself, writes 100,000 bytes and must read exactly that back within one five-second deadline including setup and transfer; synchronous setup and figure reads run on a blocking worker under that deadline. Either loopback endpoint can fail the check immediately. The relay's leg to the RDP server enables its count when it connects, and a refusal ends the session. The floor rate is `WRITE_FLOOR_BYTES` (16 KiB) per `WRITE_WINDOW` (10 seconds). A client is cut within one monitor step of falling 16 KiB behind the floor rate, counted over the time its bytes are queued, with at most 128 KiB acknowledged ahead carried. Every readable sample credits newly acknowledged bytes once, including a draining sample; only time after a queued sample incurs floor debt. An empty queue forgives any deficit and preserves positive credit so an acknowledgement burst can cover a later gap. The monitor counts in bytes times nanoseconds using 128-bit integers. When it cuts the connection, it sets SO_LINGER to zero and ends the tasks holding the stream. Linux disconnects the socket to send the reset and free the queue. Windows sends the reset when the last handle closes. If no further writes add to Q, then from when Q bytes begin to queue, the drain-or-cut budget is (Q + 128 KiB + 16 KiB) / the floor rate plus two sampling intervals (500 ms), 250.5 s on Linux and 260.5 s on Windows for a full queue, subject to the anonymous lease. Once every holder has let the stream go, by returning, an error, a panic or that abort, the monitor drains the queue under the same count, sends the FIN once the client's receive window is open, and closes when the FIN is acknowledged within a window, or aborts. The monitor releases its share of the slot when it closes its handle. Letting go triggers an immediate sample. Once the serving task has let go, the final data ACK reaches the proxy and the receive window is open, the next sample sends the FIN and the first sample after its acknowledgement closes the accepted socket. On the sampling clock that is at most two 250 ms intervals plus one FIN round trip, with the final data ACK's one-way travel included when measuring from the client. For short, fully read connections with negligible RTT and service time, budget about 0.50 s per slot, or 2,048 per second at the default 1,024 slots and 8,192 at 4,096.

In the path, `pace::Paced` sits on the accepted TCP stream below TLS and hyper, so every route's response, the TLS close_notify and an upgraded WebSocket's relay pass through it. It counts what the kernel accepted and leaves the close to the monitor. A close has `TEARDOWN_DEADLINE` (10 seconds) from its start whatever the client does; above TLS the same type, keeping only that deadline, holds the close_notify to it, and a close cut there is aborted by the monitor. The relay's connection to the RDP server has no monitor; `Paced` holds its writes to the floor itself, asking the server to acknowledge 16 KiB in every window in which a write waits on a full socket, and closes it with a reset when the server falls under it.

A connection is aborted `ANONYMOUS_LEASE` (150 seconds: a handshake, a head, one request's deadline and one write window) after it was accepted, however it is progressing and whatever it still has to send, unless a request on it carries a session `CurrentUser` accepts; an anonymous answer not delivered by then is cut, and the client asks again or signs in first. The lease follows the latest request: one with a live sign-in lifts it, and the next one without starts it again from that request. While it is lifted, a long download such as an export, or a WebSocket, is held only by the write floor, the head deadline between requests and each request's own deadline, and an established relay by the floor, keepalive and its sign-in.

The socket module reserves one place before opening each application-owned socket handle, including duplicates, and returns it after the handle closes. It counts up to three places per connection slot, two per wake flight and three fixed places per process. A full budget refuses another handle immediately and names the budget and its size. Fixed sockets require owner tokens from the serving, startup, directory or console module. Only the socket module opens sockets. `clippy.toml` refuses standard library, Tokio and socket2 constructors elsewhere outside tests.

The proxy sets and reads back a send buffer of at most `SOCKET_SEND_BUFFER_BYTES` (256 KiB) on each socket before application use. Linux doubles the requested value and may cap it at the host limit. Windows must report the exact value. A connection slot covers the accepted socket, its monitor duplicate and one RDP or LDAPS leg. The kernel send-queue budget is 512 KiB per slot on Linux and 544 KiB on Windows. On Linux the raw transport uses the kernel queue count to keep payload at or below 256 KiB. Windows' figure includes one `WRITE_CHUNK_BYTES` (16 KiB) write per socket. The raw transport applies this limit to scalar and vectored writes, including TLS handshakes. Each handle keeps its slot admitted until it closes. The directory driver is owned by its caller. Outbound RDP and directory sockets close with a reset to release their send queues.

At most 32 detached Wake-on-LAN flights hold pool permits through closure of their UDP sockets and TCP probes. New distinct wakes receive a busy response when the pool is full, while existing flights remain joinable. The fixed 64 covers three application sockets per process plus the database, journal, logs and runtime. The three are the startup listener and pair, or the serving listener, one pre-admission accepted socket and one account check. On Linux the proxy raises its soft descriptor limit to the hard limit and refuses to start, naming `max_connections`, if the limit is below `4 x max_connections + 64 + 2 x 32` (4,224 at the default). The total includes one spare descriptor per slot. [Resource bounds](bounds.md) describes operating-system networking separately.

Windows platform certificate verification for LDAPS runs on blocking threads, with at most four jobs at once. A controller attempt includes the wait for verification in its deadline. If the deadline expires, the socket closes and the blocking job retains its place until it finishes. The next controller gets its own share of the time left.

Bodies read before their sender is known (the routes that do not take the gate themselves, the password sign-in, at most `LOGIN_BODY_LIMIT`, 8 KiB, and the identity provider's POST) take their room from one budget, `BODIES_HELD_MAX_BYTES` (38,965,680), before a byte is read, at the Content-Length or else the route's limit, and keep it until the response; a request that finds it taken is answered 503 at once. A password sign-in or account lookup with the directory takes at most `CALL_BUDGET` (30 seconds), connect across every domain controller, bind and search together. A connection over the limit, and an accept that fails, are logged once a minute with a count, and a failed accept pauses the loop `ACCEPT_ERROR_PAUSE` (100 ms).

At most four password hashes run at once (64 MiB each). A local account that fails five sign-ins within five minutes is refused without its password being checked until the oldest failure is five minutes old. Sessions are purged and orphaned connections closed every 30 seconds, independently of the directory check.

The HTTPS certificate is served through a resolver whose key pair is replaced when the certificate or key file changes (checked every minute). A pair that does not load is refused and the previous one kept.

When the target cannot be reached, the proxy answers the RDCleanPath request with the Windows socket error (`WSAECONNREFUSED`, `WSAETIMEDOUT`, `WSAHOST_NOT_FOUND` and so on); when the target's certificate is refused, with the TLS alert (48 unknown CA, 45 expired, 44 revoked, 42 otherwise). The page names both, so an unreachable server does not read as a wrong password.

### Wake-on-LAN

| Rule | Why |
|---|---|
| `POST /api/me/servers/{id}/wake` is authorized exactly as `/api/connect`: the session, a same-origin `Origin`, the data instance and the assignment, with the same answer for a server that is not the user's as for one that does not exist | waking reaches a host on the user's behalf, so it is the same control as connecting |
| The route takes the gate itself: its checks run under a shared hold, and the wait of up to 90 s runs without it | a request holding the gate that long would hold up an import, and every request queued behind it |
| One wake per server at a time; a request for a server being woken waits for that wake's answer. The wake runs in a task of its own | a second click, or a second user, sends no second burst, and a request that goes away ends nothing for the others |
| The probe resolves the host by the one-address rule of a connection | the machine probed is the machine connected to |
| The packet goes to the wake address an administrator set, else 255.255.255.255, port 9, with `SO_BROADCAST` | the magic packet is a layer-2 broadcast; the proxy needs an interface in the target's subnet or a router forwarding directed broadcasts to it |
| A user's server list says only whether a server is woken | the MAC address and wake address stay on the admin pages |
| The Activity entry is written only in the database the wake was asked of | as for any work that left the gate |

### Where saved credentials live

| | Where | Scope |
|---|---|---|
| Browser `localStorage` | the browser profile | per browser |
| Browser credential manager | the Credential Management API | per browser; requires a secure origin |
| Proxy-side encrypted store (chosen) | the proxy's database, the Guacamole model | per user and per server, any machine |

The proxy store is what makes a multi-user gateway possible: credentials follow the user, not the browser, and there is one place to audit and revoke them. Storage is per user and per server, so the proxy log and the Windows event log still name the same person.

The RDP client performs NLA in the browser, so a saved password goes to its owner's browser for the connection it was requested for, and is saved only after the server has accepted it. A saved credential that the server refuses is asked for again; one that fails for another reason (the server unreachable) is not.

| Layer | What |
|---|---|
| Record | AES-256-GCM, fresh nonce per write, associated data binding the record to the user's SID and the server id |
| Master key | 256 random bits, one per database |
| Local wrap | DPAPI, machine scope, so the service starts unattended |
| Recovery wrap | Argon2id (64 MiB, 3 passes) of an administrator's passphrase, so the key can move to a new host |

A key derived from the user's own sign-in was the stronger candidate in the abstract and was not chosen: single sign-on supplies no password to derive from, and a key that only a signed-in user can open could not move with an export. A key in the config file was rejected.

A database whose local wrap does not open on the host it finds itself on starts locked; the recovery passphrase unlocks it and re-wraps the key for that host. A lost passphrase is replaced from the host that holds the key (`set-secret recovery --replace`). With neither, the credential store is reset: a new key, every saved credential and the service account's password deleted, users, servers and assignments kept.

### Migration

An export is a zip holding `manifest.json` (format, schema, source host, time, counts, SHA-256 of the data) and `data.db.enc`, a `VACUUM INTO` snapshot encrypted under the recovery passphrase. The export refuses a passphrase that does not open the database's recovery wrap, so an export can always be imported by whoever holds that passphrase. An export opens only with the passphrase set when it was made; changing the passphrase does not re-key earlier exports.

Import checks the manifest and checksum, decrypts, opens the result (migrating an older schema forward, refusing a newer one), runs SQLite's integrity check, re-wraps the master key for this host, backs up the current database, and swaps the file in while running. A host holding data needs its own name typed to confirm.

"Export and freeze" leaves the old host signing users in and carrying sessions while refusing saved credentials and admin edits, so none of those made after the export is lost at cutover. Sign-ins and activity on the old host after the export stay in its database.

### What pass-through makes true, for credentials that are not saved

- The proxy holds nothing for them.
- The Windows event log names the actual person, so the proxy's log and the target's log correlate.
- CredSSP works from a browser-hosted client: Cloudflare's implementation is pass-through and states that it manages no credentials on the Windows server.

## The capability note

### File scanning

Store and forward: a file reaches the other side only after the scanner has called every file in the offer clean. Clipboard text and other formats pass unscanned.

| Step | How |
|---|---|
| Framing | both directions after RDCleanPath: CredSSP DER messages, the early authorization result a HYBRID_EX server sends, then TPKT and fast-path units by `ironrdp_pdu::find_size`, at most 1 MiB each. Only SSL, HYBRID and HYBRID_EX security are relayed |
| The clipboard channel | the Connect Initial's channel names in order, matched to the Connect Response's channel ids. The channel's compression options are cleared in the Connect Initial, a compressed chunk is refused, and chunks are joined into whole PDUs (64 MiB at most) |
| Locking | `CAN_LOCK_CLIPDATA` is removed from both capability PDUs, so file contents are always read from the current clipboard |
| Interception | a Format List offering `FileGroupDescriptorW` is answered by the proxy. It fetches the descriptors and every byte of every file, 1 MiB per range request, under stream ids of its own from `0x5741_0000` |
| Refused before any byte moves | a folder, a file without a size, a file over the Settings limit, or an offer larger than what `max_staged_mb` has left across every session |
| Scan | each file on a blocking thread under `timeout_secs`. AMSI results 0 and 1 are clean, 0x8000 and above and the administrator-block range 0x4000 to 0x4FFF are detected, and anything else, or a failed call, is no verdict. The command scanner's exit codes are listed in the config; any other code is no verdict |
| Passed | the sender's own Format List units go to the receiver, and its requests are answered from the proxy's copy |
| Refused | the receiver is sent an empty Format List, so a clipboard it held from before is cleared |
| Answer time | an offer is refused when the sender leaves a request unanswered for 30 seconds, or a file has no verdict in `timeout_secs` |

Files are held in memory. The AMSI scanner reads them there; the command scanner reads a copy written under a random name in `<data_dir>\scan-staging`, deleted after the scan and emptied at start.

The scanner is shown the EICAR test file and a harmless file at start and every `check_every_mins` (60). Offers are refused while the last check failed or is older than two checks and ten minutes. The EICAR string is kept reversed in the source and assembled at run time, so no file of the proxy's matches a signature. Each check is one detection in the anti-malware product's own log.

The user's page polls `/api/me/notices` every two seconds during a session and shows what the scan decided. Every file passed or refused is an Activity entry (`file.upload`, `file.download`); the scanner's standing changing is `scan.failing` and `scan.restored`.

Every limitation of the Cloudflare implementation is a choice made for a multi-tenant edge. On an internal network none of those reasons apply, so audio, drive redirection and a full clipboard are all available from the same upstream crates.

## Other connection types

Roadmap; RDP comes first (Lewis, 2026-09-23).

The relay reads nothing outside RDP's clipboard channel, so any protocol with a browser-side client fits. Proxy changes shared by VNC, SSH and Telnet:

- A server gains a protocol; the port defaults by protocol (3389, 5900, 22, 23).
- A raw-forward mode: authenticate, resolve, connect, pipe. The RDP path minus the RDCleanPath step.
- The mode must match the server's protocol. Protocol and port come from the proxy's data, never the request, so the target-id rule carries over unchanged.
- Each client bundle passes the same CSP test as the RDP page.

| Protocol | Browser client | Licence |
|---|---|---|
| VNC | noVNC; needs only a WebSocket-to-TCP relay | MPL-2.0 (mainly) |
| SSH | `golang.org/x/crypto/ssh` compiled to WASM, on xterm.js; `c2FmZQ/sshterm` and `hullarb/ssheasy` (adds SFTP) use this shape | BSD-3 / MIT |
| Telnet | xterm.js plus option negotiation, written here | MIT |
| HTTP(S) | the browser itself; needs a reverse proxy that parses HTTP, a new component rather than a relay mode | n/a |

- SSH host keys belong in the server entry, checked in the browser: SSH's form of the certificate row in Decisions.
- Credentials pass through for all of them.

### Linux desktops

Ubuntu's GNOME desktop ships an RDP server, GNOME Remote Desktop. Nothing is installed on the target, so direct reach holds.

| Ubuntu | GNOME | Built-in RDP |
|---|---|---|
| 22.04 | 42 | Desktop Sharing: mirrors the console session |
| 24.04 | 46 | Desktop Sharing, and Remote Login: login screen, own session |
| 26.04 | 50 | as 24.04 |

- GNOME Remote Desktop requires the graphics pipeline (EGFX) from GNOME 44; GNOME 47 removed the older path (gnome-remote-desktop MR !274). The client side is EGFX in `ironrdp-web` (IronRDP #2394, from IronRDP a8da54ba): every session offers the graphics pipeline with the capability sets that leave H.264 out, and decodes what comes back in the wasm. GNOME uses RemoteFX Progressive for a client without H.264, which the client decodes. Windows servers take the same pipeline. H.264 through WebCodecs (IronRDP #2551, the `gfx_h264` extension) is not turned on.
- Remote Login takes two credentials: one shared RDP credential per machine (`grdctl --system rdp set-credentials`), then the user's own login at the GNOME login screen. The shared one is a per-connection credential, the case the proxy-side store is for.
- xrdp is the alternative: an installed package, but a listening service rather than an agent. It logs in real Linux accounts through PAM, so pass-through holds. It needs an X11 desktop, which GNOME no longer provides from Ubuntu 26.04, so there it pairs with one such as Xfce.

### Kerberos for RDP

`ironrdp-web` accepts a `kdc_proxy_url` through `extension()`; the proxy would add a KDC proxy endpoint. Needed where the domain restricts NTLM.
