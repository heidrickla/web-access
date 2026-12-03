# Decisions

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

Further protocols and desktops, RDP first. The RDP relay's design is in `architecture.md`.

| Addition | What it takes |
|---|---|
| Linux desktops | H.264 through WebCodecs, beside the graphics pipeline (EGFX) and RemoteFX Progressive decoding the client has; xrdp is the alternative |
| SSH | a raw-forward proxy mode; Go's SSH client compiled to WASM, on xterm.js |
| VNC | the same raw-forward mode; noVNC |
| Telnet | the same raw-forward mode; xterm.js plus option negotiation |
| Kerberos for RDP | a KDC proxy endpoint; `ironrdp-web` already takes the URL |
| HTTP(S) web interfaces | a reverse proxy: a new component, not a relay mode |
