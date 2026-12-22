# Development

Fixes and features are welcome as pull requests. Open an issue first for anything that changes behaviour.

## Try it from a clone

On one machine, with a local account and no directory (Rust 1.98.1, the version CI builds with; the dependency tree is vendored, so the build needs no network):

    cat > config.toml <<'EOF'
    listen = "127.0.0.1:8443"
    allow_local_accounts = true
    allow_plain_http = true

    [tls]
    verify = "insecure"
    EOF
    cargo run --release -- local-account config.toml devtest --admin
    cargo run --release -- config.toml

The first command asks for the account's password twice. Browse to `http://127.0.0.1:8443/`: the sign-in page appears, and signing in as `devtest` opens the server list, with `/admin` for the administrator pages. `verify = "insecure"` accepts any RDP server certificate and is for trying it out. If the second command stops with "address already in use", change the port in `listen`.

## Build

    cargo check --all-targets
    cargo test
    cargo run -- config.toml

The dependency tree is vendored, so this builds with no network at all. `.cargo/config.toml` points Cargo at `vendor/`; `Cargo.lock` is committed, because vendoring without a lockfile pins nothing.

When refreshing a library under `patches/`, leave out its standalone `Cargo.lock`. The proxy resolves those libraries through the root lock. The browser build applies `patches/ironrdp.patch` to the pinned IronRDP workspace and records the packages it builds in `client-graph/Cargo.lock`. Run `cargo test --locked --test patched_crates` to check the patch inputs and locks.

Two settings keep the vendored tree intact:

| Setting | Without it |
|---|---|
| `!vendor/**` in `.gitignore` | the `*.pem` and `*.key` rules drop vendored files, and Cargo's per-file checksums fail on a fresh clone |
| `vendor/** -text` in `.gitattributes` | `eol=lf` rewrites upstream CRLF files, changing the bytes `.cargo-checksum.json` covers |

After changing dependencies: `cargo vendor`, then `cargo build --offline` and `cargo test --offline` from a fresh clone with the crate cache emptied, and `scripts/notices.sh` to rewrite `web/notices.html`.

## Gates

| Gate | Command |
|---|---|
| format | `cargo fmt --check` |
| lint | `cargo clippy --offline --locked --workspace --all-targets -- -D warnings`; for the Linux cfg from Windows, `cargo-zigbuild clippy --offline --target x86_64-unknown-linux-musl --all-targets -- -D warnings` |
| test | `cargo nextest run --offline --locked --workspace` |
| sign-in modules in one process | `cargo test --offline --locked -- sso:: saml:: refusals:: auth::` |
| permit owners | `bash tests/permit_guards.sh` |
| socket boundary | `cargo test --offline --locked -j 2 --test socket_boundary` |
| page scripts | `bash tests/js/run.sh` |
| dependencies | `cargo deny check` (advisories, licenses, bans, sources; `deny.toml`) |
| patched dependencies | `cargo run --offline --locked -p deny-patched -- --config deny.toml -- --offline --locked`, and `cargo run --offline --locked -p deny-patched -- --metadata deny-client-graph.json --foreign-workspace --config deny-client.toml` for the client |
| mutation | `cargo mutants --in-diff <diff>` for the lines a change touches |

The end-to-end tests (a Samba domain controller and an xrdp server in containers, driven by headless Chromium) are in `tests/e2e/README.md`.

CI runs on every push. The forge's job (`.gitea/workflows/ci.yml`) runs every gate above except mutation. GitHub (`.github/workflows/ci.yml`) runs the same gates on Linux except the sign-in modules in one process, and lint, test, permit owners and socket boundary on Windows. The Windows job also runs the certificate-store test (`without_a_bundle_a_chain_windows_distrusts_is_refused`, ignored elsewhere): it adds a test root to LocalMachine\Root and its intermediate to LocalMachine\Disallowed, so it runs only on a disposable machine with `WEB_ACCESS_STORE_TEST=1`.

## Building the Windows installer

WiX v5 specifically. v6 and v7 require accepting the Open Source Maintenance Fee EULA, which is a licensing decision with a fee attached for commercial use. v5 is the last version without that gate and uses the same schema. The Firewall and Util extensions must be version-pinned to match the toolset. `installer/build.ps1` builds the MSI.

## Conventions

- No credential, host address or site detail belongs in this repository. It is a general tool and the network it might be deployed into is not described here.
- Upstream is `Devolutions/IronRDP`, MIT OR Apache-2.0. Reuse the crates. Do not vendor a fork without writing down why, in `docs/architecture.md`.
- Commit subjects follow Conventional Commits: `type(scope): description`, imperative and lowercase, for example `fix(auth): refuse an expired ticket`.
- LF line endings only.
- Docs describe design, build and use.
