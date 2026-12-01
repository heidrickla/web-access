#!/usr/bin/env bash
# Rebuilds the browser client (web/ironrdp_web.js, web/ironrdp_web_bg.wasm) from IronRDP at the
# pinned commit with patches/ironrdp.patch applied (README.md), checks its wasm32 dependency graph
# against deny-client.toml, keeps that graph as deny-client-graph.json with a digest of the inputs
# it was resolved from and as client-graph/Cargo.lock for the security watch, and writes its licence
# page (web/notices-client.html). Linux, with rustup, wasm-pack 0.13.1, cargo-deny 0.20.2 and
# cargo-about 0.9.2 on the PATH. The build is
# reproducible: the same inputs give the digests recorded in README.md, which a test checks against
# the committed files.
set -euo pipefail
IRONRDP_COMMIT=9b151c4c2e47c6014e1e8e55909d4180aa8bdb99
# The crates of patches/ the client is built with, in place of IronRDP's crates.io releases.
CLIENT_PATCHES="picky sspi winscard"
export RUSTUP_TOOLCHAIN=1.98.1

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# What the client's graph is resolved from: the IronRDP commit, the patch and the patched crates.
# deny-client-graph.json records it; tests/patched_crates.rs recomputes it and fails on a graph
# resolved from other inputs than the committed ones.
inputs=$(cd "$repo" && {
    printf 'IRONRDP_COMMIT=%s\n' "$IRONRDP_COMMIT"
    # shellcheck disable=SC2086
    find patches/ironrdp.patch $(printf 'patches/%s ' $CLIENT_PATCHES) -type f -print0 \
        | LC_ALL=C sort -z | xargs -0 sha256sum
} | sha256sum | cut -d' ' -f1)

git clone -q https://github.com/Devolutions/IronRDP "$work/ironrdp"
git -C "$work/ironrdp" checkout -q "$IRONRDP_COMMIT"
# The patch points IronRDP's [patch.crates-io] at picky, sspi and winscard on rsa 0.10.0, copied in
# from patches/ so the build records their paths relative to the workspace, as it does its own
# crates. It carries the lock change, so every cargo step below runs --locked on a known graph.
mkdir "$work/ironrdp/patches"
for krate in $CLIENT_PATCHES; do
    cp -r "$repo/patches/$krate" "$work/ironrdp/patches/"
done
git -C "$work/ironrdp" apply "$repo/patches/ironrdp.patch"
cd "$work/ironrdp/crates/ironrdp-web"

rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --target wasm32-unknown-unknown
cargo deny --locked --manifest-path Cargo.toml --config "$repo/deny-client.toml" check
# cargo deny checks advisories against crates.io packages only, so the patched picky, sspi and
# winscard, and IronRDP's own crates, are checked again as their crates.io releases
# (tools/deny-patched). It reads the wasm32 graph kept as deny-client-graph.json, with machine paths
# replaced and the inputs' digest added, which CI checks on every push.
cargo metadata --locked --format-version 1 --filter-platform wasm32-unknown-unknown \
    | sed -e "s|$work/ironrdp|/ironrdp|g" -e "s|${CARGO_HOME:-$HOME/.cargo}|/cargo|g" \
        -e "1s|^{|{\"deny_patched_inputs\":\"$inputs\",|" > "$repo/deny-client-graph.json"
(cd "$repo" && cargo run -q --offline --locked -p deny-patched -- --metadata deny-client-graph.json --foreign-workspace --config deny-client.toml)
# The same graph as a Cargo.lock, with each package's checksum from the patched workspace's lock:
# the security watch reads it as data (osv-scanner) to audit the client's crates, picky, sspi and
# winscard included, between rebuilds, and none of IronRDP's crates the client does not build.
# tests/patched_crates.rs checks it holds exactly the packages of deny-client-graph.json.
(cd "$repo" && cargo run -q --offline --locked -p client-lock -- deny-client-graph.json "$work/ironrdp/Cargo.lock" > client-graph/Cargo.lock)
wasm-pack build --target web --release -- --locked

cp pkg/ironrdp_web.js pkg/ironrdp_web_bg.wasm pkg/ironrdp_web.d.ts "$repo/web/"
sed 's/^targets = .*/targets = ["wasm32-unknown-unknown"]/' "$repo/about.toml" > "$work/about-client.toml"
cargo about generate --locked --manifest-path Cargo.toml -c "$work/about-client.toml" "$repo/about.hbs" > "$work/notices.part"
sed -e "s|@TITLE@|Third-party licences: the browser client|" \
    -e "s|@INTRO@|The crates the RDP client in the page is built from: IronRDP $IRONRDP_COMMIT.|" \
    -e "s|@OTHER_HREF@|./notices.html|" \
    -e "s|@OTHER_LABEL@|The proxy's licences|" \
    "$work/notices.part" | tr -d '\r' > "$repo/web/notices-client.html"

cd "$repo/web"
sha256sum ironrdp_web_bg.wasm ironrdp_web.js
