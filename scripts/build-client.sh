#!/usr/bin/env bash
# Rebuilds the browser client (web/ironrdp_web.js, web/ironrdp_web_bg.wasm) from IronRDP at the
# pinned commit with patches/ironrdp.patch applied (docs/client.md), checks its wasm32 dependency graph
# against deny-client.toml, keeps the graph the client is built from as deny-client-graph.json with a
# digest of the inputs it was resolved from and as client-graph/Cargo.lock for the security watch,
# and writes its licence page (web/notices-client.html). Linux, with rustup, wasm-pack 0.13.1,
# cargo-deny 0.20.2 and cargo-about 0.9.2 on the PATH. The build is reproducible: the same inputs
# give the digests recorded in docs/client.md, which a test checks against the committed files.
# With --graph-only it stops after the graph, its lock and their checks, which need no build: that is
# how the two files are written again when only the graph changes.
set -euo pipefail
graph_only=false
case "${1:-}" in
    --graph-only) graph_only=true ;;
    "") ;;
    *) echo "usage: build-client.sh [--graph-only]" >&2; exit 2 ;;
esac
IRONRDP_COMMIT=90d07834c674981cb35b50ad3e8634cf978825cb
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
# The client's built graph: what ironrdp-web compiles for wasm32, normal and build edges, with the
# features it is built with. cargo metadata resolves IronRDP's whole workspace (every member,
# dev-dependencies, features unified across members), so tools/client-graph keeps the packages,
# edges and features that cargo tree reaches from the client. The result is kept as
# deny-client-graph.json, with machine paths replaced and the inputs' digest added, and as
# client-graph/Cargo.lock with each package's checksum from the patched workspace's lock: the
# security watch reads that as data (osv-scanner) between rebuilds. tests/patched_crates.rs checks
# the digest and that the lock holds exactly the graph's packages.
cargo metadata --locked --format-version 1 --filter-platform wasm32-unknown-unknown \
    | sed -e "s|$work/ironrdp|/ironrdp|g" -e "s|${CARGO_HOME:-$HOME/.cargo}|/cargo|g" \
        -e "1s|^{|{\"deny_patched_inputs\":\"$inputs\",|" > "$work/metadata.json"
cargo tree --locked -p ironrdp-web --target wasm32-unknown-unknown -e normal,build \
    --prefix depth -f '{p}|{f}' > "$work/tree.txt"
(cd "$repo" && cargo run -q --offline --locked -p client-graph -- "$work/metadata.json" "$work/tree.txt" \
    "$work/ironrdp/Cargo.lock" deny-client-graph.json client-graph/Cargo.lock)
# cargo deny checks advisories against crates.io packages only, so the patched picky, sspi and
# winscard, and IronRDP's own crates, are checked again on that graph as their crates.io releases
# (tools/deny-patched). CI checks it on every push.
(cd "$repo" && cargo run -q --offline --locked -p deny-patched -- --metadata deny-client-graph.json --foreign-workspace --config deny-client.toml)
if $graph_only; then
    exit 0
fi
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
