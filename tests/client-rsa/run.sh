#!/usr/bin/env bash
# Differential for the browser client's move to rsa 0.10.0: builds this harness inside two clones
# of IronRDP at the pin build-client.sh names, one on IronRDP's own lock (rsa 0.10.0-rc.18) and one
# with patches/ applied as build-client.sh applies them, runs both on the same inputs and prints
# every line that differs. Linux, with rustup and network access for crates.io. With a directory
# argument it also leaves both full outputs there as before.txt and after.txt.
set -euo pipefail
export RUSTUP_TOOLCHAIN=1.98.1

repo=$(cd "$(dirname "$0")/../.." && pwd)
commit=$(sed -n 's/^IRONRDP_COMMIT=//p' "$repo/scripts/build-client.sh")
keep=${1:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git clone -q https://github.com/Devolutions/IronRDP "$work/before"
git -C "$work/before" checkout -q "$commit"
git clone -q "$work/before" "$work/after"
git -C "$work/after" checkout -q "$commit"
mkdir "$work/after/patches"
cp -r "$repo/patches/picky" "$repo/patches/sspi" "$repo/patches/winscard" "$work/after/patches/"
git -C "$work/after" apply "$repo/patches/ironrdp.patch"

for side in before after; do
    cp -r "$repo/tests/client-rsa" "$work/$side/client-rsa"
    # Start from the client's lock, so every crate the harness shares with it keeps its version.
    cp "$work/$side/Cargo.lock" "$work/$side/client-rsa/Cargo.lock"
    if [ "$side" = after ]; then
        printf '\n[patch.crates-io]\npicky = { path = "../patches/picky" }\n' >> "$work/$side/client-rsa/Cargo.toml"
    fi
    (
        cd "$work/$side/client-rsa"
        for c in rsa crypto-bigint der spki x509-cert picky; do
            cargo tree -q -i "$c" --depth 0 2>/dev/null | head -1
        done
        cargo run -q --release -- "$repo/tests/client-rsa/certs" > "$work/$side.txt"
    ) > "$work/$side.versions"
done

echo "before: $(tr '\n' ' ' < "$work/before.versions")"
echo "after:  $(tr '\n' ' ' < "$work/after.versions")"
if [ -n "$keep" ]; then
    mkdir -p "$keep"
    cp "$work/before.txt" "$work/after.txt" "$keep/"
fi
echo "lines:  before $(wc -l < "$work/before.txt"), after $(wc -l < "$work/after.txt")"
if diff "$work/before.txt" "$work/after.txt" > "$work/diff.txt"; then
    echo "identical"
else
    echo "differing lines: $(grep -c '^<' "$work/diff.txt")"
    cut -c1-400 "$work/diff.txt"
    exit 1
fi
