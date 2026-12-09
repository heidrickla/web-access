#!/usr/bin/env bash
# Differential for the browser client's move to rsa 0.10.0: builds this harness inside two clones
# of IronRDP at the pin build-client.sh names, one on IronRDP's own lock (rsa 0.10.0-rc.18) and one
# with patches/ applied as build-client.sh applies them, runs both on the same inputs and prints
# every line that differs. Linux x86_64, with rustup and network access for crates.io.
#
# Each side builds --locked from the client's lock plus the crates only the harness uses.
# Cargo.lock holds the patched dependencies, and before.lock holds the historical comparison.
# The run first checks that every crate the harness shares with the client is at the client's
# version. --update-locks rewrites both locks from the client's and stops. With a directory
# argument the run also writes before.txt and after.txt there.
set -euo pipefail
export RUSTUP_TOOLCHAIN=1.98.1

update=
if [ "${1:-}" = --update-locks ]; then
    update=1
    shift
fi
repo=$(cd "$(dirname "$0")/../.." && pwd)
here="$repo/tests/client-rsa"
commit=$(sed -n 's/^IRONRDP_COMMIT=//p' "$repo/scripts/build-client.sh")
keep=${1:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# name@version for every package in a lock.
packages() {
    awk '/^name = /{n=$3} /^version = /{print n "@" $3}' "$1" | tr -d '"' | sort -u
}

git clone -q https://github.com/Devolutions/IronRDP "$work/before"
git -C "$work/before" checkout -q "$commit"
git clone -q "$work/before" "$work/after"
git -C "$work/after" checkout -q "$commit"
mkdir "$work/after/patches"
cp -r "$repo/patches/picky" "$repo/patches/sspi" "$repo/patches/winscard" "$work/after/patches/"
git -C "$work/after" apply "$repo/patches/ironrdp.patch"

for side in before after; do
    harness="$work/$side/client-rsa"
    mkdir "$harness"
    cp "$here/Cargo.toml.in" "$harness/Cargo.toml"
    cp -r "$here/src" "$harness/src"
    lock="$here/before.lock"
    if [ "$side" = after ]; then
        lock="$here/Cargo.lock"
        printf '\n[patch.crates-io]\npicky = { path = "../patches/picky" }\n' >> "$harness/Cargo.toml"
    fi
    if [ -n "$update" ]; then
        # Start from the client's lock, so cargo adds only what the harness alone needs.
        cp "$work/$side/Cargo.lock" "$harness/Cargo.lock"
        (cd "$harness" && cargo metadata -q --format-version 1 > /dev/null)
        cp "$harness/Cargo.lock" "$lock"
        continue
    fi
    cp "$lock" "$harness/Cargo.lock"
    # A crate the harness shares with the client must be at a version the client's lock has.
    packages "$work/$side/Cargo.lock" > "$work/$side.client"
    packages "$lock" | awk -F@ 'NR == FNR { name[$1] = 1; have[$0] = 1; next }
        ($1 in name) && !($0 in have)' "$work/$side.client" - > "$work/$side.foreign"
    if [ -s "$work/$side.foreign" ]; then
        echo "$lock has versions the client's lock does not: $(tr '\n' ' ' < "$work/$side.foreign")" >&2
        exit 1
    fi
    (
        cd "$harness"
        for c in rsa crypto-bigint der spki x509-cert picky; do
            cargo tree -q --locked -i "$c" --depth 0 2>/dev/null | head -1
        done
        cargo run -q --locked --release -- "$here/certs" > "$work/$side.txt"
    ) > "$work/$side.versions"
done
if [ -n "$update" ]; then
    echo "wrote $here/before.lock and $here/Cargo.lock"
    exit 0
fi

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
