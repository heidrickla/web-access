#!/usr/bin/env bash
# Package a built Linux binary for Debian and Ubuntu.
#   packaging/deb.sh <binary> <output directory>
# Build the binary where glibc is no newer than the oldest system the package is for: Debian 12 has
# 2.36, which this script holds it to.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
binary=$(realpath "${1:?usage: packaging/deb.sh <binary> <output directory>}")
out=$(realpath -m "${2:?usage: packaging/deb.sh <binary> <output directory>}")
version=$(awk -F'"' '/^version = "/ {print $2; exit}' Cargo.toml)
reported=$("$binary" --version)
[[ $reported == "web-access-proxy $version "* ]] || { echo "the binary reports '$reported', not version $version" >&2; exit 1; }
case $(readelf -h "$binary") in
    *X86-64*) arch=amd64 ;;
    *AArch64*) arch=arm64 ;;
    *) echo "no Debian architecture for this binary" >&2; exit 1 ;;
esac
glibc=$(readelf --version-info "$binary" | grep -o 'GLIBC_2\.[0-9]*' | sort -uV | tail -1)
[[ $(printf '%s\nGLIBC_2.36\n' "$glibc" | sort -V | tail -1) == GLIBC_2.36 ]] || { echo "the binary needs $glibc; build it on Debian 12 or older" >&2; exit 1; }

root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
chmod 755 "$root"
doc="$root/usr/share/doc/web-access-proxy"
install -Dm755 "$binary" "$root/usr/bin/web-access-proxy"
strip "$root/usr/bin/web-access-proxy"
install -Dm644 packaging/web-access-proxy.service "$root/usr/lib/systemd/system/web-access-proxy.service"
install -Dm644 LICENSE "$doc/copyright"
install -m644 config.example.toml web/notices.html web/notices-client.html "$doc/"
install -d "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<CONTROL
Package: web-access-proxy
Version: $version-1
Architecture: $arch
Maintainer: heidrickla <heidrickla@users.noreply.github.com>
Homepage: https://github.com/heidrickla/web-access
Section: net
Priority: optional
Depends: libc6 (>= ${glibc#GLIBC_}), libgcc-s1, systemd, passwd
Description: Remote Desktop in the browser, served from your own network
 People sign in on a web page and open the Windows computers assigned to them.
 Run "sudo web-access-proxy setup" after installing.
CONTROL
cat > "$root/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    getent passwd web-access >/dev/null || useradd --system --user-group \
        --home-dir /var/lib/web-access --no-create-home --shell /usr/sbin/nologin web-access
    install -d -o root -g web-access -m 750 /etc/web-access
    install -d -o web-access -g web-access -m 750 /var/lib/web-access
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl try-restart web-access-proxy.service || true
    fi
    if [ ! -e /etc/web-access/config.toml ]; then
        echo "To set it up, run: sudo web-access-proxy setup"
    elif [ -z "$2" ]; then
        echo "The settings from before are still here. To start it: sudo systemctl enable --now web-access-proxy"
    fi
fi
POSTINST
cat > "$root/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now web-access-proxy.service
fi
PRERM
cat > "$root/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
[ ! -d /run/systemd/system ] || systemctl daemon-reload
if [ "$1" = remove ] && [ -e /etc/web-access/config.toml ]; then
    echo "Kept: /etc/web-access (settings) and /var/lib/web-access (people, computers, saved"
    echo "passwords and certificates). To delete them for good: sudo apt purge web-access-proxy"
elif [ "$1" = purge ]; then
    rm -rf /etc/web-access /var/lib/web-access
    userdel web-access 2>/dev/null || true
fi
POSTRM
chmod 755 "$root"/DEBIAN/{postinst,prerm,postrm}
mkdir -p "$out"
package="web-access-proxy_$version-1_$arch.deb"
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)} dpkg-deb --root-owner-group -Zxz --build "$root" "$out/$package"
(cd "$out" && sha256sum "$package" > "$package.sha256")
