#!/usr/bin/env bash
# Build the release executable and a binary DEB under target/.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export LECERT_HOME="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$LECERT_HOME"

# shellcheck source=build_common.sh
source "$SCRIPT_DIR/build_common.sh"

MAINTAINER="chaostone <duantihua@gmail.com>"
ARCH="amd64"

ferror() {
  echo "==========================================================" >&2
  echo "$1" >&2
  if [ -n "${2:-}" ]; then
    echo "$2" >&2
  fi
  echo "==========================================================" >&2
  exit 1
}

lecert_fcheck dpkg-deb fakeroot strip dub

if ! VERSION="$(lecert_version)"; then
  ferror "Could not determine version from dub.json"
fi
REVISION="${1:-1}"

DESTDIR="$LECERT_HOME/target"
DEBFILE="lecert_${VERSION}-${REVISION}_${ARCH}.deb"
PKGDIR="$DESTDIR/lecert_${VERSION}-${REVISION}_${ARCH}"

rm -f "$DESTDIR/$DEBFILE"
rm -rf "$PKGDIR"

lecert_prepare_release_build

mkdir -p "$PKGDIR/usr/bin" "$PKGDIR/usr/share/lecert" \
  "$PKGDIR/usr/lib/systemd/system" "$PKGDIR/DEBIAN"
install -m 0755 "$LECERT_HOME/target/lecert" "$PKGDIR/usr/bin/lecert"
strip --strip-unneeded "$PKGDIR/usr/bin/lecert"
install -m 0644 "$LECERT_HOME/lecert.conf.example" \
  "$PKGDIR/usr/share/lecert/lecert.conf.default"
install -m 0644 \
  "$LECERT_HOME/systemd/lecert-fail.service" \
  "$LECERT_HOME/systemd/lecert-renew.service" \
  "$LECERT_HOME/systemd/lecert-renew.timer" \
  "$PKGDIR/usr/lib/systemd/system/"

cat > "$PKGDIR/DEBIAN/control" <<EOF
Package: lecert
Version: ${VERSION}-${REVISION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Maintainer: ${MAINTAINER}
Homepage: https://github.com/beangle/lecert
Depends: openssl
Description: Let's Encrypt certificate orchestration for HAProxy
 Let's Encrypt certificate orchestration for HAProxy, powered by lego.
 lecert manages certificate issuance and renewal, PEM merging, HAProxy
 validation/reload, and systemd renewal timers.
EOF

# /etc/lecert/lecert.conf is created by postinst from the default template and
# deliberately not tracked by the package, so upgrades and removals preserve it.
cat > "$PKGDIR/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  mkdir -p /etc/lecert
  if [ ! -d /etc/lecert/renewal-hooks ]; then
    mkdir -m 0755 /etc/lecert/renewal-hooks
  fi
  if [ ! -f /etc/lecert/lecert.conf ]; then
    cp -f /usr/share/lecert/lecert.conf.default /etc/lecert/lecert.conf
  fi
  chown root:root /etc/lecert/lecert.conf
  chmod 0600 /etc/lecert/lecert.conf
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi
fi
POSTINST

cat > "$PKGDIR/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop lecert-renew.timer lecert-renew.service 2>/dev/null || true
fi
PRERM

cat > "$PKGDIR/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
POSTRM

chmod 0555 "$PKGDIR/DEBIAN/postinst" "$PKGDIR/DEBIAN/prerm" "$PKGDIR/DEBIAN/postrm"

if ! fakeroot dpkg-deb --build -Zxz "$PKGDIR" "$DESTDIR/$DEBFILE"; then
  rm -f "$DESTDIR/$DEBFILE"
  fakeroot dpkg-deb --build "$PKGDIR" "$DESTDIR/$DEBFILE"
fi

rm -rf "$PKGDIR"
echo "Built: $DESTDIR/$DEBFILE"
