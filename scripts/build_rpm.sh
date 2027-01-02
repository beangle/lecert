#!/usr/bin/env bash
# Build the release executable and a binary RPM under target/.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export LECERT_HOME="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$LECERT_HOME"

# shellcheck source=build_common.sh
source "$SCRIPT_DIR/build_common.sh"

MAINTAINER="chaostone <duantihua@gmail.com>"
VENDOR="Beangle"
ARCH="x86_64"

ferror() {
  echo "==========================================================" >&2
  echo "$1" >&2
  if [ -n "${2:-}" ]; then
    echo "$2" >&2
  fi
  echo "==========================================================" >&2
  exit 1
}

require_modern_rpmbuild() {
  local version
  version="$(rpmbuild --version | awk '{print $3}')"
  if [ -z "$version" ] || \
    [ "$(printf '%s\n%s\n' "$version" "4.14" | sort -V | head -n 1)" != "4.14" ]; then
    ferror "rpmbuild >= 4.14 is required (found ${version:-unknown})" \
      "A newer rpmbuild is required to emit SHA256HEADER; put it first in PATH."
  fi
}

sys_release_version() {
  local os_id os_version
  os_id="$(source /etc/os-release && printf '%s' "${ID:-}")"
  os_version="$(source /etc/os-release && printf '%s' "${VERSION_ID:-}")"
  case "$os_id" in
    fedora)
      if [ -n "$os_version" ]; then
        REVISION="1.fc${os_version}"
      else
        REVISION="1"
      fi
      ;;
    rhel|centos|almalinux|rocky|ol)
      if [ -n "$os_version" ]; then
        REVISION="1.el${os_version%%.*}"
      else
        REVISION="1"
      fi
      ;;
    *)
      REVISION="1"
      ;;
  esac
}

lecert_fcheck gzip rpmbuild rpm fakeroot strip dub
require_modern_rpmbuild

if ! VERSION="$(lecert_version)"; then
  ferror "Could not determine version from dub.json"
fi
VERSION_RPM="${VERSION//-/\~}"

REVISION="${1:-}"
if [ -z "$REVISION" ]; then
  sys_release_version
fi

DESTDIR="$LECERT_HOME/target"
RPMFILE="lecert-${VERSION_RPM}-${REVISION}.${ARCH}.rpm"
STAGE="$DESTDIR/lecert-${VERSION_RPM}-${REVISION}.${ARCH}"
RPMBUILD_DIR="$DESTDIR/rpmbuild"
SPEC="$DESTDIR/lecert.spec"

rm -f "$DESTDIR/$RPMFILE" "$SPEC"
rm -rf "$STAGE" "$RPMBUILD_DIR"

lecert_prepare_release_build

mkdir -p "$STAGE/usr/bin" "$STAGE/usr/share/lecert" "$STAGE/usr/lib/systemd/system"
install -m 0755 "$LECERT_HOME/target/lecert" "$STAGE/usr/bin/lecert"
strip --strip-unneeded "$STAGE/usr/bin/lecert"
install -m 0644 "$LECERT_HOME/lecert.conf.example" \
  "$STAGE/usr/share/lecert/lecert.conf.default"
install -m 0644 "$LECERT_HOME"/systemd/*.service "$LECERT_HOME"/systemd/*.timer \
  "$STAGE/usr/lib/systemd/system/"

RPM_DATE="$(LC_ALL=C date '+%a %b %d %Y')"
changes="* ${RPM_DATE} ${MAINTAINER} - ${VERSION_RPM}-${REVISION}
  - Initial package of lecert ${VERSION}"

cat > "$SPEC" <<EOF
Name: lecert
Version: ${VERSION_RPM}
Release: ${REVISION}
Summary: Let's Encrypt certificate orchestration for HAProxy
Group: System Environment/Base
License: GPLv3+
URL: https://github.com/beangle/lecert
Vendor: ${VENDOR}
Packager: ${MAINTAINER}
ExclusiveArch: ${ARCH}
Requires: openssl
Provides: lecert(${ARCH}) = ${VERSION_RPM}-${REVISION}
# LDC 产物无 debugedit 可识别的 DWARF，禁用自动生成的 debuginfo/debugsource 子包
%global _enable_debug_packages 0

%description
Let's Encrypt certificate orchestration for HAProxy, powered by lego.
lecert manages certificate issuance and renewal, PEM merging, HAProxy
validation/reload, and systemd renewal timers.

%post
mkdir -p /etc/lecert
if [ ! -d /etc/lecert/renewal-hooks ]; then
  mkdir -m 0755 /etc/lecert/renewal-hooks
fi
if [ ! -f /etc/lecert/lecert.conf ]; then
  cp -f /usr/share/lecert/lecert.conf.default /etc/lecert/lecert.conf
fi
chown root:root /etc/lecert/lecert.conf
chmod 0600 /etc/lecert/lecert.conf
systemctl daemon-reload >/dev/null 2>&1 || :

%preun
if [ "\$1" = 0 ]; then
  systemctl stop lecert-renew.timer lecert-renew.service >/dev/null 2>&1 || :
fi

%postun
systemctl daemon-reload >/dev/null 2>&1 || :

%files
%attr(0755,root,root) /usr/bin/lecert
%dir %attr(0755,root,root) /usr/share/lecert
%attr(0644,root,root) /usr/share/lecert/lecert.conf.default
%attr(0644,root,root) /usr/lib/systemd/system/lecert-fail.service
%attr(0644,root,root) /usr/lib/systemd/system/lecert-fail@.service
%attr(0644,root,root) /usr/lib/systemd/system/lecert-renew.service
%attr(0644,root,root) /usr/lib/systemd/system/lecert-renew@.service
%attr(0644,root,root) /usr/lib/systemd/system/lecert-renew.timer
%attr(0644,root,root) /usr/lib/systemd/system/lecert-renew@.timer

%changelog
${changes}
EOF

mkdir -p "$RPMBUILD_DIR"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
fakeroot rpmbuild --quiet --buildroot="$STAGE" -bb --target "$ARCH" \
  --define "_topdir $RPMBUILD_DIR" \
  --define "_rpmdir $RPMBUILD_DIR" \
  --define "_binary_payload w9.xzdio" \
  --define "_binary_filedigest_algorithm 8" \
  --define "_source_filedigest_algorithm 8" \
  "$SPEC"

BUILT_RPM="$RPMBUILD_DIR/$ARCH/$RPMFILE"
if [ ! -f "$BUILT_RPM" ]; then
  ferror "rpmbuild did not produce $BUILT_RPM"
fi
mv -f "$BUILT_RPM" "$DESTDIR/$RPMFILE"
rm -rf "$STAGE" "$RPMBUILD_DIR" "$SPEC"

RPMVERIFY="$(LC_ALL=C rpm -Kv "$DESTDIR/$RPMFILE" 2>&1 || true)"
if ! grep -q 'Header SHA256 digest: OK' <<<"$RPMVERIFY"; then
  ferror "Generated RPM has no SHA256 header digest" "$RPMVERIFY"
fi

echo "Built: $DESTDIR/$RPMFILE"
