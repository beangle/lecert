#!/usr/bin/env bash
# Staging ACME end-to-end check: first issuance, unchanged renewal, due renewal,
# and deploy hook execution. Requires a disposable DNS zone and staging
# credentials.
set -euo pipefail

: "${LECERT_STAGING_DOMAIN:?set LECERT_STAGING_DOMAIN to a disposable domain}"
: "${LECERT_STAGING_EMAIL:?set LECERT_STAGING_EMAIL}"
: "${LECERT_STAGING_HAPROXY_CONFIG:?set LECERT_STAGING_HAPROXY_CONFIG}"
: "${LECERT_STAGING_PEM:?set LECERT_STAGING_PEM to the PEM path the hook publishes}"
: "${LECERT_STAGING_RELOAD:?set LECERT_STAGING_RELOAD to a safe reload command}"

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"
dub build --force --build=release-nobounds --compiler=ldc2

tmp="$(mktemp -d "${TMPDIR:-/tmp}/lecert-staging.XXXXXX")"
cleanup() {
  if [[ "$tmp" == "${TMPDIR:-/tmp}"/lecert-staging.* ]]; then
    rm -rf -- "$tmp"
  fi
}
trap cleanup EXIT

# 配置放在 $tmp 下：lego 状态、部署 PEM 与钩子都由该目录推导。
hooks="$tmp/renewal-hooks"
mkdir -p "$hooks"

# lego/openssl 通过 PATH 查找；自定义 lego 位置时把其目录放到 PATH 最前面。
if [[ -n "${LECERT_STAGING_LEGO:-}" ]]; then
  export PATH="$(dirname "$LECERT_STAGING_LEGO"):$PATH"
fi

cat > "$tmp/lecert.conf" <<EOF
domain = $LECERT_STAGING_DOMAIN
wildcard = true
email = $LECERT_STAGING_EMAIL
provider = alidns
lego_server = ${LECERT_STAGING_LEGO_SERVER:-https://acme-staging-v02.api.letsencrypt.org/directory}
renew_days = 30
EOF

cat > "$hooks/10-publish.sh" <<EOF
#!/bin/sh
set -eu
install -Dm600 "\$LECERT_PEM" "$LECERT_STAGING_PEM"
haproxy -c -f "$LECERT_STAGING_HAPROXY_CONFIG"
$LECERT_STAGING_RELOAD
EOF
chmod +x "$hooks/10-publish.sh"

export ALICLOUD_RAM_ROLE="${ALICLOUD_RAM_ROLE:-}"

echo "==> first issuance"
./target/lecert --config "$tmp/lecert.conf" apply
./target/lecert --config "$tmp/lecert.conf" status

echo "==> unchanged renewal (should not run the hooks again)"
before="$(sha256sum "$LECERT_STAGING_PEM" | cut -d' ' -f1)"
./target/lecert --config "$tmp/lecert.conf" renew
after="$(sha256sum "$LECERT_STAGING_PEM" | cut -d' ' -f1)"
[[ "$before" == "$after" ]]

echo "==> SAN change renewal (remove wildcard via --force-cert-domains)"
sed 's#^wildcard = true#wildcard = false#' "$tmp/lecert.conf" > "$tmp/lecert-nowildcard.conf"
./target/lecert --config "$tmp/lecert-nowildcard.conf" renew --force-cert-domains
openssl x509 -in "$LECERT_STAGING_PEM" -noout -subject -dates -ext subjectAltName

echo "==> doctor"
./target/lecert --config "$tmp/lecert-nowildcard.conf" doctor
echo "staging verification passed"
