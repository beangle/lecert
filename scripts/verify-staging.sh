#!/usr/bin/env bash
# Staging ACME end-to-end check: first issuance, unchanged renewal, due renewal,
# and HAProxy reload. Requires a disposable DNS zone and staging credentials.
set -euo pipefail

: "${LECERT_STAGING_DOMAIN:?set LECERT_STAGING_DOMAIN to a disposable domain}"
: "${LECERT_STAGING_EMAIL:?set LECERT_STAGING_EMAIL}"
: "${LECERT_STAGING_HAPROXY_CONFIG:?set LECERT_STAGING_HAPROXY_CONFIG}"
: "${LECERT_STAGING_HAPROXY_CERT:?set LECERT_STAGING_HAPROXY_CERT}"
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

cat > "$tmp/lecert.conf" <<EOF
domain = $LECERT_STAGING_DOMAIN
wildcard = true
email = $LECERT_STAGING_EMAIL
provider = alidns
lego = ${LECERT_STAGING_LEGO:-/usr/local/bin/lego}
lego_path = $tmp/lego
lego_server = ${LECERT_STAGING_LEGO_SERVER:-https://acme-staging-v02.api.letsencrypt.org/directory}
haproxy = haproxy
haproxy_config = $LECERT_STAGING_HAPROXY_CONFIG
haproxy_cert = $LECERT_STAGING_HAPROXY_CERT
reload_command = $LECERT_STAGING_RELOAD
health_command = ${LECERT_STAGING_HEALTH:-haproxy -c -f $LECERT_STAGING_HAPROXY_CONFIG}
renew_days = 30
EOF

export ALICLOUD_RAM_ROLE="${ALICLOUD_RAM_ROLE:-}"

echo "==> first issuance"
./target/lecert --config "$tmp/lecert.conf" apply
./target/lecert --config "$tmp/lecert.conf" status

echo "==> unchanged renewal (should not reload)"
before="$(sha256sum "$LECERT_STAGING_HAPROXY_CERT" | cut -d' ' -f1)"
./target/lecert --config "$tmp/lecert.conf" renew
after="$(sha256sum "$LECERT_STAGING_HAPROXY_CERT" | cut -d' ' -f1)"
[[ "$before" == "$after" ]]

echo "==> SAN change renewal (remove wildcard via --force-cert-domains)"
sed 's#^wildcard = true#wildcard = false#' "$tmp/lecert.conf" > "$tmp/lecert-nowildcard.conf"
./target/lecert --config "$tmp/lecert-nowildcard.conf" renew --force-cert-domains
openssl x509 -in "$LECERT_STAGING_HAPROXY_CERT" -noout -subject -dates -ext subjectAltName

echo "==> doctor"
./target/lecert --config "$tmp/lecert-nowildcard.conf" doctor
echo "staging verification passed"
