#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"

dub test --force --compiler=ldc2
dub build --force --build=release-nobounds --compiler=ldc2

tmp="$(mktemp -d "${TMPDIR:-/tmp}/lecert-verify.XXXXXX")"
cleanup() {
  if [[ "$tmp" == "${TMPDIR:-/tmp}"/lecert-verify.* ]]; then
    rm -rf -- "$tmp"
  fi
}
trap cleanup EXIT

cat > "$tmp/lego" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
: "${LEGO_ARGS_LOG:?LEGO_ARGS_LOG is required}"
printf '%s\n' "$@" > "$LEGO_ARGS_LOG"

path=
while (($# > 0)); do
  case "$1" in
    --path)
      path=$2
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
[[ -n "$path" ]]
mkdir -p "$path/certificates"
cat > "$path/certificates/example.com.key" <<'PEM'
-----BEGIN PRIVATE KEY-----
fake-key
-----END PRIVATE KEY-----
PEM
cat > "$path/certificates/example.com.crt" <<'PEM'
-----BEGIN CERTIFICATE-----
fake-cert
-----END CERTIFICATE-----
PEM
EOF
chmod +x "$tmp/lego"

printf 'global\n' > "$tmp/haproxy.cfg"
cat > "$tmp/lecert.conf" <<EOF
domain = example.com
wildcard = true
email = admin@example.com
provider = alidns
lego = $tmp/lego
lego_path = $tmp/lego-path
haproxy = /bin/true
haproxy_config = $tmp/haproxy.cfg
haproxy_cert = $tmp/certs/example.com.pem
reload_command = true
renew_days = 30
EOF

cat > "$tmp/apply.expected" <<EOF
--path
$tmp/lego-path
--email
admin@example.com
--dns
alidns
--accept-tos
-d
example.com
-d
*.example.com
run
EOF

cat > "$tmp/renew.expected" <<EOF
--path
$tmp/lego-path
--email
admin@example.com
--dns
alidns
--accept-tos
-d
example.com
-d
*.example.com
renew
--days
30
EOF

LEGO_ARGS_LOG="$tmp/apply.args" ./target/lecert --config "$tmp/lecert.conf" apply
diff -u "$tmp/apply.expected" "$tmp/apply.args"

LEGO_ARGS_LOG="$tmp/renew.args" ./target/lecert --config "$tmp/lecert.conf" renew
diff -u "$tmp/renew.expected" "$tmp/renew.args"

grep -Fq 'fake-key' "$tmp/certs/example.com.pem"
grep -Fq 'fake-cert' "$tmp/certs/example.com.pem"
[[ "$(stat -c '%a' "$tmp/certs/example.com.pem")" == "600" ]]

old_hash="$(sha256sum "$tmp/certs/example.com.pem" | cut -d' ' -f1)"
printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'new-key' '-----END PRIVATE KEY-----' > "$tmp/lego-path/certificates/example.com.key"
printf '%s\n' '-----BEGIN CERTIFICATE-----' 'new-cert' '-----END CERTIFICATE-----' > "$tmp/lego-path/certificates/example.com.crt"
sed 's#^haproxy = /bin/true$#haproxy = /bin/false#' "$tmp/lecert.conf" > "$tmp/lecert.rollback.conf"
if ./target/lecert --config "$tmp/lecert.rollback.conf" deploy \
    > "$tmp/rollback.out" 2> "$tmp/rollback.err"; then
  echo "expected deploy to fail when haproxy -c fails" >&2
  exit 1
fi
grep -Fq 'haproxy config check failed' "$tmp/rollback.err"
new_hash="$(sha256sum "$tmp/certs/example.com.pem" | cut -d' ' -f1)"
[[ "$old_hash" == "$new_hash" ]]

echo "local verification passed"
