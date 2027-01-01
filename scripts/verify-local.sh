#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"

# 严格模式：缺少 OpenSSL 3.x 等依赖时不要静默跳过用例。
export LECERT_TEST_STRICT=1
dub test --force --compiler=ldc2
dub build --force --build=release-nobounds --compiler=ldc2

tmp="$(mktemp -d "${TMPDIR:-/tmp}/lecert-verify.XXXXXX")"
cleanup() {
  if [[ "$tmp" == "${TMPDIR:-/tmp}"/lecert-verify.* ]]; then
    rm -rf -- "$tmp"
  fi
}
trap cleanup EXIT

lecert="$repo_dir/target/lecert"

cat > "$tmp/lego" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--version" ]]; then
  echo "lego version 4.35.2 linux/amd64"
  exit 0
fi
: "${LEGO_ARGS_LOG:?LEGO_ARGS_LOG is required}"
printf '%s\n' "$@" > "$LEGO_ARGS_LOG"
if [[ "${LEGO_SLEEP:-0}" != "0" ]]; then
  sleep "$LEGO_SLEEP"
fi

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
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$path/certificates/example.com.key" \
  -out "$path/certificates/example.com.crt" \
  -days "${LEGO_DAYS:-60}" -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com,DNS:*.example.com" 2>/dev/null
EOF
chmod +x "$tmp/lego"

# lego 主版本不是 4.x 时应给出明确错误
cat > "$tmp/lego5" <<'EOF'
#!/usr/bin/env bash
echo "lego version 5.0.0 linux/amd64"
EOF
chmod +x "$tmp/lego5"

# 输出与实际 lego 一致的 --version，但签发失败
cat > "$tmp/lego-fail" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
  echo "lego version 4.35.2 linux/amd64"
  exit 0
fi
echo "acme: dns challenge failed" >&2
exit 1
EOF
chmod +x "$tmp/lego-fail"

# 只有 1.1.1 的 openssl：lecert 必须在入口给出可操作的错误
cat > "$tmp/openssl-old" <<'EOF'
#!/usr/bin/env bash
echo "OpenSSL 1.1.1g  21 Apr 2020"
EOF
chmod +x "$tmp/openssl-old"

printf 'global\n' > "$tmp/haproxy.cfg"
cat > "$tmp/lecert.conf" <<EOF
domain = example.com
wildcard = true
email = admin@example.com
provider = alidns
lego = $tmp/lego
lego_path = $tmp/lego-path
haproxy = true
haproxy_config = $tmp/haproxy.cfg
haproxy_cert = $tmp/certs/example.com.pem
reload_command = printf 'x\n' >> $tmp/reload.log
health_command = true
renew_days = 30
lego_timeout = 30
check_timeout = 10
reload_timeout = 20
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
--no-random-sleep
EOF

version="$(python3 -c 'import json;print(json.load(open("dub.json"))["version"])')"
[[ "$("$lecert" --version)" == "lecert $version" ]]
[[ "$("$lecert" -v)" == "lecert $version" ]]
[[ "$("$lecert" version)" == "lecert $version" ]]

# 未知选项必须报错，不能被静默忽略
if "$lecert" --force-cert-domain deploy > /dev/null 2> "$tmp/bogus.err"; then
  echo "expected unknown option to fail" >&2
  exit 1
fi
grep -Fq 'Unrecognized option' "$tmp/bogus.err"

LEGO_ARGS_LOG="$tmp/apply.args" "$lecert" --config "$tmp/lecert.conf" apply
diff -u "$tmp/apply.expected" "$tmp/apply.args"
[[ "$(wc -l < "$tmp/reload.log")" == "1" ]]
[[ "$(stat -c '%a' "$tmp/certs/example.com.pem")" == "600" ]]

# 已有有效证书时 apply 不应再调用 lego run
LEGO_ARGS_LOG="$tmp/apply2.args" "$lecert" --config "$tmp/lecert.conf" apply
[[ ! -f "$tmp/apply2.args" ]]
[[ "$(wc -l < "$tmp/reload.log")" == "1" ]]

LEGO_ARGS_LOG="$tmp/renew.args" "$lecert" --config "$tmp/lecert.conf" renew
diff -u "$tmp/renew.expected" "$tmp/renew.args"
[[ "$(wc -l < "$tmp/reload.log")" == "2" ]]

"$lecert" --config "$tmp/lecert.conf" status > "$tmp/status.out"
grep -Fq 'key pair:       match' "$tmp/status.out"
grep -Fq 'SAN:            *.example.com, example.com' "$tmp/status.out"
grep -Fq 'haproxy check:  ok' "$tmp/status.out"
"$lecert" --config "$tmp/lecert.conf" doctor > "$tmp/doctor.out"
grep -Fq 'lego version:   ok (4.x)' "$tmp/doctor.out"

# reload 摘要丢失时自动补 reload
rm -f "$tmp/lego-path/lecert-reload.sha256"
"$lecert" --config "$tmp/lecert.conf" deploy > "$tmp/recover.out"
grep -Fq 'HAProxy reloaded to match deployed certificate' "$tmp/recover.out"
[[ "$(wc -l < "$tmp/reload.log")" == "3" ]]

# haproxy -c 失败时回滚旧 PEM
old_hash="$(sha256sum "$tmp/certs/example.com.pem" | cut -d' ' -f1)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$tmp/lego-path/certificates/example.com.key" \
  -out "$tmp/lego-path/certificates/example.com.crt" \
  -days 30 -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com,DNS:*.example.com" 2>/dev/null
sed 's#^haproxy = true$#haproxy = false#' "$tmp/lecert.conf" > "$tmp/lecert.rollback.conf"
if "$lecert" --config "$tmp/lecert.rollback.conf" deploy \
    > "$tmp/rollback.out" 2> "$tmp/rollback.err"; then
  echo "expected deploy to fail when haproxy -c fails" >&2
  exit 1
fi
grep -Fq 'haproxy config check failed' "$tmp/rollback.err"
new_hash="$(sha256sum "$tmp/certs/example.com.pem" | cut -d' ' -f1)"
[[ "$old_hash" == "$new_hash" ]]

# 空 reload_command 不应报告 HAProxy reloaded
sed 's#^reload_command = .*#reload_command = #' "$tmp/lecert.conf" > "$tmp/lecert.noreload.conf"
sed -i 's#^health_command = .*#health_command = #' "$tmp/lecert.noreload.conf"
"$lecert" --config "$tmp/lecert.noreload.conf" deploy > "$tmp/noreload.out"
! grep -Fq 'HAProxy reloaded' "$tmp/noreload.out"

# 证书进入续期窗口时 apply 仍然不签发，只提示改用 renew
LEGO_DAYS=20 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$tmp/lego-path/certificates/example.com.key" \
  -out "$tmp/lego-path/certificates/example.com.crt" \
  -days 20 -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com,DNS:*.example.com" 2>/dev/null
LEGO_ARGS_LOG="$tmp/apply-due.args" "$lecert" --config "$tmp/lecert.conf" apply > "$tmp/due.out"
grep -Fq 'renewal window' "$tmp/due.out"
[[ ! -f "$tmp/apply-due.args" ]]

# lego 非 4.x 时拒绝执行
sed "s#^lego = .*#lego = $tmp/lego5#" "$tmp/lecert.conf" > "$tmp/lecert.lego5.conf"
if LEGO_ARGS_LOG="$tmp/lego5.args" "$lecert" --config "$tmp/lecert.lego5.conf" renew \
    > /dev/null 2> "$tmp/lego5.err"; then
  echo "expected lego 5.x to be rejected" >&2
  exit 1
fi
grep -Fq 'lego 4.x required' "$tmp/lego5.err"

# openssl 版本过低时给出明确提示
sed "s#^renew_days = 30#renew_days = 30\nopenssl = $tmp/openssl-old#" "$tmp/lecert.conf" \
  > "$tmp/lecert.oldssl.conf"
if "$lecert" --config "$tmp/lecert.oldssl.conf" status > /dev/null 2> "$tmp/oldssl.err"; then
  echo "expected openssl 1.1.1 to be rejected" >&2
  exit 1
fi
grep -Fq 'OpenSSL 3.0 or newer is required' "$tmp/oldssl.err"

# 续期失败后 status 只刷新观测值，不覆盖 last_success
success_before="$(sed -n 's/^last_success_unix=//p' "$tmp/lego-path/lecert-status.txt")"
sed "s#^lego = .*#lego = $tmp/lego-fail#" "$tmp/lecert.conf" > "$tmp/lecert.fail.conf"
if "$lecert" --config "$tmp/lecert.fail.conf" renew > /dev/null 2>&1; then
  echo "expected renew to fail" >&2
  exit 1
fi
"$lecert" --config "$tmp/lecert.conf" status > /dev/null || true
grep -qx "last_success_unix=$success_before" "$tmp/lego-path/lecert-status.txt"
grep -qx 'last_result_ok=false' "$tmp/lego-path/lecert-status.txt"

# 串行锁冲突
cat > "$tmp/lego-slow" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "--version" ]]; then echo "lego version 4.35.2 linux/amd64"; exit 0; fi
sleep 3
exit 0
EOF
chmod +x "$tmp/lego-slow"
sed "s#^lego = .*#lego = $tmp/lego-slow#" "$tmp/lecert.conf" > "$tmp/lecert.lock.conf"
LEGO_ARGS_LOG="$tmp/lock.args" "$lecert" --config "$tmp/lecert.lock.conf" renew \
  > "$tmp/lock1.out" 2> "$tmp/lock1.err" &
lock_pid=$!
sleep 0.5
if "$lecert" --config "$tmp/lecert.lock.conf" deploy > "$tmp/lock2.out" 2> "$tmp/lock2.err"; then
  echo "expected lock conflict" >&2
  kill "$lock_pid" 2>/dev/null || true
  exit 1
fi
grep -Fq 'another lecert instance holds the lock' "$tmp/lock2.err"
wait "$lock_pid" || true

# 子进程超时
cat > "$tmp/lego-hang" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then echo "lego version 4.35.2 linux/amd64"; exit 0; fi
sleep 10
EOF
chmod +x "$tmp/lego-hang"
sed "s#^lego = .*#lego = $tmp/lego-hang#;s#^lego_timeout = 30#lego_timeout = 1#" \
  "$tmp/lecert.conf" > "$tmp/lecert.timeout.conf"
if LEGO_ARGS_LOG="$tmp/timeout.args" "$lecert" --config "$tmp/lecert.timeout.conf" renew \
    > "$tmp/timeout.out" 2> "$tmp/timeout.err"; then
  echo "expected lego timeout" >&2
  exit 1
fi
grep -Fq 'lego timed out' "$tmp/timeout.err"

echo "local verification passed"
