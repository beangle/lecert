#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"

# 严格模式：缺少 OpenSSL 3.0+ 等依赖时不要静默跳过用例。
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

# 运行时文件固定在配置文件所在目录下：base="$tmp/etc"。
base="$tmp/etc"
hooks="$base/renewal-hooks"
pem="$base/live/example.com.pem"
published="$tmp/published/example.com.pem"
status_file="$base/state/lecert.status"
digest_file="$base/state/lecert.deploy.sha256"
mkdir -p "$hooks" "$(dirname "$published")" \
  "$tmp/bin" "$tmp/bin5" "$tmp/binfail" "$tmp/binslow" "$tmp/binoldssl"

# lecert 只通过 PATH 调用 lego/openssl，因此每个假 lego 变体放在独立目录里。
cat > "$tmp/bin/lego" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--version" ]]; then
  echo "lego version 4.35.2 linux/amd64"
  exit 0
fi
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
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$path/certificates/example.com.key" \
  -out "$path/certificates/example.com.crt" \
  -days "${LEGO_DAYS:-60}" -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com,DNS:*.example.com" 2>/dev/null
EOF

# lego 主版本不是 4.x 时应给出明确错误
cat > "$tmp/bin5/lego" <<'EOF'
#!/usr/bin/env bash
echo "lego version 5.0.0 linux/amd64"
EOF

# 输出与实际 lego 一致的 --version，但签发失败
cat > "$tmp/binfail/lego" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
  echo "lego version 4.35.2 linux/amd64"
  exit 0
fi
echo "acme: dns challenge failed" >&2
exit 1
EOF

# 用于制造串行锁冲突的慢 lego
cat > "$tmp/binslow/lego" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then echo "lego version 4.35.2 linux/amd64"; exit 0; fi
sleep 3
exit 0
EOF

# 只有 1.1.1 的 openssl：预检查必须给出可操作的错误
cat > "$tmp/binoldssl/openssl" <<'EOF'
#!/usr/bin/env bash
echo "OpenSSL 1.1.1g  21 Apr 2020"
EOF

chmod +x "$tmp/bin/lego" "$tmp/bin5/lego" "$tmp/binfail/lego" "$tmp/binslow/lego" \
  "$tmp/binoldssl/openssl"

# 默认使用 4.x 的假 lego；需要变体时在单个命令前覆盖 PATH。
export PATH="$tmp/bin:$PATH"

# 部署钩子：把 PEM 发布到目标位置并记录一次 reload。
cat > "$hooks/10-publish.sh" <<EOF
#!/bin/sh
set -eu
install -Dm600 "\$LECERT_PEM" "$published"
test "\$LECERT_DOMAIN" = "example.com"
EOF
cat > "$hooks/20-reload.sh" <<EOF
#!/bin/sh
set -eu
printf 'x\n' >> "$tmp/reload.log"
EOF
chmod +x "$hooks"/*.sh

cat > "$base/lecert.conf" <<EOF
domain = *.example.com
email = admin@example.com
provider = alidns
renew_days = 30
EOF

cat > "$tmp/apply.expected" <<EOF
--path
$base/lego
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
$base/lego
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

LEGO_ARGS_LOG="$tmp/apply.args" "$lecert" --config "$base/lecert.conf" apply
diff -u "$tmp/apply.expected" "$tmp/apply.args"
[[ "$(wc -l < "$tmp/reload.log")" == "1" ]]
[[ -f "$published" ]]
[[ "$(stat -c '%a' "$pem")" == "600" ]]
cmp -s "$pem" "$published"

# 已有有效证书时 apply 不应再调用 lego run，也不应重复执行钩子
LEGO_ARGS_LOG="$tmp/apply2.args" "$lecert" --config "$base/lecert.conf" apply
[[ ! -f "$tmp/apply2.args" ]]
[[ "$(wc -l < "$tmp/reload.log")" == "1" ]]

# 未进入续期窗口时 renew 不调用 lego，只保证 PEM 与钩子一致
LEGO_ARGS_LOG="$tmp/renew.args" "$lecert" --config "$base/lecert.conf" renew > "$tmp/notdue.out"
grep -Fq 'not due for renewal within 30 days' "$tmp/notdue.out"
[[ ! -f "$tmp/renew.args" ]]
[[ "$(wc -l < "$tmp/reload.log")" == "1" ]]

"$lecert" --config "$base/lecert.conf" status > "$tmp/status.out"
grep -Fq 'key pair:       match' "$tmp/status.out"
grep -Fq 'SAN:            *.example.com, example.com' "$tmp/status.out"
grep -Fq "acme server:    Let's Encrypt (lego default)" "$tmp/status.out"
grep -Fq 'deploy state:   in sync' "$tmp/status.out"
grep -Fq '(2 scripts)' "$tmp/status.out"
"$lecert" --config "$base/lecert.conf" doctor > "$tmp/doctor.out"
grep -Eq 'openssl: +OpenSSL ([3-9]|[1-9][0-9]+)\.' "$tmp/doctor.out"
grep -Fq 'lego version:   4.35.2' "$tmp/doctor.out"

# 摘要丢失时自动补跑部署钩子
rm -f "$digest_file"
"$lecert" --config "$base/lecert.conf" deploy > "$tmp/recover.out"
grep -Fq 'PEM unchanged; ran 2 deploy hooks to match the currently deployed certificate' \
  "$tmp/recover.out"
[[ "$(wc -l < "$tmp/reload.log")" == "2" ]]

# 钩子失败时命令必须失败，且不记录摘要（下次重试）
rm -f "$digest_file"
cp "$hooks/20-reload.sh" "$tmp/20-reload.sh.bak"
cat > "$hooks/20-reload.sh" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod +x "$hooks/20-reload.sh"
if "$lecert" --config "$base/lecert.conf" deploy > "$tmp/hookfail.out" 2> "$tmp/hookfail.err"; then
  echo "expected a failing deploy hook to fail the run" >&2
  exit 1
fi
grep -Fq 'deploy hook failed' "$tmp/hookfail.err"
[[ ! -f "$digest_file" ]]
[[ -f "$pem" ]]
cp "$tmp/20-reload.sh.bak" "$hooks/20-reload.sh"
chmod +x "$hooks/20-reload.sh"
"$lecert" --config "$base/lecert.conf" deploy > "$tmp/retry.out"
grep -Fq 'PEM unchanged; ran 2 deploy hooks' "$tmp/retry.out"
[[ "$(wc -l < "$tmp/reload.log")" == "3" ]]

# 没有钩子时只记录摘要，不报错
mv "$hooks" "$tmp/hooks.bak"
rm -f "$digest_file"
"$lecert" --config "$base/lecert.conf" deploy > "$tmp/nohooks.out"
grep -Fq 'deploy hooks already in sync' "$tmp/nohooks.out"
mv "$tmp/hooks.bak" "$hooks"

# 证书进入续期窗口时 apply 仍然不签发，只提示改用 renew
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$base/lego/certificates/example.com.key" \
  -out "$base/lego/certificates/example.com.crt" \
  -days 20 -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com,DNS:*.example.com" 2>/dev/null
LEGO_ARGS_LOG="$tmp/apply-due.args" "$lecert" --config "$base/lecert.conf" apply > "$tmp/due.out"
grep -Fq 'renewal window' "$tmp/due.out"
[[ ! -f "$tmp/apply-due.args" ]]

# 进入窗口后 renew 才真正调用 lego，并把新证书部署下去
LEGO_ARGS_LOG="$tmp/renew-due.args" "$lecert" --config "$base/lecert.conf" renew \
  > "$tmp/renew-due.out"
grep -Fq 'inside the 30-day renewal window' "$tmp/renew-due.out"
diff -u "$tmp/renew.expected" "$tmp/renew-due.args"
[[ "$(wc -l < "$tmp/reload.log")" == "5" ]]

# PATH 中的 lego 不是 4.x 时，启动预检查必须拒绝
if PATH="$tmp/bin5:$PATH" LEGO_ARGS_LOG="$tmp/lego5.args" \
    "$lecert" --config "$base/lecert.conf" renew > /dev/null 2> "$tmp/lego5.err"; then
  echo "expected lego 5.x to be rejected" >&2
  exit 1
fi
grep -Fq 'lego 4.x required' "$tmp/lego5.err"

# PATH 中的 openssl 版本过低时，启动预检查必须拒绝
if PATH="$tmp/binoldssl:$PATH" \
    "$lecert" --config "$base/lecert.conf" status > /dev/null 2> "$tmp/oldssl.err"; then
  echo "expected openssl 1.1.1 to be rejected" >&2
  exit 1
fi
grep -Fq 'OpenSSL 3.0 or newer is required' "$tmp/oldssl.err"

# 让证书重新进入续期窗口：下面的失败与锁冲突用例需要 renew 真正调用 lego
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$base/lego/certificates/example.com.key" \
  -out "$base/lego/certificates/example.com.crt" \
  -days 5 -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com,DNS:*.example.com" 2>/dev/null

# 续期失败后 status 只刷新观测值，不覆盖 last_success
success_before="$(sed -n 's/^last_success_unix=//p' "$status_file")"
if PATH="$tmp/binfail:$PATH" \
    "$lecert" --config "$base/lecert.conf" renew > /dev/null 2>&1; then
  echo "expected renew to fail" >&2
  exit 1
fi
"$lecert" --config "$base/lecert.conf" status > /dev/null || true
grep -qx "last_success_unix=$success_before" "$status_file"
grep -qx 'last_result_ok=false' "$status_file"

# 串行锁冲突
LEGO_ARGS_LOG="$tmp/lock.args" PATH="$tmp/binslow:$PATH" \
  "$lecert" --config "$base/lecert.conf" renew > "$tmp/lock1.out" 2> "$tmp/lock1.err" &
lock_pid=$!
sleep 0.5
if "$lecert" --config "$base/lecert.conf" deploy > "$tmp/lock2.out" 2> "$tmp/lock2.err"; then
  echo "expected lock conflict" >&2
  kill "$lock_pid" 2>/dev/null || true
  exit 1
fi
grep -Fq 'another lecert instance holds the lock' "$tmp/lock2.err"
wait "$lock_pid" || true

echo "local verification passed"
