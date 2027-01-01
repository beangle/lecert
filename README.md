# lecert

`lecert` is a small D CLI that uses [lego](https://go-acme.github.io/lego/) to
obtain and renew Let's Encrypt certificates, then deploys the combined
private-key/certificate PEM to HAProxy.

It currently targets the lego 4.x CLI (the 4.35 release line) and checks
`lego --version` before any issuance or renewal. lego 5.x is not compatible.

**OpenSSL 3.0+ is required.** Certificate preflight parses
`openssl x509 -dateopt iso_8601`, which OpenSSL 1.1.1 and LibreSSL do not
support. Every command checks `openssl version` at startup and fails with an
actionable error (exit code 1) when the version is too old; install OpenSSL 3.x
or point the `openssl` config key at one.

It deliberately does **not** implement ACME itself:

```text
lego     ACME, CSR, DNS-01, certificate download
lecert   config, renewal trigger, PEM merge, HAProxy check/reload, diagnostics
systemd  daily renewal timer and failure alert
```

## Commands

```bash
lecert apply    # first request: deploy, and run lego only when no valid cert exists
lecert renew    # lego renew --days N + deploy (--force-cert-domains for SAN changes)
lecert deploy   # only merge the current key/chain and reload HAProxy if needed
lecert status   # certificate diagnostics, reload state and last failure
lecert doctor   # full diagnostics including lego version and HAProxy check
lecert version  # print version from dub.json
```

`apply` refuses to issue a new certificate when a valid one already exists, so
it never consumes ACME issuance quota twice. If that certificate is already
inside the renewal window, `apply` still skips issuance and tells you to run
`renew`. `deploy` accepts any still-valid certificate, including one inside the
renewal window, so a failed renewal never blocks re-deploying the current cert.

All commands take `--config FILE`; the default is `/etc/lecert/lecert.conf`
(or `$LECERT_CONFIG`). Modifying commands (`apply`, `renew`, `deploy`) take an
exclusive non-blocking lock (`flock` on Linux); conflicts exit with code 3.

## Configuration

See [lecert.conf.example](lecert.conf.example). Required keys:

```text
domain
email
haproxy_config
haproxy_cert
```

Optional defaults:

```text
wildcard = false
extra_domains =
provider = alidns
lego = /usr/local/bin/lego
lego_server =                      # e.g. the Let's Encrypt staging directory
lego_path = /etc/lecert/lego
openssl = openssl
shell = /bin/sh
haproxy = haproxy
haproxy_check_args =
reload_command = systemctl reload haproxy
health_command = systemctl is-active haproxy
renew_days = 30
force_cert_domains = false
lego_timeout = 600
check_timeout = 30
reload_timeout = 120
cert_owner =                        # empty: keep the current owner
cert_group =                        # empty: keep the current group
cert_mode = 0600
status_owner =                      # empty: keep the current owner
status_group =                      # empty: keep the current group
status_mode = 0600
reload_state_file = <lego_path>/lecert-reload.sha256
status_file = <lego_path>/lecert-status.txt
lock_file = <dir(lego_path)>/lecert.lock
```

Relative paths are resolved against the directory containing the config file.
`cert_file`/`key_file` can override lego's default certificate output names.
`haproxy_config` accepts multiple whitespace-separated paths (one `-f` each).
`extra_domains` accepts wildcards (`*.alt.example.com`) in addition to plain
names. When running as root, the config file must be owned by root and not
group/world writable; `lego_path` is enforced to `0700`.

## Aliyun ECS credentials

Use an ECS instance RAM role instead of long-lived AccessKeys. Attach a role
named `lego` with a least-privilege policy for Alibaba Cloud DNS, then run the
systemd unit with:

```ini
Environment=ALICLOUD_RAM_ROLE=lego
```

No `ALICLOUD_ACCESS_KEY` or secret file is needed.

## Install

```bash
dub build --build=release-nobounds --compiler=ldc2
install -Dm755 target/lecert /usr/local/bin/lecert
install -Dm640 lecert.conf.example /etc/lecert/lecert.conf
install -Dm644 systemd/lecert-renew.service systemd/lecert-fail.service \
  systemd/lecert-renew@.service systemd/lecert-fail@.service \
  systemd/lecert-renew.timer systemd/lecert-renew@.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now lecert-renew.timer
```

Use the `lecert-renew@<name>.service`/`.timer` template plus
`/etc/lecert/<name>.conf` to run more than one certificate on a host; failures
are reported through the matching `lecert-fail@<name>.service`.

Initial request:

```bash
lecert --config /etc/lecert/lecert.conf apply
```

Daily renewal is handled by the timer. Deployment is idempotent: when the
combined PEM is unchanged and the last successful reload digest matches,
HAProxy is not reloaded. If the digest is missing (e.g. process killed between
rename and reload), the next run performs a catch-up reload.

## Validation

Run the local end-to-end check without lego, cloud credentials, or a running
HAProxy:

```bash
scripts/verify-local.sh
```

It builds the project, runs the unit tests in strict mode, and uses a fake lego
executable to verify `--version`, `apply`/`renew` arguments, PEM deployment and
permissions, apply idempotency (including a due certificate), diagnostics,
lock contention, timeouts, reload recovery, empty `reload_command`, rollback
when `haproxy -c` fails, `lego 4.x` enforcement, and the OpenSSL 3.0 gate.

For a real staging ACME check, see [docs/usage.md](docs/usage.md) and
`scripts/verify-staging.sh` (staging is selected with the `lego_server` key, so
it cannot accidentally hit the production directory).

### Development on Windows

Runtime deployment targets Linux, but `dub build` and `dub test` work on
Windows with DMD. `dub test` really compiles `test/` (the `unittest`
configuration in `dub.json` adds it to `sourcePaths`); before that fix the test
directory was silently excluded and "all unit tests passed" meant nothing.

What runs on Windows:

- config parsing/validation, lego argument building and version parsing, SAN and
  timestamp parsing, renewal-window logic, atomic writes, the execution lock,
  and the process runner (exit codes and timeouts).

What is skipped on Windows (printed as `SKIP ...`, or failed when
`LECERT_TEST_STRICT=1`):

- certificate issuance/parsing and deploy end-to-end tests need **OpenSSL 3.x**
  (`openssl version` must report 3.x; set `LECERT_OPENSSL` to point at one).
- `0700`/`0600` permission assertions and the symlink test are POSIX-only.
- fake `lego` executables are shell scripts, so `checkLegoVersion`'s process
  test runs on Linux only.

Known Windows-only limitation: capturing a child process's stdout/stderr is
unreliable in some environments (even Phobos' `execute()` returns empty output),
so error messages from `haproxy -c` may be empty there. This does not affect
Linux.

CI (`.github/workflows/ci.yml`) runs the full suite on Ubuntu with OpenSSL 3.x
and `LECERT_TEST_STRICT=1`.

After installing on a real host, verify the first issuance and the timer path:

```bash
lecert --config /etc/lecert/lecert.conf status
lecert --config /etc/lecert/lecert.conf apply
openssl x509 -in /etc/haproxy/certs/example.com.pem -noout -subject -dates -ext subjectAltName
systemctl start lecert-renew.service
journalctl -u lecert-renew.service -n 100 --no-pager
systemctl list-timers lecert-renew.timer
```

`renew` may report no certificate change when the certificate is not yet due;
that is still a successful check as long as the service exits 0.

## Monitoring

`status_file` (default `/etc/lecert/lego/lecert-status.txt`, `0600`) records
`last_success_unix`, `last_failure_unix`, `last_result_unix`, `last_result_ok`,
`last_error`, `cert_days_left`, `cert_valid`, `reload_digest_match`,
`not_after`, and `sans`.

Only the modifying commands (`apply`, `renew`, `deploy`) update
`last_success_unix`/`last_failure_unix`/`last_result_ok`. `status` and `doctor`
refresh the observational fields only, so a manual health check can never mask a
failing renewal.

`lecert status` / `lecert doctor` exit non-zero on any real problem (missing,
expired or mismatched certificate, SAN mismatch, reload digest out of sync,
`haproxy -c` failure). Being inside the renewal window is reported as a
`warning:` line and does **not** change the exit code — otherwise the daily
status would fail for the whole renewal window.

For a monitoring agent that cannot read root-owned files, set the permission
explicitly instead of chmod-ing by hand:

```ini
status_owner = node_exporter
status_group = node_exporter
status_mode = 0644
```

`lecert-renew.service` has `OnFailure=lecert-fail.service` (the template uses
`lecert-fail@%i.service`) to log failures via syslog.

## Safety

- PEM files are written via unique `O_CREAT|O_EXCL|O_NOFOLLOW` temp files at
  `0600` (or configured `cert_mode`), `fsync`ed, `rename`d, with parent directory
  `fsync`; systemd uses `UMask=0077`.
- lego state lives in a `0700` directory; lego 4.x is required.
- OpenSSL 3.0+ is required and checked before anything else runs.
- Certificate parsing, private-key pairing, SAN match and validity are checked
  before deployment; `haproxy -c` and a reload health check run before commit.
- If check, reload, or health confirmation fails, the previous PEM is restored.
  A failure to record the reload digest after a successful reload only logs a
  warning, because rolling back the PEM at that point would desynchronise disk
  and HAProxy.
- Commands have configurable timeouts (a timed-out child is killed) and an
  exclusive execution lock; conflicts exit with code 3.
- Timed-out shell commands (`reload_command`, `health_command`) kill the direct
  child only, so keep them short and free of long-lived grandchildren.
