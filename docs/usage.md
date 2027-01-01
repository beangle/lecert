# Usage

Host requirements: Linux with `flock`, **OpenSSL 3.0+** (`x509 -dateopt
iso_8601`; `openssl version` is checked on every command and older versions are
rejected with an actionable error), and systemd. All external commands are
subject to the configured timeouts.

On hosts that only ship OpenSSL 1.1.1 (CentOS 7/RHEL 8/Aliyun Linux 2), install
OpenSSL 3.x in parallel and point the `openssl` config key at it, e.g.
`openssl = /opt/openssl3/bin/openssl`. `lecert` never falls back to parsing
`-enddate`, so a clear startup error is the intended behavior.

## 1. Install lego 4.x (with checksum verification)

Download a pinned lego binary from
<https://github.com/go-acme/lego/releases>. For example, on x86_64 Linux with
lego v4.35.2:

```bash
curl -fsSLO https://github.com/go-acme/lego/releases/download/v4.35.2/lego_v4.35.2_linux_amd64.tar.gz
curl -fsSLO https://github.com/go-acme/lego/releases/download/v4.35.2/checksums.txt
grep 'lego_v4.35.2_linux_amd64.tar.gz' checksums.txt | sha256sum -c -
tar -xzf lego_v4.35.2_linux_amd64.tar.gz
install -m755 lego /usr/local/bin/lego
lego --version
```

Use the matching archive on other architectures. Verify `checksums.txt` itself
against the release signature (`checksums.txt.sig` / `checksums.txt.pem` when
published) or the GitHub release assets before trusting it. `lecert` requires
lego 4.x (tested with 4.35.x); it checks `lego --version` before `apply`/`renew`
and refuses lego 5.x, which replaced `lego renew` with `lego run`.

## 2. Attach the ECS RAM role

Create a RAM role for ECS and allow only the DNS operations needed by lego:

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "alidns:DescribeDomains",
        "alidns:DescribeDomainRecords",
        "alidns:DescribeDomainRecordInfo",
        "alidns:AddDomainRecord",
        "alidns:UpdateDomainRecord",
        "alidns:DeleteDomainRecord"
      ],
      "Resource": "*"
    }
  ]
}
```

Attach it to the ECS instance and verify the metadata service:

```bash
curl http://100.100.100.200/latest/meta-data/ram/security-credentials/
```

## 3. Configure

```bash
install -Dm640 lecert.conf.example /etc/lecert/lecert.conf
```

Edit the domain, email and HAProxy paths. Do not put AccessKeys in this file.
When running as root, `lecert.conf` must be owned by `root:root` and not
group/world writable. `lego_path` is enforced to `0700`.

If HAProxy runs as a non-root user, set `cert_owner`/`cert_group` (and
`cert_mode`, e.g. `0640`) so the deployed PEM remains readable after reload.

## 4. First issuance

```bash
lecert --config /etc/lecert/lecert.conf apply
```

`lecert` checks `lego --version` and whether a valid certificate already exists.
If a valid certificate with matching key and SAN is present (even one already
inside the renewal window), `apply` skips `lego run` — protecting ACME rate
limits — and only ensures the PEM and HAProxy reload state are consistent,
printing a hint to use `renew` when the certificate is due. Otherwise it runs:

```text
lego --path <lego_path> --email <email> --dns alidns --accept-tos \
     -d example.com -d *.example.com run
```

Then it validates the certificate/key pair, merges `key_file` + `cert_file` into
`haproxy_cert`, checks HAProxy, reloads it, and confirms HAProxy is healthy.

## 5. Renewal

```bash
systemctl enable --now lecert-renew.timer
```

`lecert renew` runs lego's renewal command with `--days <renew_days>` and
`--no-random-sleep` (the systemd timer already randomizes the schedule), then
deploys the result. If the combined PEM is unchanged and the last successful
reload digest matches, HAProxy is not reloaded.

```text
lego --path <lego_path> --email <email> --dns alidns --accept-tos \
     -d example.com -d *.example.com renew --days <renew_days> --no-random-sleep
```

`renew_days` is limited to 1..30 to avoid triggering renewal on every daily run.

### Changing SANs

lego `renew` merges old certificate domains by default. To remove a domain such
as `*.example.com` after setting `wildcard = false`, run:

```bash
lecert --config /etc/lecert/lecert.conf renew --force-cert-domains
```

This passes `--force-cert-domains` to lego and forces a new certificate with
exactly the configured domains. `force_cert_domains = true` in the config makes
this the default. Adding domains via `extra_domains` works with normal renewal.

## 6. Validation

### Without cloud credentials

Run the local end-to-end check. It builds the project, runs the unit tests, and
uses a fake lego executable, so it does not touch DNS, Let's Encrypt, or
HAProxy:

```bash
scripts/verify-local.sh
```

The script checks `--version`, `apply`/`renew` arguments, PEM merging and
permissions, apply idempotency (including a certificate already inside the
renewal window), `status`/`doctor`, lock contention, timeouts, reload recovery,
empty `reload_command`, restoration of the previous PEM when `haproxy -c` fails,
`lego 4.x` enforcement and the OpenSSL 3.0 gate. It runs `dub test` with
`LECERT_TEST_STRICT=1`, so a missing OpenSSL 3.x fails instead of skipping.

### Staging ACME end-to-end

`scripts/verify-staging.sh` exercises first issuance, unchanged renewal,
SAN-change renewal with `--force-cert-domains`, and `doctor` against Let's
Encrypt staging. Provide a disposable domain and credentials in the environment:

```bash
LECERT_STAGING_DOMAIN=test.example.com \
LECERT_STAGING_EMAIL=admin@example.com \
LECERT_STAGING_HAPROXY_CONFIG=/tmp/staging/haproxy.cfg \
LECERT_STAGING_HAPROXY_CERT=/tmp/staging/certs/test.example.com.pem \
LECERT_STAGING_RELOAD='true' \
env -u ALICLOUD_RAM_ROLE ALICLOUD_ACCESS_KEY=... ALICLOUD_SECRET_KEY=... \
  scripts/verify-staging.sh
```

Staging certificates are not trusted by browsers. Use `haproxy = /bin/true` and
a no-op `reload_command` in the throwaway staging config if the goal is only to
verify ACME and DNS handling.

The script sets `lego_server` to the Let's Encrypt staging directory in the
generated config (lego has no `LEGO_SERVER` environment variable, so relying on
the environment would silently hit production). Override it with
`LECERT_STAGING_LEGO_SERVER` and the binary path with `LECERT_STAGING_LEGO`.

### After deployment

```bash
lecert --config /etc/lecert/lecert.conf status
lecert --config /etc/lecert/lecert.conf doctor
openssl x509 -in /etc/haproxy/certs/example.com.pem -noout -subject -dates -ext subjectAltName
systemctl start lecert-renew.service
journalctl -u lecert-renew.service -n 100 --no-pager
systemctl list-timers lecert-renew.timer
```

`status` and `doctor` print expiry, SAN, key pairing, HAProxy check result,
reload digest state and last success/failure, and exit non-zero on any real
problem. Being inside the renewal window only prints a `warning:` line and keeps
the exit code 0, so the daily status is not permanently red during the renewal
window. `status`/`doctor` never touch `last_success_unix`/`last_failure_unix`,
so a manual check cannot hide a failing renewal.
`systemctl start lecert-renew.service` exercises the same code path as the timer.

## 7. Multiple instances

For more than one certificate, install `systemd/lecert-renew@.service`,
`systemd/lecert-fail@.service` and `systemd/lecert-renew@.timer`, create one
config per instance under `/etc/lecert/<instance>.conf` (each with its own
`lego_path`, `haproxy_cert`, `reload_state_file`, `status_file`, and
`lock_file`), then enable:

```bash
systemctl enable --now lecert-renew@site2.timer
```

Failures are reported through `lecert-fail@site2.service`, which logs the status
of `lecert-renew@site2.service` and `/etc/lecert/site2.status`.

`extra_domains` adds additional SANs (including wildcards such as
`*.alt.example.com`) to a single certificate without needing a separate systemd
instance.

## 8. Release artifacts

`scripts/release.sh` builds the executable, generates `SHA256SUMS`, packages
`dist/lecert-<version>.tar.gz` with its `.sha256`, and optionally creates a
`v<version>` git tag (`TAG=1`). The version comes from `dub.json`, not from a
hardcoded string. LDC builds dynamically link `libphobos` and `libdruntime`;
either install the matching runtime on target hosts or produce a static build
with `-linker=bfd --linker-gc-sections` / a statically linked LDC toolchain and
verify with `ldd target/lecert`.

## Failure behavior

- OpenSSL older than 3.0 (or LibreSSL): exit 1 before any certificate work.
- lego failure or timeout: non-zero exit, no certificate deployment.
- missing/invalid/expired PEM, key mismatch or SAN mismatch: non-zero exit.
- `haproxy -c`, reload, or health check failure: restore previous PEM and exit non-zero.
- concurrent modifying command: exit 3 with a clear lock error.
- renewal failure: `lecert-fail.service` (or `lecert-fail@<instance>.service`)
  logs it, and `status_file` records `last_failure_unix` and `last_error` for
  monitoring.
- inside the renewal window but still valid: reported as a warning, not a
  failure; `deploy` keeps working so the current certificate can always be
  re-deployed.
- a failure to record the reload digest after a successful reload is logged as a
  warning only; the deployed PEM is not rolled back, because HAProxy is already
  running the new certificate.
