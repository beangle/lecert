# lecert

`lecert` is a small D CLI that uses [lego](https://go-acme.github.io/lego/) to
obtain and renew Let's Encrypt certificates, merges the private key and chain
into a fixed-path PEM, and hands it to deploy hooks (`renewal-hooks/*.sh`)
so that HAProxy, nginx or any other consumer can be reloaded without lecert
knowing about it.

It currently targets the lego 4.x CLI (the 4.35 release line) and checks
`lego --version` before any issuance or renewal. lego 5.x is not compatible.

**OpenSSL 3.0+ is required.** Certificate preflight parses
`openssl x509 -dateopt iso_8601`, which OpenSSL 1.1.1 and LibreSSL do not
support. `openssl` and `lego` are resolved from `PATH` (they are not config
keys); every command starts with a preflight that checks both exist and that
`openssl` is 3.0+ and `lego` is 4.x, failing with an actionable error (exit code
1) otherwise. Install OpenSSL 3.0+ where it comes first in `PATH` (systemd's
default `PATH` already includes `/usr/local/bin`).

It deliberately does **not** implement ACME itself:

```text
lego     ACME, CSR, DNS-01, certificate download
lecert   config, renewal trigger, PEM merge, deploy hooks, diagnostics
hooks    copy the PEM wherever the service needs it and reload that service
systemd  daily renewal timer and failure alert
```

## Commands

```bash
lecert apply    # first request: deploy, and run lego only when no valid cert exists
lecert renew    # lego renew --days N + deploy (--force-cert-domains for SAN changes)
lecert deploy   # only merge the current key/chain and run the deploy hooks if needed
lecert status   # certificate diagnostics, deploy state and last failure
lecert doctor   # full diagnostics: certificate, deploy state and tool versions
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

See [lecert.conf.example](lecert.conf.example). Only per-environment values are
configurable:

```text
domain                     # required; *.domain also requests the wildcard
email                      # required
provider = alidns
lego_server = letsencrypt  # alias or full directory URL; default LE production
renew_days = 15            # 3..30, days before expiry that renew reissues
```

The certificate always contains the base domain; `domain = *.example.com`
additionally requests the one-level wildcard, while `domain = example.com`
issues a plain single-name certificate.

`lego_server` takes an alias (so the file shows which CA is used) or a full
`http(s)://` directory URL:

| value | ACME directory |
|---|---|
| `letsencrypt` (default) | `https://acme-v02.api.letsencrypt.org/directory` |
| `letsencrypt-staging` | `https://acme-staging-v02.api.letsencrypt.org/directory` |
| `buypass` | `https://api.buypass.com/acme/directory` |
| `zerossl` | `https://acme.zerossl.com/v2/DV90` |
| `google` | `https://dv.acme-v02.api.pki.goog/directory` |

Anything else must start with `http://` or `https://` and is passed through
verbatim. ZeroSSL and Google require External Account Binding, which lecert does
not pass to lego yet; Let's Encrypt and Buypass work with `lego_server` alone.

`openssl` (3.0+) and `lego` (4.x) are **not** configured: both are looked up in
`PATH` and checked at startup. If they live outside the default `PATH` (for
example OpenSSL 3.0+ in `/opt/openssl3/bin`, or lego in `/opt/lego`), make that
directory visible to the service, e.g. `Environment=PATH=/opt/openssl3/bin:/usr/local/bin:/usr/bin:/bin`
in the systemd unit.

Everything else lives at a fixed path derived from the config file's directory
(`/etc/lecert` in production), so it cannot drift between hosts:

```text
lego/                        lego account and certificate state (0700)
lego/certificates/<base>.crt|.key
live/<base>.pem              merged key + chain handed to the hooks (0600)
renewal-hooks/*.sh           deploy hooks, executed in file name order
state/<instance>.status      monitoring state (0600)
state/<instance>.deploy.sha256
state/lecert.lock
```

`<instance>` is the config file name without its extension, so
`/etc/lecert/site2.conf` uses `state/site2.status`. Relative paths, state file
locations, certificate ownership/mode and HAProxy-specific reload settings are
no longer configurable: the hooks own everything that happens after the PEM is
written.

When running as root, the config file must be owned by root and not
group/world writable; the lego state directory is enforced to `0700`.

## Deploy hooks

After the merged PEM is written to `live/<domain>.pem`, `lecert` runs every
`renewal-hooks/*.sh` in file name order with the normal environment plus:

```text
LECERT_CONFIG    path to the config file in use
LECERT_DOMAIN    the base domain
LECERT_DOMAINS   all SANs of this certificate (space separated)
LECERT_CERT      lego's certificate chain
LECERT_KEY       lego's private key
LECERT_PEM       the merged PEM to deploy
```

A non-zero exit (or a hook that exceeds its timeout) fails the run and leaves
the digest unrecorded, so the next `deploy`/`renew` retries the hooks. The PEM is
not rolled back: a hook may already have distributed it, and rolling back the
local file would desynchronise disk and the running service. Stale hooks are
never skipped — when the digest is missing (e.g. the process was killed between
the PEM write and the hooks), the next run re-runs them.

Example HAProxy hook, `/etc/lecert/renewal-hooks/10-haproxy.sh`:

```bash
#!/bin/sh
set -eu
install -Dm640 -o haproxy -g haproxy "$LECERT_PEM" /etc/haproxy/certs/example.com.pem
haproxy -c -f /etc/haproxy/haproxy.cfg
systemctl reload haproxy
```

Failed hooks are visible in the journal and in `state/<instance>.status`
(`last_failure_unix`, `last_error`).

## DNS credentials

Credentials live in the config file itself, prefixed with the provider name, so
switching providers never touches the systemd units:

```ini
provider = alidns
alidns.ALICLOUD_RAM_ROLE = lego
# or long-lived credentials:
# alidns.ALICLOUD_ACCESS_KEY = LTAI...
# alidns.ALICLOUD_SECRET_KEY = ...
```

`lecert` strips the `<provider>.` prefix and passes the variables to the lego
child process only (not to the deploy hooks), and prints just their names in
`status`/`doctor`. A key whose prefix does not match `provider` is rejected, so
stale credentials cannot survive a provider change. For an ECS instance RAM
role, attach a role named `lego` with a least-privilege policy for Alibaba Cloud
DNS and set `alidns.ALICLOUD_RAM_ROLE = lego` as above; no AccessKey is needed
then. Variable names are the ones lego's plugins expect (`ALICLOUD_*` for
`provider = alidns`, `CF_DNS_API_TOKEN` for `cloudflare`, …), and every name
also has a `_FILE` variant if you prefer pointing at a file.

Because this file may now contain a secret, keep it `0600 root:root` (lecert
enforces root ownership and no group/other write access).

The step-by-step pipeline (preflight, ACME account key, DNS-01 write, PEM build,
hooks, state) with the credential used at each step and a failure-to-cause table
is in [docs/usage.md](docs/usage.md#4-issuance-flow-and-credentials).

## Install

```bash
dub build --build=release-nobounds --compiler=ldc2
install -Dm755 target/lecert /usr/bin/lecert
install -Dm600 lecert.conf.example /etc/lecert/lecert.conf
install -d -m755 /etc/lecert/renewal-hooks
install -Dm644 systemd/lecert-renew.service systemd/lecert-fail.service \
  systemd/lecert-renew@.service systemd/lecert-fail@.service \
  systemd/lecert-renew.timer systemd/lecert-renew@.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now lecert-renew.timer
```

`openssl` (3.0+) and `lego` (4.x) must be reachable through the service's
`PATH`; verify with `sudo -u root env PATH=/usr/local/bin:/usr/bin:/bin openssl version`
and `lego --version`, or set `Environment=PATH=...` in the unit.

To build native packages instead:

```bash
./scripts/build_rpm.sh          # target/lecert-<version>-<release>.x86_64.rpm
./scripts/build_deb.sh          # target/lecert_<version>-1_amd64.deb
```

Packages install `/usr/bin/lecert`, create `/etc/lecert/renewal-hooks` if
absent, and generate `/etc/lecert/lecert.conf` (`0600`) only when it is missing;
both are preserved on upgrade and removal. The packages install the systemd
units for the single default instance without enabling the timer; configure the
file and run
`systemctl enable --now lecert-renew.timer` afterwards. See
[scripts/README.md](scripts/README.md) for build prerequisites and details.

For more than one certificate, install the `lecert-renew@.service`,
`lecert-renew@.timer` and `lecert-fail@.service` templates from the source tree
plus `/etc/lecert/<name>.conf`.

Initial request:

```bash
lecert --config /etc/lecert/lecert.conf apply
```

Daily renewal is handled by the timer. Deployment is idempotent: when the merged
PEM is unchanged and the last successful deploy digest matches, the hooks do not
run again. If the digest is missing (e.g. the process was killed between the PEM
write and the hooks), the next run performs a catch-up deploy.

## Validation

Run the local end-to-end check without lego, cloud credentials, or a running
HAProxy:

```bash
scripts/verify-local.sh
```

It builds the project, runs the unit tests in strict mode, and uses a fake lego
executable to verify `--version`, `apply`/`renew` arguments, PEM deployment and
permissions, apply idempotency (including a due certificate), diagnostics,
lock contention, deploy hook execution/ordering/failure/retry, digest recovery,
the no-hooks case, `lego 4.x` enforcement, and the OpenSSL 3.0+ gate.

For a real staging ACME check, see [docs/usage.md](docs/usage.md) and
`scripts/verify-staging.sh` (staging is selected with the `lego_server` key, so
it cannot accidentally hit the production directory).

### Development on Windows

Runtime deployment targets Linux, but `dub build` and `dub test` work on
Windows with **LDC2** (recommended, e.g. 1.43.0). `dub test` really compiles
`test/` (the `unittest` configuration in `dub.json` adds it to `sourcePaths`);
before that fix the test directory was silently excluded and "all unit tests
passed" meant nothing.

With LDC2 and OpenSSL 3.0+ available on Windows, run the full local suite:

```bash
export LECERT_OPENSSL=/c/path/to/openssl.exe  # PowerShell: $env:LECERT_OPENSSL="C:\path\to\openssl.exe"
export LECERT_TEST_STRICT=1
dub build --force --compiler=ldc2
dub test --force --compiler=ldc2
```

`LECERT_OPENSSL` only tells the tests where OpenSSL 3.0+ lives: the tests put its
directory at the front of `PATH`, so the code under test resolves `openssl` the
same way production does.

What runs on Windows:

- config parsing/validation, lego argument building and version parsing, SAN and
  timestamp parsing, renewal-window logic, atomic writes, the execution lock,
  and the process runner (exit codes and timeouts).
- with OpenSSL 3.0+ on `PATH` or via `LECERT_OPENSSL`: certificate
  issuance/parsing, SAN/key-pair/validity checks, and deploy end-to-end tests.
- POSIX-only code paths (including `flock`, `0700`/`0600` permissions and the
  symlink test) can be compile-checked for Linux with
  `ldc2 -mtriple=x86_64-pc-linux-gnu -unittest -Isrc -Itest -J. -o- -c ...`,
  but must be executed on Linux.

What is skipped on Windows (printed as `SKIP ...`, or failed when
`LECERT_TEST_STRICT=1`):

- certificate issuance/parsing and deploy end-to-end tests when OpenSSL 3.0+ is
  unavailable (`openssl version` must report 3.0 or newer).
- `0700`/`0600` permission assertions and the symlink test are POSIX-only.
- fake `lego` executables are shell scripts, so `checkLegoVersion`'s process
  test runs on Linux only.

Known Windows-only limitation: with DMD 2.114, `dub` passes `-m64`, which
breaks child-process stdout/stderr capture on Windows (even Phobos' `execute()`
returns empty output), so OpenSSL detection and deploy hook error output can be
missing there. Use LDC2 on Windows; this does not affect Linux.

CI (`.github/workflows/ci.yml`) runs the full suite on Ubuntu with OpenSSL 3.0+
and `LECERT_TEST_STRICT=1`.

After installing on a real host, verify the first issuance and the timer path:

```bash
lecert --config /etc/lecert/lecert.conf status
lecert --config /etc/lecert/lecert.conf apply
openssl x509 -in /etc/lecert/live/example.com.pem -noout -subject -dates -ext subjectAltName
systemctl start lecert-renew.service
journalctl -u lecert-renew.service -n 100 --no-pager
systemctl list-timers lecert-renew.timer
```

`renew` may report no certificate change when the certificate is not yet due;
that is still a successful check as long as the service exits 0.

## Monitoring

`state/<instance>.status` (default `/etc/lecert/state/lecert.status`, `0600`)
records `last_success_unix`, `last_failure_unix`, `last_result_unix`,
`last_result_ok`, `last_error`, `cert_days_left`, `cert_valid`,
`deploy_digest_match`, `not_after`, and `sans`.

Only the modifying commands (`apply`, `renew`, `deploy`) update
`last_success_unix`/`last_failure_unix`/`last_result_ok`. `status` and `doctor`
refresh the observational fields only, so a manual health check can never mask a
failing renewal.

`lecert status` / `lecert doctor` exit non-zero on any real problem (missing,
expired or mismatched certificate, SAN mismatch, deploy digest out of sync).
Being inside the renewal window is reported as a `warning:` line and does **not**
change the exit code — otherwise the daily status would fail for the whole
renewal window.

The status file is fixed at `0600 root:root` and is no longer configurable; a
monitoring agent that cannot read it should alert on the systemd unit result
(and on `lecert status` exit codes) instead.

`lecert-renew.service` has `OnFailure=lecert-fail.service` (the template uses
`lecert-fail@%i.service`) to log failures via syslog.

## Safety

- PEM files are written via unique `O_CREAT|O_EXCL|O_NOFOLLOW` temp files at
  `0600`, `fsync`ed, `rename`d, with parent directory `fsync`; systemd uses
  `UMask=0077`.
- lego state lives in a `0700` directory; lego 4.x is required.
- OpenSSL 3.0+ is required and checked before anything else runs.
- Certificate parsing, private-key pairing, SAN match and validity are checked
  before the PEM is written.
- Deploy hooks run only after a validated PEM is in place, and their failure is
  propagated as a non-zero exit with the digest left unrecorded (so the hooks
  are retried). The PEM is intentionally not rolled back: hooks may already have
  distributed it, and rolling back the local file would desynchronise disk and
  the running service.
- Commands have internal timeouts (a timed-out child is killed) and an exclusive
  execution lock; conflicts exit with code 3.
- A timed-out hook or lego run kills the direct child only, so keep hooks short
  and free of long-lived grandchildren.
