# Usage

Host requirements: Linux with `flock`, **OpenSSL 3.0+** (`x509 -dateopt
iso_8601`), lego 4.x and systemd. `openssl` and `lego` are resolved from `PATH`
(they are not config keys); every command starts with a preflight that checks
both exist and that the versions match (`openssl` 3.0+, `lego` 4.x), failing with
an actionable error otherwise. All external commands run under built-in timeouts
(lego, openssl checks and deploy hooks).

On hosts that only ship OpenSSL 1.1.1 (CentOS 7/RHEL 8/Aliyun Linux 2), install
OpenSSL 3.0+ in parallel and put its directory first in `PATH`, e.g.
`/opt/openssl3/bin`; the same applies to a lego binary outside the default
`PATH`. For systemd, add `Environment=PATH=/opt/openssl3/bin:/usr/local/bin:/usr/bin:/bin`
to the unit. `lecert` never falls back to parsing `-enddate`, so a clear startup
error is the intended behavior.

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
lego 4.x (tested with 4.35.x); it looks `lego` up in `PATH` and checks
`lego --version` at startup, refusing lego 5.x, which replaced `lego renew` with
`lego run`. `/usr/local/bin` is part of systemd's default `PATH`, so the install
above needs no extra configuration.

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

Give the credentials to lego from the config file, not the unit:

```ini
provider = alidns
alidns.ALICLOUD_RAM_ROLE = lego
```

Every key of the form `<provider>.NAME = value` is stripped of its prefix and
exported to the lego child process only — never to the deploy hooks, and never
printed (`status`/`doctor` list the variable names, not the values). Long-lived
credentials work the same way (`alidns.ALICLOUD_ACCESS_KEY = ...`,
`alidns.ALICLOUD_SECRET_KEY = ...`, or their `_FILE` variants). A key whose
prefix does not match `provider` is a configuration error, so stale credentials
cannot silently survive a provider switch, and the systemd units stay untouched.
Because the file now holds a secret, keep `/etc/lecert/<instance>.conf` at
`0600` (lecert enforces root ownership and no group/other write access).

## 3. Configure

```bash
install -Dm600 lecert.conf.example /etc/lecert/lecert.conf
install -d -m755 /etc/lecert/renewal-hooks
```

Edit the domain and email; DNS credentials go here too, as
`<provider>.NAME = value` (section 2). When running as
root, `lecert.conf` must be owned by `root:root` and not group/world writable.
The lego state directory (`/etc/lecert/lego`) is enforced to `0700`.

The deployed PEM lands in `/etc/lecert/live/<domain>.pem` with `0600`. Anything
that needs the certificate — HAProxy, nginx, a remote copy — is done by a deploy
hook in `/etc/lecert/renewal-hooks/`; see the README for the
`LECERT_PEM`/`LECERT_DOMAIN` environment it receives.

## 4. Issuance flow and credentials

`apply` and `renew` run the same pipeline; only the lego verb differs (`run` vs
`renew`). `lecert` itself never reads ACME or DNS credentials: it only passes
the configured values to lego, and the credentials live in the environment of
the systemd unit.

```text
lecert apply|renew
  ├─ 1 preflight          openssl 3.0+ and lego 4.x, from PATH          (no credentials)
  ├─ 2 lock               flock on state/lecert.lock                     (no credentials)
  ├─ 3 config             /etc/lecert/<instance>.conf, root-owned 0600   (root)
  ├─ 4 lego run|renew ──→ ACME directory over HTTPS
  │                       · account key: generated locally on first use  (lego/accounts)
  │                       · identity: --email + --accept-tos             (no secret)
  │                     ──→ AliDNS API: add _acme-challenge.<domain> TXT
  │                       · RAM role (ALICLOUD_RAM_ROLE) or AK/SK
  │                     ←── CA validates the TXT through public DNS
  │                     ←── certificate + key written by lego           (lego/certificates)
  ├─ 5 PEM build          openssl x509 checks: SAN, dates, key pairing   (no credentials)
  │                       merge key+chain → live/<domain>.pem, 0600      (root)
  ├─ 6 deploy hooks       renewal-hooks/*.sh in file name order          (root + hook's own creds)
  └─ 7 state              state/<instance>.status, deploy.sha256, 0600   (root)
```

| # | Step | Performed by | Credentials / trust needed | Persisted |
|---|---|---|---|---|
| 1 | Preflight | lecert | none; `openssl`/`lego` resolved from `PATH`, versions checked | — |
| 2 | Lock | lecert | none | `state/lecert.lock` |
| 3 | Config | lecert | root; `lecert.conf` must be `root:root` and not group/world writable | `/etc/lecert/<instance>.conf` |
| 4a | ACME account | lego | account private key generated locally; no operator input | `lego/accounts/` (dir `0700`) |
| 4b | ACME transport | lego | HTTPS to `lego_server` (alias such as `letsencrypt`, `letsencrypt-staging`, `buypass`, or a directory URL; default: Let's Encrypt production); TOS accepted by `--accept-tos` | — |
| 4c | DNS-01 write | lego → AliDNS | `ALICLOUD_RAM_ROLE=lego` (STS token from the ECS metadata service) **or** `ALICLOUD_ACCESS_KEY`/`ALICLOUD_SECRET_KEY`; policy from section 2 | `lecert.conf` keys `<provider>.NAME`, injected into the lego process only |
| 4d | Challenge validation | Let's Encrypt | none on this host; the CA resolves `_acme-challenge.<domain>` in **public** DNS | — |
| 5 | Certificate checks + PEM | lecert | none beyond root (`openssl x509 -dateopt iso_8601`) | `live/<domain>.pem` `0600` |
| 6 | Deploy hooks | lecert → root | root; each hook brings its own requirements (write into `/etc/haproxy/certs`, `systemctl reload`, `scp`, …) | `renewal-hooks/*.sh` |
| 7 | Status + digest | lecert | none | `state/<instance>.*` `0600` |

Credential summary:

- **Nothing needs to be prepared for the ACME account.** lego creates the
  account key on first run and reuses it; deleting `lego/` simply registers a
  new account (subject to CA rate limits).
- **The only external secret is DNS access.** For `provider = alidns` that is
  the ECS RAM role (preferred, no key material on disk) or a restricted RAM
  user's AK/SK; both live in `lecert.conf` as `<provider>.NAME = value`, which is
  why that file must be `0600`. Credentials are prefixed per provider, so
  switching `provider` means re-prefixing those keys, never editing the service.
- **Everything else is local root authority**: writing `/etc/lecert`, reading
  the key, running hooks. Hooks that distribute the certificate to a service
  user (e.g. `install -o haproxy -m 640`) make that decision themselves, which
  is why lecert has no owner/permission keys.
- **The certificate's private key never leaves `/etc/lecert`.** Hooks receive
  `$LECERT_PEM` (key + chain) and decide where copies go.

Failure mapping for credential problems:

| Symptom | Likely cause |
|---|---|
| `lego ... no valid zone was found` | domain's NS not delegated to AliDNS, or `provider`/domain mismatch |
| `InvalidAccessKeyId`, `Forbidden.RAM`, `NoPermission` | AK/SK wrong, RAM role not attached, or the policy from section 2 missing |
| challenge stays pending / `DNS problem: NXDOMAIN` | TXT not visible to public resolvers (wrong zone, private DNS, propagation) |
| `too many certificates already issued` | CA rate limit; test against `lego_server` staging instead |

## 5. First issuance

```bash
lecert --config /etc/lecert/lecert.conf apply
```

`lecert` checks `lego --version` and whether a valid certificate already exists.
If a valid certificate with matching key and SAN is present (even one already
inside the renewal window), `apply` skips `lego run` — protecting ACME rate
limits — and only ensures the PEM and deploy hooks are consistent, printing a
hint to use `renew` when the certificate is due. Otherwise it runs:

```text
lego --path /etc/lecert/lego --email <email> --dns alidns --accept-tos \
     -d example.com -d *.example.com run
```

The example above is for `domain = *.example.com`; with `domain = example.com`
the `-d *.example.com` argument is not passed. lego names the resulting files
after the base domain, which is also how lecert derives `live/example.com.pem`.

Then it validates the certificate/key pair, merges key + chain into
`/etc/lecert/live/<base domain>.pem`, and runs the deploy hooks in file name
order.

## 6. Renewal

```bash
systemctl enable --now lecert-renew.timer
```

`lecert renew` decides from the certificate itself: it reads the expiry date
with `openssl` and only calls lego when the remaining lifetime is within
`renew_days`. Outside that window it skips lego entirely (no ACME traffic) and
only re-asserts the merged PEM and the deploy hooks, so a daily timer run is a
cheap no-op. Inside the window it runs lego's renewal command with
`--days <renew_days>` and `--no-random-sleep` (the systemd timer already
randomizes the schedule), then deploys the result. If the combined PEM is
unchanged and the last successful deploy digest matches, the hooks are not run
again.

```text
lego --path /etc/lecert/lego --email <email> --dns alidns --accept-tos \
     -d example.com -d *.example.com renew --days <renew_days> --no-random-sleep
```

When the certificate is missing or invalid, `renew` uses `lego run` instead of
`lego renew`. `renew_days` is the safety margin for retrying a failed renewal
before the certificate expires: it defaults to 15 and is limited to 3..30.

### Changing SANs

lego `renew` merges old certificate domains by default. To remove a domain such
as `*.example.com` after changing `domain = *.example.com` back to
`domain = example.com`, run:

```bash
lecert --config /etc/lecert/lecert.conf renew --force-cert-domains
```

This passes `--force-cert-domains` to lego and forces a new certificate with
exactly the configured domains (`domain`, which already carries the `*.` prefix
when the wildcard is requested).

## 7. Validation

### Without cloud credentials

Run the local end-to-end check. It builds the project, runs the unit tests, and
uses a fake lego executable, so it does not touch DNS, Let's Encrypt, or
HAProxy:

```bash
scripts/verify-local.sh
```

The script checks `--version`, `apply`/`renew` arguments, PEM merging and
permissions, apply idempotency (including a certificate already inside the
renewal window), `status`/`doctor`, lock contention, deploy hook execution and
ordering, hook failure/retry, digest recovery, the no-hooks case, `lego 4.x`
enforcement and the OpenSSL 3.0+ gate. It runs `dub test` with
`LECERT_TEST_STRICT=1`, so a missing OpenSSL 3.0+ fails instead of skipping.

### Staging ACME end-to-end

`scripts/verify-staging.sh` exercises first issuance, unchanged renewal,
SAN-change renewal with `--force-cert-domains`, and `doctor` against Let's
Encrypt staging. Provide a disposable domain, credentials and a deploy hook
target in the environment:

```bash
LECERT_STAGING_DOMAIN=test.example.com \
LECERT_STAGING_EMAIL=admin@example.com \
LECERT_STAGING_HAPROXY_CONFIG=/tmp/staging/haproxy.cfg \
LECERT_STAGING_PEM=/tmp/staging/certs/test.example.com.pem \
LECERT_STAGING_RELOAD='true' \
env -u ALICLOUD_RAM_ROLE ALICLOUD_ACCESS_KEY=... ALICLOUD_SECRET_KEY=... \
  scripts/verify-staging.sh
```

Staging certificates are not trusted by browsers. Keep the throwaway staging
hook minimal (copy the PEM and run `haproxy -c`) if the goal is only to verify
ACME and DNS handling.

The script sets `lego_server = letsencrypt-staging` in the generated config
(lego has no `LEGO_SERVER` environment variable, so relying on the environment
would silently hit production). Override it with `LECERT_STAGING_LEGO_SERVER`
(an alias or a URL) and the binary path with `LECERT_STAGING_LEGO`.

### After deployment

```bash
lecert --config /etc/lecert/lecert.conf status
lecert --config /etc/lecert/lecert.conf doctor
openssl x509 -in /etc/lecert/live/example.com.pem -noout -subject -dates -ext subjectAltName
systemctl start lecert-renew.service
journalctl -u lecert-renew.service -n 100 --no-pager
systemctl list-timers lecert-renew.timer
```

`status` and `doctor` print expiry, SAN, key pairing, deploy digest state, hook
list and last success/failure, and exit non-zero on any real problem. Being
inside the renewal window only prints a `warning:` line and keeps the exit code
0, so the daily status is not permanently red during the renewal window.
`status`/`doctor` never touch `last_success_unix`/`last_failure_unix`, so a
manual check cannot hide a failing renewal.
`systemctl start lecert-renew.service` exercises the same code path as the timer.

## 8. Multiple instances

For more than one certificate, install `systemd/lecert-renew@.service`,
`systemd/lecert-fail@.service` and `systemd/lecert-renew@.timer`, then create one
config per instance under `/etc/lecert/<instance>.conf`. Nothing else needs to be
configured: each instance derives its own state files from its file name
(`state/<instance>.status`, `state/<instance>.deploy.sha256`, and the PEM in
`live/<domain>.pem`), and `lecert-fail@<instance>.service` reads
`state/<instance>.status`. Enable it:

```bash
systemctl enable --now lecert-renew@site2.timer
```

Failures are reported through `lecert-fail@site2.service`, which logs the status
of `lecert-renew@site2.service` and `/etc/lecert/state/site2.status`.

Because each instance keeps its deploy hooks in the shared
`renewal-hooks` directory, hooks that belong to one instance must guard
on `$LECERT_DOMAIN` (or `$LECERT_CONFIG`) and exit 0 for the others.

Each config issues one certificate for one base domain, plus `*.domain` when
`domain` is written with the `*.` prefix. A second, unrelated domain needs its
own instance (its own `/etc/lecert/<instance>.conf`).

## 9. Release artifacts

`scripts/release.sh` builds the executable, generates `SHA256SUMS`, packages
`target/release/lecert-<version>.tar.gz` with its `.sha256`, and optionally
creates a `v<version>` git tag (`TAG=1`). The version comes from `dub.json`, not
from a hardcoded string. LDC builds dynamically link `libphobos` and
`libdruntime`; either install the matching runtime on target hosts or produce a
static build with `-linker=bfd --linker-gc-sections` / a statically linked LDC
toolchain and verify with `ldd target/lecert`.

`scripts/build_rpm.sh` and `scripts/build_deb.sh` produce native packages in
`target/` using the same version and release build. Both install the binary at
`/usr/bin/lecert`, install the single-instance systemd units, create
`/etc/lecert/renewal-hooks` if absent, and generate `/etc/lecert/lecert.conf`
(`0600`) only when absent; existing configuration and hooks are untouched during
upgrades and removals. See
[`scripts/README.md`](../scripts/README.md) for package prerequisites and layout.

## Failure behavior

- `openssl`/`lego` missing from `PATH`, OpenSSL older than 3.0, LibreSSL, or lego
  not 4.x: exit 1 from the startup preflight, before any certificate work.
- lego failure or timeout: non-zero exit, no certificate deployment.
- missing/invalid/expired PEM, key mismatch or SAN mismatch: non-zero exit.
- deploy hook failure or timeout: exit non-zero; the deployed PEM is kept and
  the digest is not recorded, so the next run retries the hooks.
- concurrent modifying command: exit 3 with a clear lock error.
- renewal failure: `lecert-fail.service` (or `lecert-fail@<instance>.service`)
  logs it, and `state/<instance>.status` records `last_failure_unix` and
  `last_error` for monitoring.
- inside the renewal window but still valid: reported as a warning, not a
  failure; `deploy` keeps working so the current certificate can always be
  re-deployed.
- a failure to record the deploy digest after successful hooks is logged as a
  warning only; the deployed PEM is not rolled back, because the hooks have
  already applied the new certificate.
