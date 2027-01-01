# lecert

`lecert` is a small D CLI that uses [lego](https://go-acme.github.io/lego/) to
obtain and renew Let's Encrypt certificates, then deploys the combined
private-key/certificate PEM to HAProxy.

It currently targets the lego 4.x CLI (the 4.35 release line). lego 5.x changed
to a unified `lego run` command and is not compatible with the command line
built by this version of `lecert`.

It deliberately does **not** implement ACME itself:

```text
lego     ACME, CSR, DNS-01, certificate download
lecert   config, renewal trigger, PEM merge, HAProxy check/reload
systemd  daily renewal timer
```

## Commands

```bash
lecert apply    # first request: lego run + deploy
lecert renew    # lego renew --days N + deploy
lecert deploy   # only merge the current key/chain and reload HAProxy
lecert status   # show resolved paths and whether files exist
```

All commands take `--config FILE`; the default is `/etc/lecert/lecert.conf`.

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
provider = alidns
lego = lego
lego_path = /etc/lecert/lego
haproxy = haproxy
reload_command = systemctl reload haproxy
renew_days = 30
```

Relative paths are resolved against the directory containing the config file.
`cert_file`/`key_file` can override lego's default certificate output names.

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
install -Dm644 systemd/lecert-renew.service /etc/systemd/system/
install -Dm644 systemd/lecert-renew.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now lecert-renew.timer
```

Initial request:

```bash
lecert --config /etc/lecert/lecert.conf apply
```

Daily renewal is handled by the timer. Deployment is idempotent: when the
combined PEM is unchanged, HAProxy is not reloaded.

## Validation

Run the local end-to-end check without lego, cloud credentials, or a running
HAProxy:

```bash
scripts/verify-local.sh
```

It builds the project, runs the unit tests, and uses a fake lego executable to
verify the exact `apply`/`renew` arguments, PEM deployment, idempotency, and
rollback when `haproxy -c` fails.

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

## Safety

- PEM files are written atomically and set to `0600`.
- `haproxy -c` runs before reload.
- If check or reload fails, the previous PEM is restored.
- Certificate and account state stay under `lego_path`.
