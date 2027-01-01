# Usage

## 1. Install lego

Install a pinned lego binary from
<https://github.com/go-acme/lego/releases>. For example, on x86_64 Linux with
lego v4.35.2:

```bash
curl -fsSLO https://github.com/go-acme/lego/releases/download/v4.35.2/lego_v4.35.2_linux_amd64.tar.gz
tar -xzf lego_v4.35.2_linux_amd64.tar.gz
install -m755 lego /usr/local/bin/lego
lego --version
```

Use the matching archive on other architectures. `lecert` calls lego as a child
process and inherits the environment supplied by systemd. Do not install lego
5.x yet: it replaced the separate `renew` command with `lego run`, while this
version of `lecert` targets the lego 4.x command line.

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

## 4. First issuance

```bash
lecert --config /etc/lecert/lecert.conf apply
```

`lecert` runs:

```text
lego --path <lego_path> --email <email> --dns alidns --accept-tos \
     -d example.com -d *.example.com run
```

Then merges `key_file` + `cert_file` into `haproxy_cert`, checks HAProxy and
reloads it.

## 5. Renewal

```bash
systemctl enable --now lecert-renew.timer
```

`lecert renew` runs lego's renewal command with `--days <renew_days>` and
deploys the result. If the combined PEM is unchanged, HAProxy is not reloaded.

The renewal command keeps the account, domain, and DNS challenge arguments:

```text
lego --path <lego_path> --email <email> --dns alidns --accept-tos \
     -d example.com -d *.example.com renew --days <renew_days>
```

## 6. Validation

### Without cloud credentials

Run the local end-to-end check. It builds the project, runs the unit tests, and
uses a fake lego executable, so it does not touch DNS, Let's Encrypt, or
HAProxy:

```bash
scripts/verify-local.sh
```

The script checks the exact `apply` and `renew` arguments, PEM merging and
permissions, idempotent deployment, and restoration of the previous PEM when
`haproxy -c` fails.

### Staging ACME from a non-ECS host

To exercise real DNS-01 issuance without an Aliyun ECS instance RAM role, use a
temporary least-privilege AccessKey pair and Let's Encrypt staging. Keep the
credentials in the environment, never in `lecert.conf`, and use a separate
`lego_path`, test domain, and temporary HAProxy certificate path:

```bash
env -u ALICLOUD_RAM_ROLE \
  ALICLOUD_ACCESS_KEY=... \
  ALICLOUD_SECRET_KEY=... \
  LEGO_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory \
  lecert --config /tmp/lecert-staging.conf apply
```

Staging certificates are not trusted by browsers. Use `haproxy = /bin/true` and
`reload_command = true` in the throwaway staging config if the goal is only to
verify ACME and DNS handling.

### After deployment

```bash
lecert --config /etc/lecert/lecert.conf status
lecert --config /etc/lecert/lecert.conf apply
openssl x509 -in /etc/haproxy/certs/example.com.pem -noout -subject -dates -ext subjectAltName
systemctl start lecert-renew.service
journalctl -u lecert-renew.service -n 100 --no-pager
systemctl list-timers lecert-renew.timer
```

`systemctl start lecert-renew.service` exercises the same code path as the timer.
If the certificate is not due yet, `lecert renew` reports no certificate change
and exits 0 after lego validates the account and challenge arguments.

## Failure behavior

- lego failure: non-zero exit, no certificate deployment.
- missing or invalid PEM: non-zero exit.
- `haproxy -c` failure: restore previous PEM and exit non-zero.
- reload failure: restore previous PEM and exit non-zero.
