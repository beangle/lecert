# Build and packaging scripts

| Script | Purpose |
|--------|---------|
| `build_rpm.sh` | Build a binary RPM under `target/` (requires `rpmbuild >= 4.14`, `fakeroot`, `rpm`, `dub`, `ldc2`) |
| `build_deb.sh` | Build a binary DEB under `target/` (requires `dpkg-deb`, `fakeroot`, `dub`, `ldc2`) |
| `build_common.sh` | Shared clean release build, version lookup and command checks |
| `release.sh` | Build the standalone tarball under `target/release/` |
| `verify-local.sh` | Local end-to-end verification without cloud credentials |
| `verify-staging.sh` | Real ACME staging verification |

Build commands:

```bash
./scripts/build_rpm.sh          # optional arg: RPM release, e.g. 2
./scripts/build_deb.sh          # optional arg: DEB revision, default 1
```

Both package scripts perform a clean full build. Each run does `dub clean`,
removes build/staging artifacts from `target/` while preserving existing
`.rpm`/`.deb` outputs and `target/release/`, and rebuilds with
`dub build --build=release-nobounds --compiler=ldc2`.

The package version comes from `dub.json`, matching `lecert version` and
`scripts/release.sh`. Output files are written to `target/`:

- `lecert-<version>-<release>.x86_64.rpm`
- `lecert_<version>-<revision>_amd64.deb`

Package layout:

- `/usr/bin/lecert`
- `/usr/share/lecert/lecert.conf.default`
- `/usr/lib/systemd/system/lecert-fail.service`
- `/usr/lib/systemd/system/lecert-renew.service`
- `/usr/lib/systemd/system/lecert-renew.timer`

The first install creates `/etc/lecert/renewal-hooks` if absent and generates
`/etc/lecert/lecert.conf` (`0600`) from the default template only when it does
not exist. Neither the configuration nor existing hooks are tracked by the
package, so upgrades and removals preserve them. The renewal timer is installed
but not enabled automatically; configure `lecert.conf` and install hooks first,
then run:

```bash
systemctl enable --now lecert-renew.timer
```

The packages depend on `openssl`; install `lego` 4.x separately as described
in the main README and `docs/usage.md`.
