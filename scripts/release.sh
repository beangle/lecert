#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"

version="$(python3 -c 'import json;print(json.load(open("dub.json"))["version"])')"
LECERT_TEST_STRICT=1 dub test --force --compiler=ldc2
dub build --force --build=release-nobounds --compiler=ldc2

release_dir="$repo_dir/target/release"
out="$release_dir/lecert-$version"
rm -rf -- "$out"
mkdir -p "$out"
install -m755 target/lecert "$out/lecert"
cp LICENSE README.md docs/usage.md lecert.conf.example "$out/"
cp systemd/*.service systemd/*.timer "$out/"
(cd "$out" && sha256sum lecert > SHA256SUMS)
tar -czf "$release_dir/lecert-$version.tar.gz" \
  -C "$release_dir" "lecert-$version"
(cd "$release_dir" && \
  sha256sum "lecert-$version.tar.gz" > "lecert-$version.tar.gz.sha256")

echo "release artifacts in target/release/ (version $version)"
if [[ "${TAG:-0}" == "1" ]]; then
  git tag -a "v$version" -m "lecert $version"
  echo "created tag v$version (push with: git push origin v$version)"
fi
