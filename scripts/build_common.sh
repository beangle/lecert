#!/usr/bin/env bash
# Shared helpers for RPM/DEB packaging: clean release build and version lookup.

lecert_prepare_release_build() {
  local root="${LECERT_HOME:?LECERT_HOME not set}"
  cd "$root" || exit 1
  echo "lecert: dub clean ..."
  dub clean || true
  echo "lecert: removing build artifacts from target/ ..."
  mkdir -p "$root/target"
  find "$root/target" -mindepth 1 -maxdepth 1 \
    ! -name '*.rpm' ! -name '*.deb' ! -name 'release' -exec rm -rf -- {} +
  echo "lecert: dub build --build=release-nobounds --compiler=ldc2"
  dub build --build=release-nobounds --compiler=ldc2
}

lecert_version() {
  local root="${LECERT_HOME:?LECERT_HOME not set}"
  local version
  version="$(sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    "$root/dub.json" | head -n 1)"
  if [ -z "$version" ]; then
    echo "lecert: could not determine version from dub.json" >&2
    return 1
  fi
  printf '%s\n' "$version"
}

lecert_fcheck() {
  local -a missing=()
  local cmd
  for cmd in "$@"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done
  if ((${#missing[@]} > 0)); then
    echo "==========================================================" >&2
    echo "Missing commands on your system: ${missing[*]}" >&2
    echo "==========================================================" >&2
    return 1
  fi
}
