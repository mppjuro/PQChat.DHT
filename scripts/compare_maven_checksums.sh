#!/usr/bin/env bash
# Compare candidate metadata pins with both Maven Central and the configured mirror.
# This never writes the Gradle verification file or executes downloaded artifacts.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for path in "$@"; do
  [[ "$path" =~ ^[a-zA-Z0-9._/-]+$ && "$path" != *..* && "$path" != /* ]] || exit 2
  curl -fsS --proto '=https' --retry 3 --max-time 60 \
    "https://repo.maven.apache.org/maven2/$path" -o "$tmp/central"
  curl -fsS --proto '=https' --retry 3 --max-time 60 \
    "https://maven-central.storage-download.googleapis.com/maven2/$path" -o "$tmp/mirror"
  test -s "$tmp/central"
  cmp "$tmp/central" "$tmp/mirror"
  printf '%s  %s\n' "$(sha256sum "$tmp/central" | cut -d' ' -f1)" "$path"
done
