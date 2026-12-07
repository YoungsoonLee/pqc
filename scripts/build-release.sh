#!/usr/bin/env bash
# Build release archives and checksums for every supported platform.
#
#   scripts/build-release.sh v0.3.1 dist
set -euo pipefail

version="${1:?usage: build-release.sh <version tag> <output dir>}"
out="${2:?usage: build-release.sh <version tag> <output dir>}"
platforms=(darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64)

root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$out"
out="$(cd "$out" && pwd)"

for p in "${platforms[@]}"; do
  os="${p%/*}"
  arch="${p#*/}"
  name="pqc_${version}_${os}_${arch}"
  ext=""
  [ "$os" = windows ] && ext=".exe"
  stage="$out/$name"
  mkdir -p "$stage"
  (cd "$root" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$stage/pqc$ext" ./cmd/pqc)
  cp "$root/LICENSE" "$root/README.md" "$root/README.ko.md" "$stage/"
  (
    cd "$out"
    if [ "$os" = windows ]; then
      zip -qr "$name.zip" "$name"
    else
      tar czf "$name.tar.gz" "$name"
    fi
    rm -rf "$name"
  )
done

(cd "$out" && sha256sum pqc_* > checksums.txt 2>/dev/null || shasum -a 256 pqc_* > checksums.txt)
ls -l "$out"
