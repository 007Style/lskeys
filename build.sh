#!/usr/bin/env bash
# build.sh — cross-compile for macOS / Linux / Windows and package release assets
# Usage: ./build.sh [--local]   (--local: build for this machine only)
set -euo pipefail

TOOL="$(basename "$PWD")"
VERSION="$(grep -m1 'const version' main.go | sed -E 's/.*"([^"]+)".*/\1/')"
DIST="dist"

# ── Targets ──
TARGETS="darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64"
if [ "${1:-}" = "--local" ]; then TARGETS="$(go env GOOS)/$(go env GOARCH)"; fi

rm -rf "$DIST"; mkdir -p "$DIST"
for t in $TARGETS; do
  os="${t%/*}"; arch="${t#*/}"; ext=""; [ "$os" = windows ] && ext=".exe"
  name="$TOOL-$VERSION-$os-$arch"
  stage="$DIST/$name"; mkdir -p "$stage"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w" -o "$stage/$TOOL$ext" .
  cp README.md LICENSE "$stage/"
  if [ "$os" = windows ]; then (cd "$DIST" && zip -qr "$name.zip" "$name"); else (cd "$DIST" && tar -czf "$name.tar.gz" "$name"); fi
  rm -rf "$stage"
  echo "built $name"
done
(cd "$DIST" && shasum -a 256 *.zip *.tar.gz > SHA256SUMS.txt 2>/dev/null || shasum -a 256 * > SHA256SUMS.txt)
echo "── done: $DIST ──"
