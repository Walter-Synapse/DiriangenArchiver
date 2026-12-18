#!/usr/bin/env bash
# Reproducible release packaging script for Diriangen Archiver (Linux)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')"
ARCH="$(uname -m)"
STAGE_DIR="./releases/diriangen-archiver-${VERSION}-linux-${ARCH}"

./build.sh

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/share/applications" "$STAGE_DIR/share/kio/servicemenus" "$STAGE_DIR/share/icons"
cp ./releases/diriangen-gui "$STAGE_DIR/bin/"
cp ./releases/diriangen-cli "$STAGE_DIR/bin/"
cp ./packaging/linux/diriangen-archiver.desktop "$STAGE_DIR/share/applications/"
cp ./packaging/linux/dolphin/diriangen-archiver-servicemenu.desktop "$STAGE_DIR/share/kio/servicemenus/"
cp ./assets/diriangen-icon.png "$STAGE_DIR/share/icons/diriangen-archiver.png"

TARBALL="./releases/diriangen-archiver-${VERSION}-linux-${ARCH}.tar.gz"
tar -czf "$TARBALL" -C ./releases "diriangen-archiver-${VERSION}-linux-${ARCH}"
sha256sum "$TARBALL" > "${TARBALL}.sha256"

echo "Release artifact created: $TARBALL"
cat "${TARBALL}.sha256"

