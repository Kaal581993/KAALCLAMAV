#!/usr/bin/env bash
set -euo pipefail

# Update packaging/homebrew/kaalclamav.rb with a release version and source tarball SHA-256.
VERSION="${1:?usage: $0 <version-without-v> <sha256>}"
SHA256="${2:?usage: $0 <version-without-v> <sha256>}"
FORMULA="$(cd "$(dirname "$0")/.." && pwd)/packaging/homebrew/kaalclamav.rb"

sed -i.bak -E \
  -e "s|archive/refs/tags/v[0-9.]+\.tar\.gz|archive/refs/tags/v${VERSION}.tar.gz|g" \
  -e "s|sha256 \"[0-9a-fA-F]{64}\"|sha256 \"${SHA256}\"|g" \
  "$FORMULA"
rm -f "${FORMULA}.bak"
echo "Updated $FORMULA to v${VERSION} (${SHA256})"
