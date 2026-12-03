#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${GO_BIN:-$(command -v go || echo /tmp/go/bin/go)}"
VERSION="${VERSION:-v1.0.0}"
export GOPATH="${GOPATH:-/tmp/gopath}"
export GOCACHE="${GOCACHE:-/tmp/gocache}"

cd "$ROOT_DIR"
mkdir -p dist

echo "==> Running unit tests..."
"$GO_BIN" test -v ./...

LDFLAGS="-s -w -X velox-booster/internal/version.Current=${VERSION}"

echo "==> Building Windows amd64 executable (VeloxBooster.exe ${VERSION})..."
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$GO_BIN" build -ldflags="$LDFLAGS" -o dist/VeloxBooster.exe .
cp scripts/run-as-admin.bat dist/run-as-admin.bat

echo "==> Building Linux amd64 executable..."
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 "$GO_BIN" build -ldflags="$LDFLAGS" -o dist/velox-booster-linux-amd64 .

SB_ZIP="${SINGBOX_WIN_ZIP:-/tmp/sb-win.zip}"
if [ -f "$SB_ZIP" ]; then
  echo "==> Packaging Portable (with sing-box.exe + libcronet.dll) and Lite Windows ZIPs..."
  "$GO_BIN" run ./scripts/package_portable.go \
    -version "$VERSION" \
    -exe dist/VeloxBooster.exe \
    -bat scripts/run-as-admin.bat \
    -readme README.md \
    -singbox-zip "$SB_ZIP" \
    -out-dir dist
else
  echo "==> Packaging Lite Windows ZIP (set SINGBOX_WIN_ZIP to bundle sing-box.exe)..."
  "$GO_BIN" run ./scripts/package_portable.go \
    -version "$VERSION" \
    -exe dist/VeloxBooster.exe \
    -bat scripts/run-as-admin.bat \
    -readme README.md \
    -out-dir dist
fi

ls -lh dist/
