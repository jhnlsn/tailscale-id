#!/bin/sh
# Run the end-to-end suite: headscale plus two userspace tailscaled on this
# machine, the tsid binary, and real sshd/ssh. No Docker, no root, and
# nothing talks to Tailscale's services or your own tailnet.
#
#   scripts/e2e.sh [go test flags]
#
# Environment: E2E_CACHE (where headscale and tailscaled are kept),
# E2E_DIR (working directory; keep it short, unix sockets are limited to
# about 100 bytes), E2E_LOG_DIR (write every process log there).
set -eu

HEADSCALE_VERSION=0.29.8
cd "$(dirname "$0")/.."
TS_VERSION=$(go list -m -f '{{.Version}}' tailscale.com)
CACHE=${E2E_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/tsid-e2e}
mkdir -p "$CACHE"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) echo "e2e: unsupported architecture" >&2 && exit 1 ;;
esac

hs_name="headscale_${HEADSCALE_VERSION}_${os}_${arch}"
HEADSCALE_BIN="$CACHE/$hs_name"
if [ ! -x "$HEADSCALE_BIN" ]; then
	base="https://github.com/juanfont/headscale/releases/download/v$HEADSCALE_VERSION"
	echo "e2e: downloading $hs_name"
	curl -fsSL --proto '=https' -o "$HEADSCALE_BIN.part" "$base/$hs_name"
	want=$(curl -fsSL --proto '=https' "$base/checksums.txt" | awk -v f="$hs_name" '$2 == f { print $1 }')
	if command -v sha256sum >/dev/null 2>&1; then
		got=$(sha256sum "$HEADSCALE_BIN.part" | awk '{ print $1 }')
	else
		got=$(shasum -a 256 "$HEADSCALE_BIN.part" | awk '{ print $1 }')
	fi
	if [ -z "$want" ] || [ "$want" != "$got" ]; then
		echo "e2e: checksum mismatch for $hs_name" >&2
		exit 1
	fi
	chmod +x "$HEADSCALE_BIN.part"
	mv "$HEADSCALE_BIN.part" "$HEADSCALE_BIN"
fi

ts_dir="$CACHE/tailscale-$TS_VERSION"
if [ ! -x "$ts_dir/tailscaled" ] || [ ! -x "$ts_dir/tailscale" ]; then
	echo "e2e: building tailscaled $TS_VERSION"
	GOBIN="$ts_dir" go install "tailscale.com/cmd/tailscaled@$TS_VERSION" "tailscale.com/cmd/tailscale@$TS_VERSION"
fi

E2E_DIR=${E2E_DIR:-/tmp}
export HEADSCALE_BIN E2E_DIR
export TAILSCALED_BIN="$ts_dir/tailscaled"
export TAILSCALE_BIN="$ts_dir/tailscale"
exec go test -tags e2e -count=1 -timeout 15m "$@" ./test/e2e/
