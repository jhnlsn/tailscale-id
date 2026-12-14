#!/bin/sh
# Collect what system.sh and container.sh need into OUTDIR.
#
#   goreleaser release --snapshot --clean --skip=sign,publish
#   test/installer/artifacts.sh OUTDIR [amd64|arm64]
set -eu

out=${1:?usage: artifacts.sh OUTDIR [amd64|arm64]}
arch=${2:-$(uname -m)}
case "$arch" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) echo "artifacts: unsupported architecture: $arch" >&2 && exit 1 ;;
esac

cd "$(dirname "$0")/../.."
mkdir -p "$out"
tarball=tsid_0.0.0-test_linux_$arch.tar.gz
cp "dist/$tarball" dist/checksums.txt scripts/install.sh test/installer/system.sh test/installer/container.sh "$out/"
for f in LICENSE THIRD_PARTY_NOTICES; do
	if ! tar -tzf "$out/$tarball" | grep -qx "$f"; then
		echo "artifacts: $tarball has no $f" >&2
		exit 1
	fi
done

hs_version=$(sed -n 's/^HEADSCALE_VERSION=//p' scripts/e2e.sh)
hs_name=headscale_${hs_version}_linux_$arch
base=https://github.com/juanfont/headscale/releases/download/v$hs_version
curl -fsSL --proto '=https' -o "$out/headscale" "$base/$hs_name"
want=$(curl -fsSL --proto '=https' "$base/checksums.txt" | awk -v f="$hs_name" '$2 == f { print $1 }')
if command -v sha256sum >/dev/null 2>&1; then
	got=$(sha256sum "$out/headscale" | awk '{ print $1 }')
else
	got=$(shasum -a 256 "$out/headscale" | awk '{ print $1 }')
fi
if [ -z "$want" ] || [ "$want" != "$got" ]; then
	echo "artifacts: checksum mismatch for $hs_name" >&2
	exit 1
fi
chmod +x "$out/headscale"

# A private GOPATH puts the binaries in a known place whether or not this is
# a cross build (go install refuses GOBIN for those).
ts_version=$(go list -m -f '{{.Version}}' tailscale.com)
modcache=$(go env GOMODCACHE)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
GOPATH=$tmp GOMODCACHE=$modcache GOBIN='' CGO_ENABLED=0 GOOS=linux GOARCH=$arch \
	go install "tailscale.com/cmd/tailscaled@$ts_version" "tailscale.com/cmd/tailscale@$ts_version"
for bin in tailscaled tailscale; do
	cp "$(find "$tmp/bin" -type f -name "$bin")" "$out/$bin"
done
