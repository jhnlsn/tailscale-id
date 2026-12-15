#!/bin/sh
# tsid installer: https://github.com/jhnlsn/tailscale-id
#
#   curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sudo sh -s -- --server
#   curl -fsSL https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh | sh -s -- --client
#
# This script only does what has to happen before the tsid binary exists:
# detect the platform, download and verify a release, and install the binary
# to /usr/local/bin/tsid owned by root. Everything else is `tsid install`,
# which is Go code with tests. Read it before running it: download it, look,
# then `sh install.sh --dry-run`.
#
# The whole script is wrapped in main(), called on the last line, so a
# truncated download can't run half a script.

set -eu

REPO="jhnlsn/tailscale-id"
# Replaced with the release tag by the release workflow. When unreplaced
# (running from a checkout), the latest release is used.
RELEASE_VERSION="__TSID_VERSION__"
# sshd only runs AuthorizedKeysCommand from a root-owned path, so change
# this only for testing.
BIN_DIR="${TSID_BIN_DIR:-/usr/local/bin}"
BIN="$BIN_DIR/tsid"

say() { printf 'tsid-install: %s\n' "$*"; }
warn() { printf 'tsid-install: warning: %s\n' "$*" >&2; }
die() {
	printf 'tsid-install: error: %s\n' "$*" >&2
	exit 1
}

usage() {
	cat <<'EOF'
Usage: install.sh [--server | --client] [options]

  --server              Install the server role (machine runs sshd). Needs root.
  --client              Install the client role for the invoking user.
  --version vX.Y.Z      Install this release (default: the release this script came from).
  --shadow              Server: collect grants without wiring sshd.
  --local-user NAME     Server: accept your own Tailscale devices for NAME.
  --targets tag:a,tag:b Tags of peers the client contacts.
  --dry-run             Print every action without doing it.
  --uninstall           Run `tsid uninstall` and remove the binary.
  --purge               With --uninstall, also remove configuration.
  -h, --help            Show this help.

Environment: TSID_ROLE, TSID_VERSION, TSID_SHADOW=1, TSID_TARGETS,
TSID_DRY_RUN=1, TSID_BASE_URL (download from a mirror or CI artifacts
instead of GitHub Releases).
EOF
}

is_true() {
	case "${1:-}" in
	1 | true | yes | TRUE | YES) return 0 ;;
	*) return 1 ;;
	esac
}

# run prints a command in dry-run mode and runs it otherwise.
run() {
	if [ "$DRY_RUN" = 1 ]; then
		printf '[dry-run] %s\n' "$*"
	else
		"$@"
	fi
}

detect_platform() {
	os=$(uname -s | tr '[:upper:]' '[:lower:]')
	case "$os" in
	linux | darwin | freebsd) ;;
	*) die "unsupported OS: $os (tsid supports Linux, macOS and FreeBSD)" ;;
	esac
	arch=$(uname -m)
	case "$arch" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	armv7* | armv8l) arch=armv7 ;;
	*) die "unsupported architecture: $arch" ;;
	esac
	OS=$os
	ARCH=$arch
}

need() {
	command -v "$1" >/dev/null 2>&1 || die "$1 is required but not installed"
}

detect_tools() {
	if command -v curl >/dev/null 2>&1; then
		FETCH=curl
	elif command -v wget >/dev/null 2>&1; then
		FETCH=wget
	else
		die "curl or wget is required"
	fi
	need tar
	if command -v sha256sum >/dev/null 2>&1; then
		SHA=sha256sum
	elif command -v shasum >/dev/null 2>&1; then
		SHA="shasum -a 256"
	elif command -v sha256 >/dev/null 2>&1; then
		SHA="sha256 -r"
	else
		die "sha256sum or shasum is required"
	fi
}

# fetch URL FILE downloads over HTTPS (or file:// for local testing).
fetch() {
	case "$1" in
	https://* | file://*) ;;
	*) die "refusing to download from a non-HTTPS URL: $1" ;;
	esac
	if [ "$FETCH" = curl ]; then
		curl -fsSL --proto '=https,file' --tlsv1.2 -o "$2" "$1"
	else
		case "$1" in
		file://*) cp "${1#file://}" "$2" ;;
		*) wget -q --https-only -O "$2" "$1" ;;
		esac
	fi
}

# latest_version asks GitHub which tag "latest" points at.
latest_version() {
	url="https://github.com/$REPO/releases/latest"
	if [ "$FETCH" = curl ]; then
		loc=$(curl -fsSI "$url" | tr -d '\r' | sed -n 's/^[Ll]ocation: .*\/tag\/\(.*\)$/\1/p' | tail -n 1)
	else
		loc=$(wget -q --server-response --max-redirect=0 -O /dev/null "$url" 2>&1 | tr -d '\r' | sed -n 's/^ *[Ll]ocation: .*\/tag\/\(.*\)$/\1/p' | tail -n 1)
	fi
	[ -n "$loc" ] || die "could not determine the latest release; pass --version"
	printf '%s' "$loc"
}

check_tailscale() {
	ts=""
	if command -v tailscale >/dev/null 2>&1; then
		ts=tailscale
	elif [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ]; then
		ts=/Applications/Tailscale.app/Contents/MacOS/Tailscale
	fi
	if [ -z "$ts" ]; then
		msg="Tailscale is not installed. Install it first: https://tailscale.com/download"
		if [ "$DRY_RUN" = 1 ]; then warn "$msg"; else die "$msg"; fi
		return
	fi
	if ! "$ts" status >/dev/null 2>&1; then
		msg="Tailscale is installed but not connected. Run \`tailscale up\` first."
		if [ "$DRY_RUN" = 1 ]; then warn "$msg"; else die "$msg"; fi
	fi
}

# cosign_verify checks checksums.txt against its Sigstore bundle. cosign 2.x
# needs to be told the bundle uses the new format; 3.x does it by default.
cosign_verify() {
	for flag in "" --new-bundle-format; do
		# shellcheck disable=SC2086 # an empty flag must vanish
		cosign verify-blob "$1/checksums.txt" $flag \
			--bundle "$1/checksums.txt.sigstore.json" \
			--certificate-identity-regexp "^https://github.com/$REPO/.github/workflows/release.yml@refs/tags/v" \
			--certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 && return 0
	done
	return 1
}

verify() {
	dir=$1
	file=$2
	want=$(awk -v f="$file" '$2 == f || $2 == "*"f { print $1 }' "$dir/checksums.txt")
	[ -n "$want" ] || die "$file is not listed in checksums.txt"
	got=$(cd "$dir" && $SHA "$file" | awk '{ print $1 }')
	[ "$want" = "$got" ] || die "checksum mismatch for $file (expected $want, got $got)"
	say "checksum OK for $file"
	if command -v cosign >/dev/null 2>&1 && [ -f "$dir/checksums.txt.sigstore.json" ]; then
		cosign_verify "$dir" ||
			die "cosign signature verification of checksums.txt failed"
		say "cosign signature OK"
	else
		say "cosign not found; the checksum guards against corruption only. To check the signature too:"
		say "  gh attestation verify $file --repo $REPO"
	fi
}

uninstall() {
	[ -x "$BIN" ] || die "$BIN not found; nothing to uninstall"
	purge=""
	if [ "$PURGE" = 1 ]; then purge="--purge"; fi
	dry=""
	if [ "$DRY_RUN" = 1 ]; then dry="--dry-run"; fi
	if [ "$(id -u)" = 0 ]; then
		if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
			# Remove the invoking user's client parts as that user first.
			sudo -u "$SUDO_USER" -H "$BIN" uninstall $purge $dry || true
		fi
		"$BIN" uninstall $purge $dry
		run rm -f "$BIN"
	else
		"$BIN" uninstall $purge $dry
		say "removing system-wide parts and the binary with sudo"
		sudo "$BIN" uninstall $purge $dry
		run sudo rm -f "$BIN"
	fi
	say "done"
}

main() {
	ROLE="${TSID_ROLE:-}"
	VERSION="${TSID_VERSION:-}"
	SHADOW=0
	is_true "${TSID_SHADOW:-}" && SHADOW=1
	DRY_RUN=0
	is_true "${TSID_DRY_RUN:-}" && DRY_RUN=1
	TARGETS="${TSID_TARGETS:-}"
	LOCAL_USER=""
	UNINSTALL=0
	PURGE=0
	while [ $# -gt 0 ]; do
		case "$1" in
		--server) ROLE=server ;;
		--client) ROLE=client ;;
		--version)
			[ $# -ge 2 ] || die "--version needs a value"
			VERSION=$2
			shift
			;;
		--version=*) VERSION=${1#--version=} ;;
		--shadow) SHADOW=1 ;;
		--local-user)
			if [ $# -lt 2 ] || [ -z "$2" ]; then die "--local-user needs a value"; fi
			LOCAL_USER=$2
			shift
			;;
		--targets)
			[ $# -ge 2 ] || die "--targets needs a value"
			TARGETS=$2
			shift
			;;
		--targets=*) TARGETS=${1#--targets=} ;;
		--dry-run) DRY_RUN=1 ;;
		--uninstall) UNINSTALL=1 ;;
		--purge) PURGE=1 ;;
		-h | --help)
			usage
			exit 0
			;;
		*) die "unknown option: $1 (see --help)" ;;
		esac
		shift
	done

	if [ "$UNINSTALL" = 1 ]; then
		uninstall
		return
	fi

	detect_platform
	detect_tools

	if [ -z "$ROLE" ]; then
		if [ "$OS" = linux ] && { command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; }; then
			ROLE=server
		else
			ROLE=client
		fi
		say "no role given; using --$ROLE (pass --server or --client to choose)"
	fi
	case "$ROLE" in
	server | client) ;;
	*) die "role must be server or client, got: $ROLE" ;;
	esac

	SUDO=""
	if [ "$(id -u)" != 0 ]; then
		if [ "$ROLE" = server ]; then
			die "--server needs root: pipe to \`sudo sh -s -- --server\`"
		fi
		command -v sudo >/dev/null 2>&1 || die "sudo is required to install $BIN"
		SUDO=sudo
	fi

	check_tailscale

	if [ -z "$VERSION" ]; then
		case "$RELEASE_VERSION" in
		__TSID_*) VERSION="" ;;
		*) VERSION=$RELEASE_VERSION ;;
		esac
	fi
	if [ -z "$VERSION" ] && [ -z "${TSID_BASE_URL:-}" ]; then
		VERSION=$(latest_version)
	fi
	case "$VERSION" in
	v*) ;;
	"") ;;
	*) VERSION="v$VERSION" ;;
	esac
	NUM=${VERSION#v}
	if [ -n "${TSID_BASE_URL:-}" ]; then
		BASE=${TSID_BASE_URL%/}
		[ -n "$NUM" ] || NUM=snapshot
	else
		BASE="https://github.com/$REPO/releases/download/$VERSION"
	fi
	TARBALL="tsid_${NUM}_${OS}_${ARCH}.tar.gz"
	say "installing tsid ${VERSION:-$NUM} ($OS/$ARCH) as $ROLE from $BASE"

	if [ "$DRY_RUN" = 1 ]; then
		printf '[dry-run] download %s/%s and %s/checksums.txt\n' "$BASE" "$TARBALL" "$BASE"
		printf '[dry-run] verify the SHA-256 checksum (and cosign signature if cosign is installed)\n'
		printf '[dry-run] %s install -m 0755 -o root -g 0 tsid %s\n' "$SUDO" "$BIN"
	else
		TMP=$(mktemp -d 2>/dev/null || mktemp -d -t tsid)
		trap 'rm -rf "$TMP"' EXIT INT TERM
		fetch "$BASE/$TARBALL" "$TMP/$TARBALL"
		fetch "$BASE/checksums.txt" "$TMP/checksums.txt"
		fetch "$BASE/checksums.txt.sigstore.json" "$TMP/checksums.txt.sigstore.json" 2>/dev/null || true
		verify "$TMP" "$TARBALL"
		tar -xzf "$TMP/$TARBALL" -C "$TMP" tsid
		$SUDO mkdir -p "$BIN_DIR"
		$SUDO install -m 0755 -o root -g 0 "$TMP/tsid" "$BIN"
		say "installed $BIN ($("$BIN" version))"
	fi

	set -- "--$ROLE"
	if [ "$SHADOW" = 1 ]; then set -- "$@" --shadow; fi
	if [ -n "$LOCAL_USER" ]; then set -- "$@" --local-user "$LOCAL_USER"; fi
	if [ -n "$TARGETS" ]; then set -- "$@" --targets "$TARGETS"; fi
	if [ "$DRY_RUN" = 1 ]; then set -- "$@" --dry-run; fi

	if [ "$DRY_RUN" = 1 ] && [ ! -x "$BIN" ]; then
		printf '[dry-run] %s install %s\n' "$BIN" "$*"
		return
	fi
	if [ "$ROLE" = client ] && [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
		# The client role belongs to the person who ran sudo.
		sudo -u "$SUDO_USER" -H "$BIN" install "$@"
	else
		"$BIN" install "$@"
	fi
}

main "$@"
