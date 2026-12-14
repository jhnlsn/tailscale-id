#!/bin/sh
# Write the licenses of everything compiled into the released binaries: the Go
# standard library and each module tsid links on the platforms listed below,
# which match .goreleaser.yaml. goreleaser runs this before building.
#
#   scripts/third-party-notices.sh OUTFILE    (relative to the repository root)
set -eu

out=${1:?usage: third-party-notices.sh OUTFILE}
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for platform in linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 freebsd/amd64 freebsd/arm64; do
	GOOS=${platform%/*} GOARCH=${platform#*/} GOARM=7 CGO_ENABLED=0 go list -deps \
		-f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}|{{$.Dir}}{{end}}{{end}}' \
		./cmd/tsid >>"$tmp/packages"
done
LC_ALL=C sort -u "$tmp/packages" >"$tmp/sorted"

# Some modules carry extra licenses beside individual packages, so look in
# every directory from each linked package up to its module's root.
while IFS='|' read -r mod version root dir; do
	while :; do
		for file in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
			case $file in *.go) continue ;; esac
			if [ -f "$file" ]; then
				printf '%s|%s|%s|%s\n' "$mod" "$version" "${file#"$root"/}" "$file"
			fi
		done
		if [ "$dir" = "$root" ]; then
			break
		fi
		dir=$(dirname "$dir")
	done
done <"$tmp/sorted" >"$tmp/found"
LC_ALL=C sort -u "$tmp/found" >"$tmp/files"

awk -F'|' '
	NR == FNR { licensed[$1] = 1; next }
	!($1 in licensed) { print "third-party-notices: no license file for " $1; missing = 1 }
	END { exit missing }
' "$tmp/files" "$tmp/sorted" >&2

goroot=$(go env GOROOT)
golicense=$goroot/LICENSE
if [ ! -f "$golicense" ]; then
	golicense=$goroot/../LICENSE # Homebrew keeps it one level up
fi

section() {
	printf '\n%s\n%s\n\n' "================================================================================" "$1"
	cat "$2"
}

{
	echo "tsid includes the following third-party software."
	section "Go standard library and runtime" "$golicense"
	while IFS='|' read -r mod version name file; do
		section "$mod $version: $name" "$file"
	done <"$tmp/files"
} >"$tmp/notices"
mv "$tmp/notices" "$out"
