#!/bin/sh
# Run inside a throwaway distribution container: install the packages the
# image lacks, then run system.sh. There is no init system here, so this
# covers the installer on each distribution's userland; the service manager
# paths need a booted machine.
#
#   docker run --rm -v "$PWD/art:/art:ro" debian:12 sh /art/container.sh
#
# /art holds container.sh, system.sh and system.sh's artifacts.
set -eu

if command -v apt-get >/dev/null 2>&1; then
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq
	apt-get install -qq -y --no-install-recommends openssh-server openssh-client curl ca-certificates >/dev/null
elif command -v dnf >/dev/null 2>&1; then
	dnf install -q -y openssh-server openssh-clients tar gzip shadow-utils util-linux >/dev/null
elif command -v apk >/dev/null 2>&1; then
	apk add -q openssh curl
elif command -v pacman >/dev/null 2>&1; then
	pacman -Syu --noconfirm --needed openssh curl >/dev/null
else
	echo "unknown distribution" >&2
	exit 1
fi

exec env TSID_DISPOSABLE=1 sh /art/system.sh /art
