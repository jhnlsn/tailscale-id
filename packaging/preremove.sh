#!/bin/sh
# On removal (not upgrade), unwire sshd before the binary goes away.
# deb passes "remove", rpm passes 0; apk runs this only on removal and
# passes a version.
set -e
case "${1:-}" in
upgrade | deconfigure | failed-upgrade | 1 | 2) exit 0 ;;
esac
/usr/local/bin/tsid uninstall || echo "warning: tsid uninstall failed; check sshd's AuthorizedKeysCommand" >&2
