#!/bin/sh
# Restart a configured agent so an upgrade takes effect. A fresh install
# does nothing until `tsid install` is run.
set -e
if [ -d /run/systemd/system ]; then
	systemctl try-restart tsid.service 2>/dev/null || true
elif command -v rc-service >/dev/null 2>&1 && [ -x /etc/init.d/tsid ]; then
	rc-service --ifstarted tsid restart || true
fi
if [ ! -e /etc/tsid/config.toml ]; then
	echo "tsid installed. Set it up with: sudo /usr/local/bin/tsid install --server (or --client, as your user)"
fi
