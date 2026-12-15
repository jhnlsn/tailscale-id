#!/bin/sh
# Full install test on a DISPOSABLE Linux machine, run as root. It changes
# sshd's configuration, creates users and installs services.
#
# It starts headscale and two userspace tailscaled on this machine (one for
# the "server" side, on the default LocalAPI socket, and one for a "laptop"),
# then installs tsid with scripts/install.sh and checks that real sshd
# accepts a login through AuthorizedKeysCommand.
#
# Usage: TSID_DISPOSABLE=1 system.sh ARTIFACT_DIR
# ARTIFACT_DIR holds: install.sh, tsid_<ver>_linux_<arch>.tar.gz,
# checksums.txt, headscale, tailscaled, tailscale.
# TSID_VERSION must match the tarball name (default v0.0.0-test).
set -eu
# RHEL-family sudo leaves /usr/local/bin off PATH.
PATH=/usr/local/bin:$PATH
export PATH
# GitHub's runners set these, and they must not reach the test users.
unset XDG_CONFIG_HOME XDG_STATE_HOME

[ "${TSID_DISPOSABLE:-}" = 1 ] || {
	echo "refusing to run: this modifies the system. Set TSID_DISPOSABLE=1 on a throwaway machine." >&2
	exit 1
}
[ "$(id -u)" = 0 ] || {
	echo "must run as root" >&2
	exit 1
}
ART=$(cd "$1" && pwd)
VERSION=${TSID_VERSION:-v0.0.0-test}
W=/tmp/tsid-system
if [ -e /usr/local/bin/tsid ] || [ -e /home/tester/tsid ]; then
	echo "refusing to run: an earlier run left state behind; use a fresh machine" >&2
	exit 1
fi
rm -rf "$W"
mkdir -p "$W/server" "$W/laptop" "$W/hs"
chmod 0755 "$W"

step() { printf '\n=== %s\n' "$*"; }
ok() { printf 'ok: %s\n' "$*"; }
# What sshd is configured to do and who it will believe, for a failed run.
diagnose() {
	echo "---- sshd key configuration" >&2
	"${SSHD:-/usr/sbin/sshd}" -T 2>/dev/null | grep -Ei '^(authorizedkeys|loglevel|usepam|pubkey)' >&2
	ls -l /etc/ssh/sshd_config.d >&2 2>/dev/null
	grep -rn '^[[:space:]]*AuthorizedKeys' /etc/ssh/sshd_config /etc/ssh/sshd_config.d >&2 2>/dev/null
	ls -ld / /usr /usr/local /usr/local/bin /usr/local/bin/tsid >&2 2>/dev/null
	if id tsid >/dev/null 2>&1 && [ -x /usr/local/bin/tsid ]; then
		echo "---- tsid authorized-keys tester" >&2
		as_tsid /usr/local/bin/tsid authorized-keys tester >&2
		echo "---- processes running as tsid" >&2
		ps -o pid,ppid,etime,args -u tsid >&2 2>/dev/null
		echo "---- ssh -v" >&2
		SSH_DEBUG=-v login web true >&2 2>&1
	fi
	return 0
}
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	diagnose || true
	for f in "$W"/*.log /var/log/tsid.log; do
		[ -f "$f" ] && {
			echo "---- $f" >&2
			tail -n 25 "$f" >&2
		}
	done
	command -v journalctl >/dev/null 2>&1 && journalctl -u tsid -u ssh -u sshd -n 120 --no-pager >&2
	command -v ausearch >/dev/null 2>&1 && ausearch -m avc -ts recent 2>/dev/null | tail -n 20 >&2
	exit 1
}
wait_for() { # seconds description command...
	n=$1
	what=$2
	shift 2
	while ! "$@" >/dev/null 2>&1; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || fail "timed out waiting for $what"
		sleep 1
	done
}
have_systemd() { [ -d /run/systemd/system ]; }
have_openrc() { [ -d /run/openrc ] && command -v rc-service >/dev/null 2>&1; }
# Run as the service account without opening a login session: su would start a
# systemd user manager for it that outlives the command and holds the account.
as_tsid() { # command...
	if have_systemd; then
		setpriv --reuid=tsid --regid=tsid --clear-groups "$@"
	else
		su -s /bin/sh tsid -c "$*"
	fi
}
as_user() { # user command-string
	# su can load them again from /etc/environment, so unset them inside.
	su -s /bin/sh "$1" -c "unset XDG_CONFIG_HOME XDG_STATE_HOME; $2"
}

cleanup() {
	for p in "$W"/*.pid; do
		if [ -f "$p" ]; then kill "$(cat "$p")" 2>/dev/null || true; fi
	done
}
trap cleanup EXIT

step "prepare users and sshd"
for u in deploy tester; do
	if ! id "$u" >/dev/null 2>&1; then
		if command -v useradd >/dev/null 2>&1; then
			useradd -m -s /bin/sh "$u"
		else
			adduser -D -s /bin/sh "$u"
		fi
	fi
	# A locked account ("!") is refused by some sshd builds even for keys.
	sed -i "s/^$u:![^:]*:/$u:*:/" /etc/shadow
done
if ! have_systemd; then
	ssh-keygen -A >/dev/null
	mkdir -p /run/sshd /var/empty
	"$(command -v sshd || echo /usr/sbin/sshd)"
fi
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
"$SSHD" -t || fail "sshd -t fails before we changed anything"
if command -v getenforce >/dev/null 2>&1; then echo "SELinux: $(getenforce)"; fi

step "start headscale and tailscale"
install -m 0755 "$ART/tailscaled" "$ART/tailscale" "$ART/headscale" /usr/local/bin/
cat >"$W/hs/config.yaml" <<EOF
server_url: http://127.0.0.1:8080
listen_addr: 127.0.0.1:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise: {private_key_path: $W/hs/noise.key}
prefixes: {v4: 100.64.0.0/10, v6: "fd7a:115c:a1e0::/48", allocation: sequential}
derp:
  server:
    enabled: true
    region_id: 999
    region_code: test
    region_name: test
    stun_listen_addr: 127.0.0.1:3478
    private_key_path: $W/hs/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
database: {type: sqlite, sqlite: {path: $W/hs/db.sqlite}}
policy: {mode: file, path: $W/hs/policy.json}
dns: {magic_dns: true, base_domain: tsid.test, override_local_dns: false, nameservers: {global: []}}
unix_socket: $W/hs/hs.sock
logtail: {enabled: false}
EOF
policy() { # capability-values
	cat >"$W/hs/policy.json" <<EOF
{
  "tagOwners": {"tag:server": ["ops@"]},
  "grants": [
    {"src": ["laptop@"], "dst": ["tag:server"], "ip": ["tcp:22", "tcp:7843"],
     "app": {"github.com/jhnlsn/tailscale-id/cap/ssh": [$1]}}
  ]
}
EOF
}
policy '{"users": ["tester", "deploy"]}'
hs() { headscale -c "$W/hs/config.yaml" "$@"; }
start_bg() { # name command...
	name=$1
	shift
	nohup "$@" >"$W/$name.log" 2>&1 &
	echo $! >"$W/$name.pid"
}
start_bg headscale headscale -c "$W/hs/config.yaml" serve
wait_for 30 headscale hs users list
hs users create ops >/dev/null
hs users create laptop >/dev/null
laptop_id=$(hs users list -o json | tr -d ' \n\t' | sed -n 's/.*"id":\([0-9]*\),"name":"laptop".*/\1/p')
[ -n "$laptop_id" ] || fail "cannot find laptop user id"
authkey() { hs preauthkeys create --reusable --expiration 1h -o json "$@" | tr -d ' \n\t' | sed -n 's/.*"key":"\([^"]*\)".*/\1/p'; }

export TS_NO_LOGS_NO_SUPPORT=true TS_DISABLE_PORTMAPPER=true TS_DEBUG_USE_DERP_HTTP=true
mkdir -p /var/run/tailscale
start_bg tailscaled-server tailscaled --tun=userspace-networking --statedir="$W/server" \
	--socket=/var/run/tailscale/tailscaled.sock --port=0 --no-logs-no-support
start_bg tailscaled-laptop tailscaled --tun=userspace-networking --statedir="$W/laptop" \
	--socket="$W/laptop.sock" --port=0 --socks5-server=127.0.0.1:1055 --no-logs-no-support
wait_for 20 "tailscaled sockets" test -S /var/run/tailscale/tailscaled.sock -a -S "$W/laptop.sock"
tailscale up --login-server=http://127.0.0.1:8080 --authkey="$(authkey --tags tag:server)" --hostname=web --accept-dns=false --timeout=30s
tailscale --socket="$W/laptop.sock" up --login-server=http://127.0.0.1:8080 --authkey="$(authkey --user "$laptop_id")" --hostname=laptop --accept-dns=false --timeout=30s
laptop_ip=$(tailscale --socket="$W/laptop.sock" ip -4)
ok "tailnet up (laptop $laptop_ip)"

step "set up the laptop client"
L=/home/tester/tsid
# ssh-keygen leaves the mode to the umask, which a default ACL on /home
# overrides (GitHub's runners); ssh then ignores the key.
as_user tester "mkdir -p $L && ssh-keygen -q -t ed25519 -N '' -f $L/key && chmod 600 $L/key"
cat >"$L/config.toml" <<EOF
role = "client"
targets = ["tag:server"]
socket = "$W/laptop.sock"
socks5 = "127.0.0.1:1055"
state_dir = "$L/state"
login_keys = ["$L/key.pub"]
refresh_interval = "10s"
prove_keys = true
EOF
chown tester "$L/config.toml"

# login HOST COMMAND: ssh from the laptop with strict checking and only
# tsid-supplied host keys.
login() {
	as_user tester "ssh ${SSH_DEBUG:-} -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
		-o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null \
		-o 'KnownHostsCommand=/usr/local/bin/tsid known-hosts --state-dir $L/state %H' \
		-o 'ProxyCommand=/usr/local/bin/tailscale --socket=$W/laptop.sock nc %h %p' \
		-o IdentitiesOnly=yes -o IdentityAgent=none -o ConnectTimeout=20 -i $L/key tester@$1 '$2'"
}

export TSID_BASE_URL="file://$ART" TSID_VERSION="$VERSION"
# Newer OpenSSH prints keywords capitalised.
effective_akc() { "$SSHD" -T 2>/dev/null | awk 'tolower($1) == "authorizedkeyscommand" { sub(/^[^ ]+ /, ""); print }'; }
# Some distributions ship a command of their own (systemd's userdbctl).
baseline_akc=$(effective_akc)
echo "AuthorizedKeysCommand before install: $baseline_akc"
authorized() { as_tsid /usr/local/bin/tsid authorized-keys tester | grep -q ssh-ed25519; }
revoked() { ! authorized; }

# userspace tailscaled delivers logins from loopback.
allow_loopback() {
	sed -i '/^extra_source_addrs/d' /etc/tsid/config.toml
	sed -i '1i extra_source_addrs = ["127.0.0.1", "::1"]' /etc/tsid/config.toml
	restart_agent
}
restart_agent() {
	if have_systemd; then
		systemctl restart tsid
	elif have_openrc; then
		rc-service tsid restart >/dev/null || fail "rc-service tsid restart failed"
	else
		if [ -f "$W/agent.pid" ]; then kill "$(cat "$W/agent.pid")" 2>/dev/null || true; fi
		sleep 1
		start_bg agent su -s /bin/sh tsid -c "exec /usr/local/bin/tsid agent --config /etc/tsid/config.toml"
	fi
}

step "install --server --shadow"
sh "$ART/install.sh" --server --shadow || fail "shadow install failed"
[ "$(effective_akc)" = "$baseline_akc" ] || fail "shadow mode wired sshd"
allow_loopback
start_bg client su -s /bin/sh tester -c "exec /usr/local/bin/tsid agent --config $L/config.toml"
wait_for 60 "grant in shadow mode" authorized
if login web true 2>/dev/null; then fail "login worked in shadow mode"; fi
ok "shadow mode collects grants and leaves sshd alone"

step "install --server"
sh "$ART/install.sh" --server || fail "install failed"
case $(effective_akc) in
*"/usr/local/bin/tsid authorized-keys %u") ;;
*) fail "AuthorizedKeysCommand not active: $(effective_akc)" ;;
esac
case $baseline_akc in
*userdbctl*)
	case $(effective_akc) in
	*"userdbctl ssh-authorized-keys %u --chain "*) ;;
	*) fail "userdbctl was not kept: $(effective_akc)" ;;
	esac
	;;
esac
"$SSHD" -t || fail "sshd -t fails after install"
[ "$(stat -c '%U %a' /usr/local/bin/tsid)" = "root 755" ] || fail "binary ownership: $(stat -c '%U %a' /usr/local/bin/tsid)"
have_systemd || have_openrc || restart_agent
wait_for 60 "grant" authorized
if have_systemd; then
	systemctl is-active --quiet tsid || fail "tsid.service is not active"
elif have_openrc; then
	rc-service tsid status >/dev/null || fail "the OpenRC service is not started"
fi
if have_systemd || have_openrc; then
	[ "$(ps -o user,args | awk '/[t]sid agent --config .etc/ { print $1 }' | head -n 1)" = tsid ] ||
		[ "$(ps -C tsid -o user=,args= 2>/dev/null | awk '/--config .etc/ { print $1 }' | head -n 1)" = tsid ] ||
		fail "the service does not run as the tsid user"
fi
[ ! -e /home/tester/.ssh/authorized_keys ] || fail "test is meaningless: tester has a static authorized_keys"
wait_for 60 "login through AuthorizedKeysCommand" login web true
out=$(login web 'id -un')
[ "$out" = tester ] || fail "logged in as '$out'"
if as_tsid /usr/local/bin/tsid authorized-keys deploy | grep -q ssh-ed25519; then fail "tester key leaked to deploy"; fi
ok "ssh login through AuthorizedKeysCommand, strict host key checking, no static keys"
wait_for 30 "a passing doctor" /usr/local/bin/tsid doctor
/usr/local/bin/tsid doctor || fail "doctor reports a failure"

step "server-role ssh client configuration"
ssh -G web 2>/dev/null | grep -qi '^knownhostscommand /usr/local/bin/tsid' || fail "system ssh_config does not use tsid"
ok "ssh uses tsid known-hosts system-wide"

step "a long-running session survives re-install and uninstall"
# Run in the background; it must still be alive at the end.
(login web 'sleep 180' >"$W/session.log" 2>&1) &
session=$!
sleep 3
kill -0 "$session" 2>/dev/null || fail "long session did not start: $(cat "$W/session.log")"

step "re-run the installer (upgrade in place)"
sh "$ART/install.sh" --server || fail "re-install failed"
grep -q '^extra_source_addrs' /etc/tsid/config.toml || fail "re-install overwrote the config"
have_systemd || restart_agent
wait_for 60 "login after re-install" login web true
kill -0 "$session" || fail "re-install dropped an open session"
ok "idempotent; config kept; session alive"

step "revocation"
policy '{"users": ["someone-else"]}'
kill -HUP "$(cat "$W/headscale.pid")"
wait_for 30 "revocation" revoked
if login web true 2>/dev/null; then fail "login still works after revocation"; fi
policy '{"users": ["tester", "deploy"]}'
kill -HUP "$(cat "$W/headscale.pid")"
wait_for 30 "re-grant" login web true
ok "removing the grant revokes access; adding it back restores it"

step "client install and uninstall for a user"
as_user tester "HOME=/home/tester /usr/local/bin/tsid install --client --user-only --no-wait" || fail "client install failed"
grep -q KnownHostsCommand /home/tester/.ssh/config || fail "no block in ~/.ssh/config"
[ -f /home/tester/.config/tsid/config.toml ] || fail "no client config written"
as_user tester "HOME=/home/tester /usr/local/bin/tsid uninstall" || fail "client uninstall failed"
if grep -q tsid /home/tester/.ssh/config; then fail "client uninstall left the block"; fi
ok "client install and uninstall"

step "uninstall"
if [ -f "$W/agent.pid" ]; then kill "$(cat "$W/agent.pid")" 2>/dev/null || true; fi
# A user with their own client block: sudo uninstall must remove it without
# taking the file away from them.
as_user tester "HOME=/home/tester /usr/local/bin/tsid install --client --user-only --no-wait" || fail "client re-install failed"
SUDO_USER=tester SUDO_UID=$(id -u tester) sh "$ART/install.sh" --uninstall --purge || fail "uninstall failed"
if grep -q tsid /home/tester/.ssh/config; then fail "sudo uninstall left the user's block"; fi
[ "$(stat -c '%U' /home/tester/.ssh/config)" = tester ] || fail "sudo uninstall took ownership of ~/.ssh/config"
"$SSHD" -t || fail "sshd -t fails after uninstall"
[ "$(effective_akc)" = "$baseline_akc" ] || fail "AuthorizedKeysCommand not restored: $(effective_akc)"
[ ! -e /usr/local/bin/tsid ] || fail "binary left behind"
[ ! -e /etc/tsid ] || fail "config left behind after --purge"
if id tsid >/dev/null 2>&1; then fail "tsid user left behind"; fi
if have_systemd && [ -e /etc/systemd/system/tsid.service ]; then fail "unit left behind"; fi
if [ -e /etc/init.d/tsid ]; then fail "init script left behind"; fi
if command -v semodule >/dev/null 2>&1 && semodule -l | grep -qw tsid; then fail "selinux module left behind"; fi
kill -0 "$session" || fail "uninstall dropped an open session"
kill "$session" 2>/dev/null || true
ok "clean uninstall; open session survived"

printf '\nALL SYSTEM TESTS PASSED\n'
