#!/bin/sh
# Full install test on a DISPOSABLE Linux machine, run as root. The harness
# creates test users and starts sshd. Only tester runs the installer.
#
# It starts headscale and two userspace tailscaled on this machine (one for
# the "server" side, on the default LocalAPI socket, and one for a "laptop"),
# then installs tsid with scripts/install.sh and checks that real sshd
# accepts a login through the managed authorized_keys file.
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
	ls -la /home/tester/.ssh >&2
	if [ -x /home/tester/.local/bin/tsid ]; then
		as_user tester "/home/tester/.local/bin/tsid doctor" >&2
		SSH_DEBUG=-v login web true >&2 2>&1
	fi
	return 0
}
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	diagnose || true
	for f in "$W"/*.log; do
		[ -f "$f" ] && {
			echo "---- $f" >&2
			tail -n 25 "$f" >&2
		}
	done
	command -v journalctl >/dev/null 2>&1 && journalctl -u ssh -u sshd -n 120 --no-pager >&2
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
as_user() { # user command-string
	# su can load them again from /etc/environment, so unset them inside.
	su -s /bin/sh "$1" -c "unset XDG_CONFIG_HOME XDG_STATE_HOME; export XDG_RUNTIME_DIR=/run/user/$(id -u "$1"); $2"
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
		-o 'KnownHostsCommand=/home/tester/.local/bin/tsid known-hosts --state-dir $L/state %H' \
		-o 'ProxyCommand=/usr/local/bin/tailscale --socket=$W/laptop.sock nc %h %p' \
		-o IdentitiesOnly=yes -o IdentityAgent=none -o ConnectTimeout=20 -i $L/key tester@$1 '$2'"
}

BIN=/home/tester/.local/bin/tsid
CFG=/home/tester/.config/tsid/config.toml
SSH=/home/tester/.ssh
KEYS=$SSH/authorized_keys
mkdir -p "$W/art"
cp "$ART"/install.sh "$ART"/tsid_*.tar.gz "$ART"/checksums.txt "$W/art/"
chmod 644 "$W/art/"*
if have_systemd; then
	# Keep a login session available on the disposable runner.
	loginctl enable-linger tester
	systemctl start "user@$(id -u tester).service"
fi
install_peer() {
	as_user tester "TSID_BASE_URL=file://$W/art TSID_VERSION=$VERSION sh $W/art/install.sh $*"
}
stop_manual() {
	if ! have_systemd && [ -f "$L/agent.pid" ]; then
		kill "$(cat "$L/agent.pid")" 2>/dev/null || true
		rm -f "$L/agent.pid"
		sleep 1
	fi
}
start_peer() {
	if have_systemd; then
		as_user tester "systemctl --user is-active tsid" || fail "missing user service"
	else
		start_bg agent su -s /bin/sh tester -c "echo \$\$ >$L/agent.pid; exec $BIN agent"
	fi
}
authorized() { grep -q 'from=.*expiry-time=.*ssh-ed25519' "$KEYS"; }
revoked() { ! authorized; }
preview() { as_user tester "$BIN authorized-keys tester" | grep -q ssh-ed25519; }

step "install as tester in shadow mode"
as_user tester "mkdir -p -m 700 $SSH; echo '# unrelated entry' >$KEYS; chmod 600 $KEYS"
install_peer --policy --shadow || fail "shadow install failed"
# Userspace network forwarding delivers SSH connections from loopback.
as_user tester "sed -i '/^extra_source_addrs/d' $CFG; sed -i '1i extra_source_addrs = [\"127.0.0.1\", \"::1\"]' $CFG"
if have_systemd; then as_user tester "systemctl --user restart tsid"; fi
start_peer
start_bg client su -s /bin/sh tester -c "exec $BIN agent --config $L/config.toml"
wait_for 60 "grant in shadow mode" preview
if authorized || login web true 2>/dev/null; then fail "shadow authorized a login"; fi

step "activate the peer"
stop_manual
install_peer || fail "install failed"
start_peer
wait_for 60 "managed key" authorized
wait_for 60 "login through authorized_keys" login web true
out=$(login web 'id -un')
[ "$out" = tester ] || fail "unexpected login $out"
if as_user tester "$BIN authorized-keys deploy" | grep -q ssh-ed25519; then fail "tester key leaked to deploy"; fi
wait_for 30 "a passing doctor" as_user tester "$BIN doctor"
as_user tester "ssh -G web 2>/dev/null" | grep -qi 'knownhostscommand .*tsid known-hosts' || fail "missing user SSH configuration"
if ssh -G web 2>/dev/null | grep -qi 'tsid known-hosts'; then fail "modified root SSH configuration"; fi
[ -f "$SSH/tsid/id_ed25519" ] || fail "missing dedicated identity"
grep -q '^policy_only = true' "$CFG" || fail "reinstall lost explicit policy"
[ ! -e /etc/ssh/sshd_config.d/10-tsid.conf ] || fail "system sshd was modified"

step "a long-running session survives re-install and uninstall"
# Run in the background; it must still be alive at the end.
(login web 'sleep 180' >"$W/session.log" 2>&1) &
session=$!
sleep 3
kill -0 "$session" 2>/dev/null || fail "long session did not start: $(cat "$W/session.log")"

step "upgrade in place"
stop_manual
install_peer || fail "re-install failed"
grep -q '^extra_source_addrs.*127.0.0.1' "$CFG" || fail "re-install overwrote the config"
start_peer
wait_for 60 "login after re-install" login web true
kill -0 "$session" || fail "re-install dropped an open session"

step "revocation"
policy '{"users": ["someone-else"]}'
kill -HUP "$(cat "$W/headscale.pid")"
wait_for 30 "revocation" revoked
if login web true 2>/dev/null; then fail "login still works after revocation"; fi
policy '{"users": ["tester", "deploy"]}'
kill -HUP "$(cat "$W/headscale.pid")"
wait_for 30 "re-grant" login web true
ok "removing the grant revokes access; adding it back restores it"

step "uninstall"
stop_manual
install_peer --uninstall --purge || fail "uninstall failed"
if grep -q tsid "$SSH/config"; then fail "outbound block left behind"; fi
[ "$(cat "$KEYS")" = "# unrelated entry" ] || fail "authorized_keys was not restored"
[ -f "$SSH/tsid/id_ed25519" ] || fail "identity lost"
for file in "$CFG" "$BIN" /home/tester/.config/systemd/user/tsid.service /etc/systemd/system/tsid.service /etc/tsid /usr/local/bin/tsid; do
	[ ! -e "$file" ] || fail "$file left behind"
done
if login web true 2>/dev/null; then fail "login still works after uninstall"; fi
kill -0 "$session" || fail "uninstall dropped an open session"
kill "$session" 2>/dev/null || true
ok "clean uninstall; open session survived"

printf '\nALL SYSTEM TESTS PASSED\n'
