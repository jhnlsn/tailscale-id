package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "")
	s := Default(RoleServer, "/home/x")
	if s.StateDir != SystemStateDir || len(s.LoginKeys) != 0 || s.Port != 7843 {
		t.Fatalf("server defaults %+v", s)
	}
	c := Default(RoleClient, "/home/x")
	if len(c.LoginKeys) != 1 || c.LoginKeys[0] != "/home/x/.ssh/tsid/id_ed25519.pub" || !strings.HasPrefix(c.StateDir, "/home/x") {
		t.Fatalf("client defaults %+v", c)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if c, err := Load(p, RoleClient, "/home/x"); err != nil || c.Role != RoleClient {
		t.Fatalf("missing file: %v %+v", err, c)
	}
	os.WriteFile(p, []byte(`
role = "server"
targets = ["tag:a", "tag:b"]
grant_ttl = "2h"
login_keys = ["~/.ssh/svc.pub"]
[metrics]
port = 9784
`), 0o644)
	c, err := Load(p, RoleClient, "/home/x")
	if err != nil {
		t.Fatal(err)
	}
	if c.Role != RoleServer || c.GrantTTL.Duration != 2*time.Hour || c.Targets[1] != "tag:b" ||
		c.LoginKeys[0] != "/home/x/.ssh/svc.pub" || c.Metrics.Port != 9784 || c.StateDir != SystemStateDir {
		t.Fatalf("loaded %+v", c)
	}

	// Round trip through Encode.
	data, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, data, 0o644)
	c2, err := Load(p, RoleClient, "/home/x")
	if err != nil {
		t.Fatalf("re-load: %v\n%s", err, data)
	}
	if c2.GrantTTL != c.GrantTTL || c2.Role != c.Role {
		t.Fatal("encode round trip mismatch")
	}
}

func TestLoadRejects(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	for _, bad := range []string{
		`role = "both"`,
		`unknown_key = 1`,
		`targets = ["server"]`,
		`grant_ttl = "1h"` + "\n" + `refresh_interval = "2h"`,
		`port = 0`,
		`extra_source_addrs = ["0.0.0.0/0"]`,
		`extra_source_addrs = ["nope"]`,
		`socks5 = "localhost"`,
		`grant_ttl = "banana"`,
		`[hooks]` + "\n" + `webhook = "ftp://x"`,
	} {
		os.WriteFile(p, []byte(bad), 0o644)
		if _, err := Load(p, RoleClient, "/h"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSystemPaths(t *testing.T) {
	if p := systemPaths("freebsd"); p.state != "/var/db/tsid" || p.config != "/usr/local/etc/tsid/config.toml" {
		t.Fatalf("freebsd %+v", p)
	}
	if p := systemPaths("linux"); p.state != "/var/lib/tsid" {
		t.Fatalf("linux %+v", p)
	}
}

func TestUserPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	if UserConfigPath(home) != home+"/.config/tsid/config.toml" || UserBinary(home) != home+"/.local/bin/tsid" {
		t.Fatal("unexpected default paths")
	}
	if UserStateDir("") != "" {
		t.Fatal("state path without a home")
	}
	for _, override := range []bool{false, true} {
		want := home + "/.local/state/tsid"
		if override {
			t.Setenv("XDG_CONFIG_HOME", home+"/config")
			t.Setenv("XDG_STATE_HOME", home+"/state")
			if UserConfigPath(home) != home+"/config/tsid/config.toml" {
				t.Fatal("ignored XDG_CONFIG_HOME")
			}
			want = home + "/state/tsid"
		}
		if runtime.GOOS == "darwin" {
			want = home + "/Library/Application Support/tsid/state"
		}
		if got := UserStateDir(home); got != want {
			t.Fatalf("state path %q, want %q", got, want)
		}
	}
}

func TestPeerConfig(t *testing.T) {
	const settings = `local_user = "ops"
policy_only = true
targets = ["autogroup:self", "tag:server"]
capability = "test.example/ssh"
port = 65535
state_dir = "~/state"
extra_source_addrs = ["::1", "127.0.0.0/8"]
socks5 = "[::1]:1055"
grant_ttl = "1m"
refresh_interval = "10s"
recheck_interval = "1s"
heartbeat_max_age = "1m"
[metrics]
port = 9000
[hooks]
webhook = "https://test.invalid"
`
	c, err := Decode([]byte(settings), "config.toml", RoleClient, "/home/ops")
	if err != nil {
		t.Fatal(err)
	}
	if c.Role != Peer || !c.PolicyOnly || !c.ProveKeys || c.StateDir != "/home/ops/state" ||
		c.GrantTTL.Duration != time.Minute || c.Port != 65535 || c.Metrics.Port != 9000 || c.Hooks.Webhook != "https://test.invalid" {
		t.Fatalf("unexpected peer config: %+v", c)
	}
	for _, tc := range []struct{ settings, reason string }{
		{"", "local_user is required"},
		{`local_user = "root"`, "non-root"},
		{`local_user = "tsid"`, "non-root"},
		{`local_user = "has space"`, "non-root"},
		{"role = 'client'\nlocal_user = 'ops'", "local_user"},
		{"role = 'server'\npolicy_only = true", "policy_only"},
		{`home = "/tmp"`, "unknown settings"},
		{`local_user = [`, "config.toml"},
		{`capability = "ssh"`, "capability"},
		{`state_dir = ""`, "state_dir"},
		{`grant_ttl = "59s"`, "at least 1m"},
		{`refresh_interval = "9s"`, "refresh_interval"},
		{`refresh_interval = "24h"`, "shorter than grant_ttl"},
		{`recheck_interval = "999ms"`, "recheck_interval"},
		{`heartbeat_max_age = "59s"`, "heartbeat_max_age"},
		{`extra_source_addrs = ["::/0"]`, "any source"},
		{`metrics.port = 65536`, "metrics.port"},
	} {
		_, err := Decode([]byte(tc.settings), "config.toml", Peer, "/home/ops")
		if err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("%q: got %v, want %q", tc.settings, err, tc.reason)
		}
	}
}
