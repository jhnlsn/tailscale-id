package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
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
