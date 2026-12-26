package sshclient

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/sys"
)

func TestSSHConfigByVersion(t *testing.T) {
	const home = "/home/ssh user"
	const config = home + "/.ssh/config"
	const manual = "# manual\nHost *\n  ServerAliveInterval 30"
	for _, tc := range []struct {
		banner string
		modern bool
	}{
		{"OpenSSH_7.9p1", false},
		{"OpenSSH_8.4p1, LibreSSL 3.3", false},
		{"OpenSSH_8.5", true},
		{"OpenSSH_for_Windows_9.1p1", true},
		{"unknown", true},
	} {
		t.Run(tc.banner, func(t *testing.T) {
			e := &sys.Env{Root: t.TempDir(), Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "ssh" || strings.Join(args, " ") != "-V" {
					t.Fatalf("unexpected query: %s %v", name, args)
				}
				return []byte(tc.banner), nil
			}}
			if err := e.WriteFile(config, []byte(manual), 0600); err != nil {
				t.Fatal(err)
			}
			want := `  UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/known_hosts2 "/home/ssh user/state/known_hosts"`
			if tc.modern {
				want = `  KnownHostsCommand "/home/ssh user/bin/tsid" known-hosts %H`
			}
			for _, dry := range []bool{true, false, false} {
				e.DryRun = dry
				if err := EnableUser(t.Context(), e, home+"/bin/tsid", home, home+"/state"); err != nil {
					t.Fatal(err)
				}
				expected := manual
				if !dry {
					expected = "# BEGIN tsid\nInclude ~/.ssh/tsid/hosts.conf\nHost *\n" + want + "\n# END tsid\n" + manual
				}
				if data, err := e.ReadFile(config); err != nil || string(data) != expected {
					t.Fatalf("dry=%v: got %q, %v, want %q", dry, data, err, expected)
				}
			}
			if err := os.Chmod(e.P(config), 0666); err != nil {
				t.Fatal(err)
			}
			if err := EnableUser(t.Context(), e, "tsid", home, home+"/state"); err == nil {
				t.Fatal("rewrote unsafe config")
			}
		})
	}
}
