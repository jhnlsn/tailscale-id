package install

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/service"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/sys"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

const home = "/home/me"

func fixture(t *testing.T) (*sys.Env, Options) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	e := &sys.Env{Root: t.TempDir(), GOOS: "linux", Euid: 501,
		LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			switch name {
			case "ssh":
				return []byte("OpenSSH_9.6"), nil
			case "systemctl":
				if args[0] == "--user" {
					return nil, nil
				}
			case "launchctl":
				if strings.HasPrefix(args[1], "gui/") {
					return nil, nil
				}
			}
			t.Fatalf("unexpected command: %s %v", name, args)
			return nil, nil
		}}
	if err := os.MkdirAll(e.P(home), 0700); err != nil {
		t.Fatal(err)
	}
	return e, Options{Home: home, LocalUser: "me", Self: selfBinary(t), TN: running()}
}

func mustWrite(t *testing.T, p, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, e *sys.Env, p string) string {
	t.Helper()
	b, err := e.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func running() tailnet.Client { return tailnet.NewFake(tailnet.Node{StableID: "nSELF"}) }

func selfBinary(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "tsid")
	mustWrite(t, p, "#!binary")
	return p
}

func TestUserInstall(t *testing.T) {
	for _, platform := range []string{"linux", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			e, o := fixture(t)
			e.GOOS = platform
			ctx := t.Context()
			ssh := home + "/.ssh/"
			conf := config.UserConfigPath(home)
			unit := service.UserPath(platform, home)
			mustWrite(t, e.P(ssh+"config"), "# mine\nHost test")
			mustWrite(t, e.P(ssh+"authorized_keys"), "# keep\n")
			mustWrite(t, e.P(ssh+"id_ed25519"), "unrelated")
			o.PolicyOnly = true
			var private string
			for i := range 2 {
				if started, err := Peer(ctx, e, o); err != nil || !started {
					t.Fatalf("install: %v %v", started, err)
				}
				if got := read(t, e, ssh+"config"); strings.Count(got, sys.BeginMarker) != 1 || !strings.Contains(got, config.UserBinary(home)) || !strings.HasSuffix(got, "# mine\nHost test") {
					t.Fatal(got)
				}
				if got := read(t, e, unit); !strings.Contains(got, ".local/bin/tsid") || strings.Contains(got, "UserName") {
					t.Fatal(got)
				}
				c, err := config.Load(e.P(conf), config.Peer, home)
				if err != nil || c.LocalUser != "me" || !c.PolicyOnly || c.Shadow || c.StateDir != config.UserStateDir(home) || !c.ProveKeys {
					t.Fatalf("%+v %v", c, err)
				}
				for path, mode := range map[string]os.FileMode{conf: 0600, config.UserBinary(home): 0755, c.StateDir: 0700, ssh + "tsid/id_ed25519": 0600} {
					fi, err := os.Stat(e.P(path))
					if err != nil || fi.Mode().Perm() != mode {
						t.Fatalf("%s: %v %v", path, fi, err)
					}
				}
				key := read(t, e, ssh+"tsid/id_ed25519")
				if i == 0 {
					private = key
					o.PolicyOnly = false
					if err := sshd.UpdateFile(e.P(home), "authorized_keys", "test-key"); err != nil {
						t.Fatal(err)
					}
				} else if key != private || !strings.Contains(read(t, e, ssh+"authorized_keys"), "test-key") {
					t.Fatal("reinstall removed active access")
				}
			}
			o.Shadow = true
			if _, err := Peer(ctx, e, o); err != nil {
				t.Fatal(err)
			}
			if read(t, e, ssh+"authorized_keys") != "# keep\n" {
				t.Fatal("shadow left keys")
			}
			if err := sshd.UpdateFile(e.P(home), "authorized_keys", "test-key"); err != nil {
				t.Fatal(err)
			}
			if err := Uninstall(ctx, e, UninstallOptions{Home: home}); err != nil {
				t.Fatal(err)
			}
			if !e.Exists(conf) || e.Exists(unit) || e.Exists(config.UserStateDir(home)) || read(t, e, ssh+"config") != "# mine\nHost test" || read(t, e, ssh+"authorized_keys") != "# keep\n" {
				t.Fatal("uninstall failed")
			}
			if err := Uninstall(ctx, e, UninstallOptions{Home: home, Purge: true}); err != nil {
				t.Fatal(err)
			}
			if e.Exists(conf) || read(t, e, ssh+"tsid/id_ed25519") != private || read(t, e, ssh+"id_ed25519") != "unrelated" {
				t.Fatal("purge")
			}
			if entries, _ := os.ReadDir(e.Root); len(entries) != 1 || entries[0].Name() != "home" {
				t.Fatalf("system writes: %v", entries)
			}
		})
	}
}

func TestAdoptUserConfig(t *testing.T) {
	e, o := fixture(t)
	cfgPath := config.UserConfigPath(home)
	mustWrite(t, e.P(cfgPath), "# my custom settings\nrole = \"client\"\nport = 8123\ntargets = [\"tag:web\"]\n")
	if _, err := Peer(t.Context(), e, o); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(e.P(cfgPath), config.Peer, home)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LocalUser != o.LocalUser || cfg.Role != config.Peer || cfg.Port != 8123 || strings.Join(cfg.Targets, ",") != "tag:web" || !strings.Contains(read(t, e, cfgPath), "# my custom settings") {
		t.Fatalf("migration lost settings: %+v", cfg)
	}
	if err := sshd.UpdateFile(e.P(home), "authorized_keys", "personal"); err != nil {
		t.Fatal(err)
	}
	o.PolicyOnly = true
	if _, err := Peer(t.Context(), e, o); err != nil {
		t.Fatal(err)
	}
	if read(t, e, home+"/.ssh/authorized_keys") != "" {
		t.Fatal("carried a personal grant into policy mode")
	}
}

func TestInstallOverrides(t *testing.T) {
	e, o := fixture(t)
	path := config.UserConfigPath(home)
	mustWrite(t, e.P(path), "role = \"client\"\ntargets = []\n[metrics]\nport = 9000\n")
	if _, err := Peer(t.Context(), e, o); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(e.P(path), config.Peer, home)
	if err != nil || !slices.Equal(cfg.Targets, []string{"autogroup:self"}) || cfg.Metrics.Port != 9000 {
		t.Fatalf("migration: %+v %v", cfg, err)
	}
	o.Self = e.P(config.UserBinary(home))
	o.Targets = []string{"tag:web", "tag:db"}
	o.Capability = "example.com/ssh"
	if _, err := Peer(t.Context(), e, o); err != nil {
		t.Fatal(err)
	}
	cfg, err = config.Load(e.P(path), config.Peer, home)
	if err != nil || !slices.Equal(cfg.Targets, o.Targets) || cfg.Capability != o.Capability || cfg.Metrics.Port != 9000 {
		t.Fatalf("overrides: %+v %v", cfg, err)
	}
	before := read(t, e, path)
	o.Targets = []string{"invalid"}
	if started, err := Peer(t.Context(), e, o); started || err == nil || !strings.Contains(err.Error(), "target") {
		t.Fatalf("invalid target: started=%v err=%v", started, err)
	}
	if read(t, e, path) != before || !e.Exists(service.UserPath(e.GOOS, home)) {
		t.Fatal("invalid overrides disturbed the existing installation")
	}
}

type unreachable struct{ tailnet.Client }

func (unreachable) Status(context.Context) (*tailnet.Status, error) {
	return nil, errors.New("socket unavailable")
}

func TestUserInstallGuards(t *testing.T) {
	for _, which := range []string{
		"root", "root login", "tsid login", "relative home", "system", "wrong login",
		"offline", "unreachable", "server", "invalid config", "symlink", "malformed", "missing binary",
	} {
		t.Run(which, func(t *testing.T) {
			e, o := fixture(t)
			switch which {
			case "root":
				e.Euid = 0
			case "root login", "tsid login":
				o.LocalUser = strings.TrimSuffix(which, " login")
			case "relative home":
				o.Home = "home/me"
			case "system":
				mustWrite(t, e.P("/etc/systemd/system/tsid.service"), "legacy")
			case "wrong login":
				mustWrite(t, e.P(config.UserConfigPath(home)), "local_user = \"someone\"\n")
			case "offline":
				tn := tailnet.NewFake(tailnet.Node{})
				tn.SetBackendState("NeedsLogin")
				o.TN = tn
			case "unreachable":
				o.TN = unreachable{o.TN}
			case "server":
				mustWrite(t, e.P(config.UserConfigPath(home)), "role = \"server\"\n")
			case "invalid config":
				mustWrite(t, e.P(config.UserConfigPath(home)), "port = -1\n")
			case "missing binary":
				o.Self = e.P("/missing")
			case "symlink":
				target := t.TempDir()
				if err := os.MkdirAll(e.P(home), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, e.P(home+"/.ssh")); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if entries, _ := os.ReadDir(target); len(entries) > 0 {
						t.Fatal("wrote through symlink")
					}
				}()
			case "malformed":
				mustWrite(t, e.P(home+"/.ssh/authorized_keys"), sys.BeginMarker+"\n")
			}
			if started, err := Peer(t.Context(), e, o); err == nil || started {
				t.Fatalf("unexpected install result: started=%v err=%v", started, err)
			}
			if e.Exists(service.UserPath(e.GOOS, home)) || e.Exists(config.UserBinary(home)) {
				t.Fatal("service or binary left behind")
			}
		})
	}
}

func TestInstallWaitsForNewHeartbeat(t *testing.T) {
	e, o := fixture(t)
	path := e.P(filepath.Join(config.UserStateDir(home), store.HostsFile))
	mustWrite(t, path, "{}")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	o.WaitHeartbeat = 20 * time.Millisecond
	if started, err := Peer(t.Context(), e, o); started || err == nil || !strings.Contains(err.Error(), "first heartbeat") {
		t.Fatalf("stale heartbeat: started=%v err=%v", started, err)
	}
	run := e.Run
	e.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && slices.Contains(args, "enable") {
			mustWrite(t, path, "{}")
		}
		return run(ctx, name, args...)
	}
	o.WaitHeartbeat = time.Second
	if started, err := Peer(t.Context(), e, o); !started || err != nil {
		t.Fatalf("new heartbeat: started=%v err=%v", started, err)
	}
}

func TestUninstallPreservesFiles(t *testing.T) {
	for _, which := range []string{"root", "relative home", "dry run", "failed stop", "busy agent", "malformed"} {
		t.Run(which, func(t *testing.T) {
			e, o := fixture(t)
			if _, err := Peer(t.Context(), e, o); err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			opts := UninstallOptions{Home: home, Purge: true}
			keys := home + "/.ssh/authorized_keys"
			if err := sshd.UpdateFile(e.P(home), "authorized_keys", "managed"); err != nil {
				t.Fatal(err)
			}
			switch which {
			case "root":
				e.Euid = 0
			case "relative home":
				opts.Home = "home/me"
			case "dry run":
				e.DryRun = true
			case "failed stop":
				run := e.Run
				e.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
					if name == "systemctl" && slices.Contains(args, "disable") {
						return nil, errors.New("failed stop")
					}
					return run(ctx, name, args...)
				}
			case "busy agent":
				lock, err := sshd.LockAgent(e.P(home))
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "malformed":
				mustWrite(t, e.P(keys), sys.BeginMarker+"\n")
			}
			before := read(t, e, keys)
			err := Uninstall(ctx, e, opts)
			if (err == nil) != e.DryRun || which == "busy agent" && !errors.Is(err, context.Canceled) {
				t.Fatalf("unexpected uninstall result: %v", err)
			}
			if read(t, e, keys) != before || !e.Exists(config.UserConfigPath(home)) || !e.Exists(config.UserStateDir(home)) {
				t.Fatal("uninstall changed keys, config or state")
			}
			if which != "busy agent" && which != "malformed" && !e.Exists(service.UserPath(e.GOOS, home)) {
				t.Fatal("removed service")
			}
		})
	}
}

func TestManualAndDryRun(t *testing.T) {
	e, o := fixture(t)
	e.DryRun = true
	if _, err := Peer(t.Context(), e, o); err != nil {
		t.Fatal(err)
	}
	if files, err := os.ReadDir(e.P(home)); err != nil || len(files) > 0 {
		t.Fatal("dry run wrote files")
	}
	e.DryRun = false
	e.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if started, err := Peer(t.Context(), e, o); started || err != nil {
		t.Fatalf("%v %v", started, err)
	}
	e.LookPath = func(s string) (string, error) { return s, nil }
	e.Run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no session") }
	if started, err := Peer(t.Context(), e, o); started || err != nil {
		t.Fatalf("%v %v", started, err)
	}
}

func TestSetTOMLKey(t *testing.T) {
	in := "# c\nrole = \"server\"\nshadow = true\n\n[metrics]\nport = 1\n"
	if got := SetTOMLKey(in, "shadow", "false"); !strings.Contains(got, "shadow = false") || strings.Contains(got, "shadow = true") {
		t.Fatal(got)
	}
	got := SetTOMLKey(in, "targets", `["tag:a"]`)
	if strings.Index(got, "targets") > strings.Index(got, "[metrics]") {
		t.Fatalf("inserted inside a table:\n%s", got)
	}
	if got := SetTOMLKey("role = \"x\"", "shadow", "true"); got != "role = \"x\"\nshadow = true\n" {
		t.Fatalf("%q", got)
	}
	// A key inside a table is not mistaken for the top-level one.
	got = SetTOMLKey("[hooks]\nshadow = 1\n", "shadow", "true")
	if !strings.HasPrefix(got, "shadow = true\n[hooks]") {
		t.Fatalf("%q", got)
	}
}

func TestPurgeLeavesCustomState(t *testing.T) {
	e, o := fixture(t)
	const custom = home + "/custom"
	configPath := config.UserConfigPath(home)
	mustWrite(t, e.P(configPath), "local_user = 'me'\nstate_dir = '"+custom+"'\n")
	if _, err := Peer(t.Context(), e, o); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, e.P(custom+"/keep"), "mine")
	if err := Uninstall(t.Context(), e, UninstallOptions{Home: home, Purge: true}); err != nil {
		t.Fatal(err)
	}
	if e.Exists(configPath) || read(t, e, custom+"/keep") != "mine" {
		t.Fatal("purge must remove config and leave custom state alone")
	}
}
