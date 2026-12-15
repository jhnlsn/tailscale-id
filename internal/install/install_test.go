package install

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/service"
	"github.com/jhnlsn/tailscale-id/internal/sshclient"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/sys"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

// fakeOS records commands and answers the read-only ones.
type fakeOS struct {
	mu        sync.Mutex
	cmds      []string
	userExist bool
	sshdTFail bool
	sshdAKC   string
	bins      []string

	sshdAKCUser string
	userdbHelp  string
	userBusy    bool
}

func (f *fakeOS) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.TrimSpace(filepath.Base(name) + " " + strings.Join(args, " "))
	f.cmds = append(f.cmds, line)
	switch {
	case line == "id tsid":
		if !f.userExist {
			return nil, errors.New("no such user")
		}
	case strings.HasPrefix(line, "useradd"):
		f.userExist = true
	case line == "userdel tsid":
		if f.userBusy {
			return []byte("user tsid is currently used by process 1"), errors.New("exit status 8")
		}
		f.userExist = false
	case line == "sshd -t":
		if f.sshdTFail {
			return []byte("bad config"), errors.New("exit 255")
		}
	case line == "sshd -T":
		akc := f.sshdAKC
		if akc == "" {
			akc = "none"
		}
		akcUser := f.sshdAKCUser
		if akcUser == "" {
			akcUser = "none"
		}
		return []byte("port 22\nauthorizedkeyscommand " + akc + "\nauthorizedkeyscommanduser " + akcUser + "\n"), nil
	case line == "userdbctl --help":
		return []byte(f.userdbHelp), nil
	case line == "ssh -V":
		return []byte("OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13 30 Jan 2024\n"), nil
	}
	return nil, nil
}

func (f *fakeOS) ran(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.cmds, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func newEnv(t *testing.T, mainHasInclude bool) (*sys.Env, *fakeOS, *bytes.Buffer) {
	root := t.TempDir()
	f := &fakeOS{bins: []string{"sshd", "systemctl", "useradd", "userdel", "ssh"}}
	var out bytes.Buffer
	e := &sys.Env{Root: root, GOOS: "linux", Run: f.run, Out: &out,
		LookPath: func(name string) (string, error) {
			if slices.Contains(f.bins, name) {
				return "/usr/bin/" + name, nil
			}
			return "", exec.ErrNotFound
		}}
	main := "Port 22\nPasswordAuthentication no\n"
	if mainHasInclude {
		main = "Include /etc/ssh/sshd_config.d/*.conf\n" + main
	}
	mustWrite(t, e.P(sshd.MainConfig), main)
	mustWrite(t, e.P(sshclient.SystemConfig), "Include /etc/ssh/ssh_config.d/*.conf\nHost *\n")
	os.MkdirAll(e.P("/run/systemd/system"), 0o755)
	return e, f, &out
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

func TestPeerInstallWithDropIn(t *testing.T) {
	e, f, _ := newEnv(t, true)
	ctx := context.Background()
	o := Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}
	if _, err := Peer(ctx, e, o); err != nil {
		t.Fatal(err)
	}
	if got := read(t, e, sshd.DropInPath); !strings.Contains(got, "AuthorizedKeysCommand /usr/local/bin/tsid authorized-keys %u") ||
		!strings.Contains(got, "AuthorizedKeysCommandUser tsid") {
		t.Fatalf("drop-in:\n%s", got)
	}
	if strings.Contains(read(t, e, sshd.MainConfig), sys.BeginMarker) {
		t.Fatal("marked block written although Include exists")
	}
	if read(t, e, config.BinaryPath) != "#!binary" {
		t.Fatal("binary not copied")
	}
	for _, c := range []string{"useradd --system", "chown me:tsid", "sshd -t", "systemctl reload ssh",
		"systemctl daemon-reload", "systemctl enable tsid.service", "systemctl restart tsid.service"} {
		if !f.ran(c) {
			t.Errorf("missing command %q in %v", c, f.cmds)
		}
	}
	if !strings.Contains(read(t, e, service.SystemdSystemPath), "User=me") {
		t.Fatal("unit missing User=me")
	}
	if e.Exists(sshclient.DropInPath) || !strings.Contains(read(t, e, "/home/me/.ssh/config"), "KnownHostsCommand /usr/local/bin/tsid known-hosts %H") {
		t.Fatal("expected user-scoped SSH setup")
	}
	cfg := read(t, e, config.SystemConfigPath)
	if strings.Contains(cfg, "role =") || !strings.Contains(cfg, `local_user = "me"`) || !strings.Contains(cfg, "autogroup:self") {
		t.Fatalf("config:\n%s", cfg)
	}

	// Re-running is idempotent: same files, no second useradd.
	before := read(t, e, sshd.DropInPath)
	f.cmds = nil
	if _, err := Peer(ctx, e, o); err != nil {
		t.Fatal(err)
	}
	if read(t, e, sshd.DropInPath) != before || f.ran("useradd") {
		t.Fatal("re-install not idempotent")
	}
}

func TestPeerInstallWithoutIncludeUsesMarkedBlock(t *testing.T) {
	e, _, _ := newEnv(t, false)
	if _, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err != nil {
		t.Fatal(err)
	}
	main := read(t, e, sshd.MainConfig)
	if !strings.HasPrefix(main, sys.BeginMarker+"\n") || !strings.Contains(main, "AuthorizedKeysCommand") ||
		!strings.Contains(main, "PasswordAuthentication no") {
		t.Fatalf("sshd_config:\n%s", main)
	}
	if e.Exists(sshd.DropInPath) {
		t.Fatal("drop-in written without Include")
	}
	// Uninstall restores the original file exactly.
	if err := Uninstall(context.Background(), e, UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, e, sshd.MainConfig); got != "Port 22\nPasswordAuthentication no\n" {
		t.Fatalf("after uninstall:\n%q", got)
	}
}

func TestPeerInstallRollsBackOnSshdTestFailure(t *testing.T) {
	e, f, _ := newEnv(t, true)
	f.sshdTFail = true
	_, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)})
	if err == nil || !strings.Contains(err.Error(), "previous files restored") {
		t.Fatalf("err = %v", err)
	}
	if e.Exists(sshd.DropInPath) {
		t.Fatal("drop-in left behind after failed sshd -t")
	}
	if f.ran("systemctl reload") {
		t.Fatal("sshd reloaded with a broken config")
	}
}

func TestPeerInstallRefusesForeignAuthorizedKeysCommand(t *testing.T) {
	e, f, _ := newEnv(t, true)
	f.sshdAKC = "/usr/bin/sss_ssh_authorizedkeys %u"
	_, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)})
	if err == nil || !strings.Contains(err.Error(), "already has AuthorizedKeysCommand") {
		t.Fatalf("err = %v", err)
	}
	if e.Exists(sshd.DropInPath) {
		t.Fatal("drop-in written")
	}
}

func TestPeerInstallRequiresTailscale(t *testing.T) {
	e, _, _ := newEnv(t, true)
	tn := tailnet.NewFake(tailnet.Node{})
	tn.SetBackendState("NeedsLogin")
	if _, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: tn, Self: selfBinary(t)}); err == nil ||
		!strings.Contains(err.Error(), "tailscale up") {
		t.Fatalf("err = %v", err)
	}
}

func TestShadowThenFull(t *testing.T) {
	e, _, _ := newEnv(t, true)
	ctx := context.Background()
	self := selfBinary(t)
	if _, err := Peer(ctx, e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: self, Shadow: true}); err != nil {
		t.Fatal(err)
	}
	if e.Exists(sshd.DropInPath) {
		t.Fatal("shadow mode wired sshd")
	}
	if !strings.Contains(read(t, e, config.SystemConfigPath), "shadow = true") {
		t.Fatal("shadow not recorded in config")
	}
	if _, err := Peer(ctx, e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: self}); err != nil {
		t.Fatal(err)
	}
	if !e.Exists(sshd.DropInPath) {
		t.Fatal("full install did not wire sshd")
	}
	if !strings.Contains(read(t, e, config.SystemConfigPath), "shadow = false") {
		t.Fatal("shadow not cleared in config")
	}
	// And back to shadow removes the wiring.
	if _, err := Peer(ctx, e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: self, Shadow: true}); err != nil {
		t.Fatal(err)
	}
	if e.Exists(sshd.DropInPath) {
		t.Fatal("returning to shadow left sshd wired")
	}
}

func TestUninstallPeer(t *testing.T) {
	e, f, _ := newEnv(t, true)
	ctx := context.Background()
	if _, err := Peer(ctx, e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, e.P("/root/.ssh/authorized_keys"), "ssh-ed25519 AAAA break-glass\n")
	if err := Uninstall(ctx, e, UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sshd.DropInPath, sshclient.DropInPath, service.SystemdSystemPath, config.SystemStateDir} {
		if e.Exists(p) {
			t.Errorf("%s left behind", p)
		}
	}
	if !e.Exists(config.SystemConfigPath) {
		t.Error("config removed without --purge")
	}
	if !e.Exists("/root/.ssh/authorized_keys") {
		t.Error("static authorized_keys touched")
	}
	if !f.ran("userdel tsid") || !f.ran("systemctl disable --now tsid.service") {
		t.Errorf("commands %v", f.cmds)
	}
	if err := Uninstall(ctx, e, UninstallOptions{Purge: true}); err != nil {
		t.Fatal(err)
	}
	if e.Exists(config.SystemConfigPath) {
		t.Error("config survived --purge")
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	e, f, out := newEnv(t, true)
	e.DryRun = true
	if _, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err != nil {
		t.Fatal(err)
	}
	if e.Exists(sshd.DropInPath) || e.Exists(config.SystemConfigPath) || e.Exists(config.BinaryPath) {
		t.Fatal("dry run wrote files")
	}
	if f.ran("useradd") || f.ran("systemctl restart") {
		t.Fatalf("dry run ran commands: %v", f.cmds)
	}
	if !strings.Contains(out.String(), "[dry-run] write /etc/ssh/sshd_config.d/10-tsid.conf") {
		t.Fatalf("dry run output:\n%s", out.String())
	}
}

func TestPeerOwnsSSHFiles(t *testing.T) {
	e, _, _ := newEnv(t, true)
	home := "/home/me"
	mustWrite(t, e.P(home+"/.ssh/config"), "Host work\n  User me\n")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	_, err := Peer(context.Background(), e, Options{LocalUser: "me", TN: running(), Home: home, Self: selfBinary(t)})
	if err != nil {
		t.Fatal(err)
	}
	sc := read(t, e, home+"/.ssh/config")
	if !strings.HasPrefix(sc, sys.BeginMarker) || !strings.Contains(sc, "KnownHostsCommand") || !strings.Contains(sc, "Host work") {
		t.Fatalf("~/.ssh/config:\n%s", sc)
	}
	if e.Exists(config.UserConfigPath(home)) || e.Exists(service.UserPath(e.OS(), home)) || !e.Exists(home+"/.ssh/tsid/id_ed25519") {
		t.Fatal("expected one system service and a dedicated user identity")
	}
	if err := Uninstall(context.Background(), e, UninstallOptions{Home: home, Purge: true}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, e, home+"/.ssh/config"); got != "Host work\n  User me\n" {
		t.Fatalf("~/.ssh/config after uninstall: %q", got)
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

func TestPeerInstallFreeBSD(t *testing.T) {
	e, f, _ := newEnv(t, false)
	e.GOOS = "freebsd"
	if _, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"pw useradd tsid", "sysrc tsid_enable=YES", "service tsid restart", "service sshd reload"} {
		if !f.ran(c) {
			t.Errorf("missing command %q in %v", c, f.cmds)
		}
	}
	if !strings.Contains(read(t, e, service.RCPath), "daemon") {
		t.Fatal("rc.d script missing")
	}
	f.userExist = true
	if err := Uninstall(context.Background(), e, UninstallOptions{}); err != nil {
		t.Fatal(err)
	}
	if e.Exists(service.RCPath) || !f.ran("pw userdel tsid") {
		t.Fatalf("uninstall left things behind: %v", f.cmds)
	}
}

// Containers and images often have no service manager; the install still
// wires sshd and says how to run the agent.
func TestPeerInstallWithoutServiceManager(t *testing.T) {
	e, f, out := newEnv(t, true)
	f.bins = []string{"sshd", "useradd", "ssh"}
	os.RemoveAll(e.P("/run/systemd"))
	if _, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err != nil {
		t.Fatal(err)
	}
	if !e.Exists(sshd.DropInPath) || !strings.Contains(out.String(), "under your own supervisor") {
		t.Fatalf("output:\n%s", out.String())
	}
}

func TestPeerInstallWithSystemdNotRunning(t *testing.T) {
	e, f, _ := newEnv(t, true)
	if err := os.RemoveAll(e.P("/run/systemd")); err != nil {
		t.Fatal(err)
	}
	started, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)})
	if err != nil || started {
		t.Fatalf("started=%v err=%v", started, err)
	}
	if !f.ran("systemctl enable tsid.service") || f.ran("systemctl daemon-reload") || f.ran("systemctl restart tsid.service") {
		t.Fatalf("commands: %v", f.cmds)
	}
}

func TestPeerInstallChainsUserdb(t *testing.T) {
	const stock = "/usr/bin/userdbctl ssh-authorized-keys %u"
	const chained = stock + " --chain /usr/local/bin/tsid authorized-keys %u"
	e, f, _ := newEnv(t, true)
	f.sshdAKC, f.sshdAKCUser, f.userdbHelp = stock, "root", "  --chain   Chain another command"
	ctx := context.Background()
	o := Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}
	if _, err := Peer(ctx, e, o); err != nil {
		t.Fatal(err)
	}
	got := read(t, e, sshd.DropInPath)
	if !strings.Contains(got, "AuthorizedKeysCommand "+chained+"\n") || !strings.Contains(got, "AuthorizedKeysCommandUser root\n") {
		t.Fatalf("drop-in:\n%s", got)
	}

	// Re-running keeps the chain.
	f.sshdAKC = chained
	if _, err := Peer(ctx, e, o); err != nil {
		t.Fatal(err)
	}
	if again := read(t, e, sshd.DropInPath); again != got {
		t.Fatalf("drop-in changed on re-install:\n%s", again)
	}
}

func TestPeerInstallChainsUserdbAddedLater(t *testing.T) {
	e, f, _ := newEnv(t, true)
	f.sshdAKC, f.userdbHelp = "/usr/local/bin/tsid authorized-keys %u", "--chain"
	mustWrite(t, e.P(sshd.DropInDir+"/20-systemd-userdb.conf"),
		"AuthorizedKeysCommand /usr/bin/userdbctl ssh-authorized-keys %u\nAuthorizedKeysCommandUser root\n")
	if _, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, e, sshd.DropInPath); !strings.Contains(got, "userdbctl ssh-authorized-keys %u --chain ") {
		t.Fatalf("drop-in:\n%s", got)
	}
}

func TestPeerInstallRefusesUnchainableCommand(t *testing.T) {
	for name, c := range map[string]struct{ akc, user, help string }{
		"old userdbctl":      {"/usr/bin/userdbctl ssh-authorized-keys %u", "root", "no chaining here"},
		"userdbctl as other": {"/usr/bin/userdbctl ssh-authorized-keys %u", "nobody", "--chain"},
		"already chaining":   {"/usr/bin/userdbctl ssh-authorized-keys %u --chain /opt/keys %u", "root", "--chain"},
		"something else":     {"/opt/keys %u", "root", "--chain"},
	} {
		t.Run(name, func(t *testing.T) {
			e, f, _ := newEnv(t, true)
			f.sshdAKC, f.sshdAKCUser, f.userdbHelp = c.akc, c.user, c.help
			if _, err := Peer(context.Background(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err == nil {
				t.Fatal("install replaced an AuthorizedKeysCommand it cannot keep")
			}
			if e.Exists(sshd.DropInPath) {
				t.Fatal("drop-in written")
			}
		})
	}
}

func TestUninstallWarnsWhenUserIsInUse(t *testing.T) {
	e, f, out := newEnv(t, true)
	ctx := context.Background()
	if _, err := Peer(ctx, e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err != nil {
		t.Fatal(err)
	}
	f.userBusy = true
	if err := Uninstall(ctx, e, UninstallOptions{Purge: true}); err != nil {
		t.Fatalf("a busy account failed the uninstall: %v", err)
	}
	if e.Exists(sshd.DropInPath) || !strings.Contains(out.String(), "could not remove the tsid user") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestPeerUpgrade(t *testing.T) {
	for _, personal := range []bool{true, false} {
		e, _, _ := newEnv(t, true)
		home := "/home/me"
		legacy := config.Default(config.RoleServer, "")
		if personal {
			legacy.LocalUser = "me"
		}
		data, err := legacy.Encode()
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, e.P(config.SystemConfigPath), string(data))
		mustWrite(t, e.P(config.SystemStateDir+"/audit.jsonl"), "legacy audit")
		mustWrite(t, e.P(service.UserPath(e.OS(), home)), "old service")
		mustWrite(t, e.P(sshclient.DropInPath), "old drop-in")
		o := Options{LocalUser: "me", Home: home, TN: running(), Self: selfBinary(t)}
		if _, err := Peer(t.Context(), e, o); err != nil {
			t.Fatal(err)
		}
		if read(t, e, config.SystemStateDir+"-v0.1/audit.jsonl") != "legacy audit" || e.Exists(config.SystemStateDir+"/audit.jsonl") {
			t.Fatal("legacy state was not separated")
		}
		before := read(t, e, home+"/.ssh/tsid/id_ed25519")
		if _, err := Peer(t.Context(), e, o); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(e.P(config.SystemConfigPath), config.Peer, home)
		if err != nil || cfg.Role != config.Peer || cfg.LocalUser != "me" || cfg.PolicyOnly == personal || !slices.Equal(cfg.Targets, []string{"autogroup:self"}) || !cfg.ProveKeys {
			t.Fatalf("migration: %+v %v", cfg, err)
		}
		if e.Exists(service.UserPath(e.OS(), home)) || e.Exists(sshclient.DropInPath) || before != read(t, e, home+"/.ssh/tsid/id_ed25519") {
			t.Fatal("duplicate service, global SSH settings or replaced identity")
		}
		o.LocalUser = "other"
		if _, err := Peer(t.Context(), e, o); err == nil {
			t.Fatal("reinstall changed login")
		}
	}
}

func TestPeerWithoutSSHD(t *testing.T) {
	e, f, out := newEnv(t, true)
	f.bins = []string{"ssh", "systemctl", "useradd"}
	ok, err := Peer(t.Context(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)})
	if !ok || err != nil || !e.Exists(service.SystemdSystemPath) || e.Exists(sshd.DropInPath) || !strings.Contains(out.String(), "Outgoing SSH") {
		t.Fatalf("ok=%t err=%v %s", ok, err, out)
	}
}

func TestPeerServiceIdentity(t *testing.T) {
	for _, tt := range []struct{ os, path, match string }{
		{"linux", service.SystemdSystemPath, "User=me\n"},
		{"darwin", service.LaunchDaemonPath, "<key>UserName</key>\n\t<string>me</string>"},
		{"freebsd", service.RCPath, "-u me "},
		{"linux", service.OpenRCPath, `command_user="me"`},
	} {
		t.Run(tt.path, func(t *testing.T) {
			e, f, _ := newEnv(t, true)
			e.GOOS = tt.os
			if tt.path == service.OpenRCPath {
				f.bins = []string{"ssh", "sshd", "useradd", "rc-service"}
			}
			if _, err := Peer(t.Context(), e, Options{LocalUser: "me", Home: "/home/me", TN: running(), Self: selfBinary(t)}); err != nil {
				t.Fatal(err)
			}
			if unit := read(t, e, tt.path); !strings.Contains(unit, tt.match) {
				t.Fatal(unit)
			}
			if e.Exists(service.UserPath(e.OS(), "/home/me")) {
				t.Fatal("second service installed")
			}
		})
	}
}
