// Package sshd_test verifies managed key expiry and the grant preview
// against real, unprivileged OpenSSH with strict host key checking.
package sshd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
)

type env struct {
	t         *testing.T
	dir       string
	tsid      string
	user      string
	hostPub   sshkeys.Key
	clientKey string
	clientPub sshkeys.Key
	port      int
}

func lookOrSkip(t *testing.T, name string) string {
	for _, p := range []string{name, "/usr/sbin/" + name, "/usr/local/sbin/" + name} {
		if lp, err := exec.LookPath(p); err == nil {
			return lp
		}
	}
	t.Skipf("%s not installed", name)
	return ""
}

func setup(t *testing.T) *env {
	if testing.Short() {
		t.Skip("integration test")
	}
	lookOrSkip(t, "sshd")
	lookOrSkip(t, "ssh")
	lookOrSkip(t, "ssh-keygen")
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dir: t.TempDir(), user: u.Username}
	if err := os.WriteFile(filepath.Join(e.dir, "config.toml"), []byte(fmt.Sprintf("local_user = %q\n", u.Username)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(e.dir, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	e.tsid = filepath.Join(e.dir, "tsid")
	if out, err := exec.Command("go", "build", "-o", e.tsid, "../../cmd/tsid").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	keygen := func(name string) sshkeys.Key {
		p := filepath.Join(e.dir, name)
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", p).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v\n%s", err, out)
		}
		pub, _ := os.ReadFile(p + ".pub")
		k, err := sshkeys.Parse(string(pub), "")
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	e.hostPub = keygen("host_key")
	e.clientPub = keygen("client_key")
	e.clientKey = filepath.Join(e.dir, "client_key")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	e.port = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return e
}

// writeGrants writes server state granting the test user from ips.
func (e *env) writeGrants(heartbeat time.Time, ips []netip.Addr, opts []string) {
	g := &store.Grants{Schema: 1, Heartbeat: heartbeat, Nodes: map[string]*store.NodeGrant{
		"nLAPTOP": {StableID: "nLAPTOP", Account: e.user, Name: "laptop", IPs: ips,
			Users: policy.Grant{e.user: opts}, Keys: []sshkeys.Key{e.clientPub},
			Rechecked: heartbeat, Expires: time.Now().Add(time.Hour)},
	}}
	if err := store.WriteJSON(filepath.Join(e.dir, store.GrantsFile), g, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) writeHosts(heartbeat time.Time, key sshkeys.Key) {
	h := &store.Hosts{Schema: 1, Heartbeat: heartbeat, Hosts: map[string]*store.HostEntry{
		"nSRV": {StableID: "nSRV", Names: []string{"web", "127.0.0.1"}, HostKeys: []sshkeys.Key{key}},
	}}
	if err := store.WriteJSON(filepath.Join(e.dir, store.HostsFile), h, 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// renderAuthorizedKeys runs the grant preview and
// stores its output where the test sshd reads it.
func (e *env) renderAuthorizedKeys() string {
	cmd := exec.Command(e.tsid, "authorized-keys", "--config", filepath.Join(e.dir, "config.toml"), "--state-dir", e.dir, e.user)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		e.t.Fatalf("authorized-keys: %v %s", err, stderr.String())
	}
	if err := os.WriteFile(filepath.Join(e.dir, ".ssh", "authorized_keys"), stdout.Bytes(), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return stdout.String()
}

func (e *env) startSshd() {
	sshdBin := lookOrSkip(e.t, "sshd")
	cfg := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
AuthorizedKeysFile %s
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
LogLevel VERBOSE
`, e.port, filepath.Join(e.dir, "host_key"), filepath.Join(e.dir, "sshd.pid"), filepath.Join(e.dir, ".ssh", "authorized_keys"))
	if runtime.GOOS != "openbsd" {
		cfg += "UsePAM no\n"
	}
	cfgPath := filepath.Join(e.dir, "sshd_config")
	os.WriteFile(cfgPath, []byte(cfg), 0o600)
	if out, err := exec.Command(sshdBin, "-t", "-f", cfgPath).CombinedOutput(); err != nil {
		e.t.Fatalf("sshd -t: %v\n%s", err, out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, sshdBin, "-D", "-e", "-f", cfgPath)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		cancel()
		cmd.Wait()
		if e.t.Failed() {
			e.t.Logf("sshd log:\n%s", log.String())
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(e.port)); err == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatalf("sshd did not start:\n%s", log.String())
}

// ssh connects with strict host key checking and no known_hosts file other
// than what tsid supplies.
func (e *env) ssh() (string, error) {
	empty := filepath.Join(e.dir, "empty_known_hosts")
	os.WriteFile(empty, nil, 0o600)
	cmd := exec.Command("ssh", "-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+empty,
		"-o", "GlobalKnownHostsFile="+empty,
		"-o", "KnownHostsCommand="+e.tsid+" known-hosts --state-dir "+e.dir+" %H",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=5",
		"-i", e.clientKey,
		"-p", strconv.Itoa(e.port),
		e.user+"@127.0.0.1", "echo tsid-ok")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestRealOpenSSH(t *testing.T) {
	e := setup(t)
	now := time.Now()
	loop := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
	e.writeGrants(now, loop, []string{"no-agent-forwarding", "no-port-forwarding"})
	e.writeHosts(now, e.hostPub)
	lines := e.renderAuthorizedKeys()
	if !strings.HasPrefix(lines, `from="127.0.0.1,::1",no-agent-forwarding,no-port-forwarding ssh-ed25519 `) {
		t.Fatalf("authorized-keys output:\n%s", lines)
	}
	e.startSshd()

	t.Run("login with tsid keys and no TOFU", func(t *testing.T) {
		out, err := e.ssh()
		if err != nil || !strings.Contains(out, "tsid-ok") {
			t.Fatalf("ssh failed: %v\n%s", err, out)
		}
	})

	t.Run("from= restricts the key to the node's IPs", func(t *testing.T) {
		e.writeGrants(now, []netip.Addr{netip.MustParseAddr("100.64.0.2")}, nil)
		e.renderAuthorizedKeys()
		out, err := e.ssh()
		if err == nil || !strings.Contains(out, "Permission denied") {
			t.Fatalf("expected auth failure for an IP outside from=: %v\n%s", err, out)
		}
	})

	t.Run("stale state fails closed", func(t *testing.T) {
		e.writeGrants(now.Add(-11*time.Minute), loop, nil)
		if lines := e.renderAuthorizedKeys(); lines != "" {
			t.Fatalf("stale state rendered keys:\n%s", lines)
		}
		out, err := e.ssh()
		if err == nil || !strings.Contains(out, "Permission denied") {
			t.Fatalf("expected auth failure with stale state: %v\n%s", err, out)
		}
	})

	t.Run("wrong host key is refused", func(t *testing.T) {
		e.writeGrants(now, loop, nil)
		e.renderAuthorizedKeys()
		other := e.clientPub // any key that isn't the host's
		e.writeHosts(now, other)
		out, err := e.ssh()
		if err == nil || !strings.Contains(out, "REMOTE HOST IDENTIFICATION HAS CHANGED") {
			t.Fatalf("ssh accepted a mismatched host key: %v\n%s", err, out)
		}
	})

	t.Run("unknown host falls back to normal known_hosts (fails under strict checking)", func(t *testing.T) {
		e.writeHosts(now, e.hostPub)
		h := &store.Hosts{}
		data, _ := os.ReadFile(filepath.Join(e.dir, store.HostsFile))
		json.Unmarshal(data, h)
		h.Hosts["nSRV"].Names = []string{"web"} // no entry for 127.0.0.1
		store.WriteJSON(filepath.Join(e.dir, store.HostsFile), h, 0o644)
		out, err := e.ssh()
		if err == nil || !strings.Contains(out, "No ED25519 host key is known") {
			t.Fatalf("expected ssh's normal unknown-host refusal: %v\n%s", err, out)
		}
	})
}

func TestManagedKeyExpires(t *testing.T) {
	e := setup(t)
	if e.user == "root" {
		t.Skip("requires a regular login")
	}
	now := time.Now()
	e.writeGrants(now, []netip.Addr{netip.MustParseAddr("100.64.0.1")}, nil)
	e.writeHosts(now, e.hostPub)
	g, err := store.LoadGrants(filepath.Join(e.dir, store.GrantsFile))
	if err != nil {
		t.Fatal(err)
	}
	const age = 5 * time.Second
	if err := sshd.Sync(e.dir, e.user, g, age, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	e.startSshd()
	if out, err := e.ssh(); err != nil || !strings.Contains(out, "tsid-ok") {
		t.Fatalf("login: %s %v", out, err)
	}
	time.Sleep(time.Until(now.Add(age + time.Second)))
	if out, err := e.ssh(); err == nil || !strings.Contains(out, "Permission denied") {
		t.Fatalf("after expiry: %s %v", out, err)
	}
}

func TestHelperRequiresConfiguredLogin(t *testing.T) {
	e := setup(t)
	e.user = "another"
	e.writeGrants(time.Now(), []netip.Addr{netip.MustParseAddr("100.64.0.1")}, nil)
	for _, cfg := range []string{"local_user = \"alice\"\n", "bad config", ""} {
		path := filepath.Join(e.dir, "config.toml")
		if cfg == "" {
			os.Remove(path)
		} else if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		if got := e.renderAuthorizedKeys(); got != "" {
			t.Fatalf("trusted account in writable grant cache with config %q", cfg)
		}
	}
}

// Use loopback to stand in for the tablet's address at the OpenSSH boundary.
// The presenter is allowed to use loopback via extra_source_addrs. Its
// exception must not transfer to the tablet's public key.
func TestPresentedKeySource(t *testing.T) {
	e := setup(t)
	if e.user == "root" {
		t.Skip("requires a regular login")
	}
	now := time.Now()
	e.writeHosts(now, e.hostPub)
	loop := netip.MustParseAddr("127.0.0.1")
	other := netip.MustParseAddr("100.64.0.7")
	grant := &store.NodeGrant{
		StableID: "nLAPTOP", Name: "laptop", Account: e.user, IPs: []netip.Addr{other},
		Users: policy.Grant{e.user: nil}, Rechecked: now, Expires: now.Add(time.Hour),
		Presented: []store.PresentedKey{{SourceID: "nIPAD", Name: "ipad", Key: e.clientPub, IPs: []netip.Addr{loop}}},
	}
	g := &store.Grants{Heartbeat: now, Nodes: map[string]*store.NodeGrant{"nLAPTOP:" + e.user: grant}}
	syncKeys := func() {
		t.Helper()
		if err := sshd.Sync(e.dir, e.user, g, time.Minute, loop.String()); err != nil {
			t.Fatal(err)
		}
	}
	syncKeys()
	e.startSshd()
	if out, err := e.ssh(); err != nil || !strings.Contains(out, "tsid-ok") {
		t.Fatalf("presented key login: %v %s", err, out)
	}
	grant.Presented[0].IPs = []netip.Addr{other}
	syncKeys()
	if out, err := e.ssh(); err == nil || !strings.Contains(out, "Permission denied") {
		t.Fatalf("login from another address should fail: %v %s", err, out)
	}
}
