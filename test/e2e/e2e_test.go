//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/jhnlsn/tailscale-id/internal/agent"
	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/identity"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

type grants struct {
	Nodes map[string]struct {
		Name  string              `json:"name"`
		Users map[string][]string `json:"users"`
		IPs   []string            `json:"ips"`
	} `json:"nodes"`
}

func (e *env) grants() grants {
	var g grants
	data, err := os.ReadFile(filepath.Join(e.server.dir, "state", "state.json"))
	if err == nil {
		json.Unmarshal(data, &g)
	}
	return g
}

func (e *env) granted() bool { return len(e.grants().Nodes) == 1 }

func (e *env) serverConfig() string {
	return `role = "server"
socket = "ts.sock"
state_dir = "state"
targets = ["tag:server"]
host_keys = ["host_key.pub"]
extra_source_addrs = ["127.0.0.1", "::1"]
heartbeat_max_age = "1m"
`
}

func (e *env) clientConfig() string {
	return fmt.Sprintf(`role = "client"
socket = "ts.sock"
state_dir = "state"
targets = ["tag:server"]
socks5 = %q
login_keys = ["id_ed25519.pub"]
refresh_interval = "10s"
prove_keys = true
`, e.laptop.socks)
}

func keygen(t *testing.T, path string) {
	t.Helper()
	os.Remove(path)
	os.Remove(path + ".pub")
	if out, err := run("", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
}

// authorizedKeys reads the grant preview for legacy fixtures.
func (e *env) authorizedKeys(user string) string {
	out, err := e.server.tsid("authorized-keys", "--config", "config.toml", user)
	if err != nil {
		e.t.Fatalf("authorized-keys: %v %s", err, out)
	}
	return out
}

// startSshdOnNewPort restarts sshd after the host key changed. sshd reads
// host keys at startup; a fresh process on the same port is what a rebuilt
// server looks like.
func (e *env) startSshdOnNewPort() {
	e.sshd.stop()
	e.startSshd()
}

// startSshd runs an unprivileged sshd on the server's loopback, which is
// where userspace tailscaled delivers inbound connections. The peer test
// uses the agent-managed file directly. Legacy fixtures render a preview.
func (e *env) startSshd() {
	d := e.server.dir
	keys := d
	if e.direct {
		keys = filepath.Join(d, ".ssh")
	}
	write(e.t, filepath.Join(d, "sshd_config"), fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s/host_key
PidFile %s/sshd.pid
AuthorizedKeysFile %s/authorized_keys
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
`, e.sshPort, d, d, keys))
	sshdBin, err := exec.LookPath("/usr/sbin/sshd")
	if err != nil {
		e.t.Fatal(err)
	}
	e.sshd = e.start("sshd", d, nil, sshdBin, "-D", "-e", "-f", filepath.Join(d, "sshd_config"))
	waitFor(e.t, "sshd", 10*time.Second, func() bool {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(e.sshPort))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
}

// ssh logs in from the laptop node to host over the tailnet, with strict
// host key checking against only what tsid supplies.
func (e *env) ssh(host string) (string, error) {
	return e.sshWithKey(host, "id_ed25519")
}
func (e *env) sshWithKey(host, key string) (string, error) {
	if !e.direct {
		write(e.t, filepath.Join(e.server.dir, "authorized_keys"), e.authorizedKeys(e.user))
	}
	d := e.laptop.dir
	write(e.t, filepath.Join(d, "empty"), "")
	cmd := exec.Command("ssh", "-F", "/dev/null",
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=empty", "-o", "GlobalKnownHostsFile=empty",
		"-o", "KnownHostsCommand="+e.b.tsid+" known-hosts --state-dir "+filepath.Join(d, "state")+" %H",
		"-o", "ProxyCommand="+e.b.tailscale+" --socket=ts.sock nc %h %p",
		"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ConnectTimeout=15",
		"-i", key, "-p", strconv.Itoa(e.sshPort),
		e.user+"@"+host, "echo tsid-ok")
	cmd.Dir = d
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// fromLaptop returns an HTTP client that reaches the tailnet through the
// laptop node.
func (e *env) fromLaptop() *http.Client {
	d, err := proxy.SOCKS5("tcp", e.laptop.socks, nil, proxy.Direct)
	if err != nil {
		e.t.Fatal(err)
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.(proxy.ContextDialer).DialContext(ctx, network, addr)
		}}}
}

func (e *env) post(body string) (int, string) {
	res, err := e.fromLaptop().Post("http://"+e.server.ip+":7843/v1/exchange", "application/json", strings.NewReader(body))
	if err != nil {
		e.t.Fatalf("POST: %v", err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestTailnet(t *testing.T) {
	e := setup(t, false)
	keygen(t, filepath.Join(e.server.dir, "host_key"))
	keygen(t, filepath.Join(e.laptop.dir, "id_ed25519"))
	e.startSshd()
	e.server.startAgent(e.serverConfig())
	waitFor(t, "server listening", 20*time.Second, func() bool {
		return strings.Contains(e.server.agent.log.String(), "listening")
	})
	e.laptop.startAgent(e.clientConfig())

	step := func(name string, f func(t *testing.T)) {
		if !t.Run(name, f) {
			t.FailNow() // later steps depend on earlier ones
		}
	}

	step("grant reaches the server", func(t *testing.T) {
		d := waitFor(t, "grant", 60*time.Second, e.granted)
		for _, n := range e.grants().Nodes {
			if _, ok := n.Users[e.user]; !ok || n.Name != "laptop" || !strings.Contains(strings.Join(n.IPs, ","), e.laptop.ip) {
				t.Fatalf("grant %+v", n)
			}
		}
		t.Logf("granted after %v", d.Round(time.Millisecond))
	})

	step("WhoIs capability direction is src to dst", func(t *testing.T) {
		onServer, err := e.server.tsidDebug("whois", e.laptop.ip)
		if err != nil || !strings.Contains(onServer, `\"users\"`) {
			t.Fatalf("server's whois of laptop has no capability: %v\n%s", err, onServer)
		}
		onLaptop, err := e.laptop.tsidDebug("whois", e.server.ip)
		if err != nil || strings.Contains(onLaptop, `\"users\"`) {
			t.Fatalf("laptop's whois of server shows the capability (wrong direction): %v\n%s", err, onLaptop)
		}
	})

	step("ssh over the tailnet with no static key and no TOFU", func(t *testing.T) {
		waitFor(t, "host keys on laptop", 30*time.Second, func() bool {
			b, _ := os.ReadFile(filepath.Join(e.laptop.dir, "state", "known_hosts"))
			return strings.Contains(string(b), "ssh-ed25519")
		})
		for _, host := range []string{"web", e.server.ip} {
			out, err := e.ssh(host)
			if err != nil || !strings.Contains(out, "tsid-ok") {
				t.Fatalf("ssh %s: %v\n%s", host, err, out)
			}
		}
		lines := e.authorizedKeys(e.user)
		if !strings.HasPrefix(lines, `from="`+e.laptop.ip+",") || !strings.Contains(lines, "tsid:laptop:") {
			t.Fatalf("authorized-keys:\n%s", lines)
		}
	})

	step("root is not granted", func(t *testing.T) {
		if out := e.authorizedKeys("root"); out != "" {
			t.Fatalf("root got keys:\n%s", out)
		}
	})

	step("operator commands", func(t *testing.T) {
		for _, c := range [][]string{
			{"status", "--config", "config.toml"},
			{"list", "--config", "config.toml"},
			{"why", "--config", "config.toml", e.user},
		} {
			out, err := e.server.tsid(c...)
			if err != nil || !strings.Contains(out, map[string]string{"status": "grants held:      1", "list": "laptop", "why": capName}[c[0]]) {
				t.Fatalf("%v: %v\n%s", c, err, out)
			}
			t.Logf("tsid %s:\n%s", c[0], out)
		}
		waitFor(t, "agent discovery", 50*time.Second, func() bool {
			out, err := e.laptop.tsid("status", "--config", "config.toml", "--json")
			return err == nil && strings.Contains(out, `"agents":{`) && strings.Contains(out, `"status":"online"`)
		})
		out, err := e.laptop.tsid("status", "--config", "config.toml")
		if err != nil || !strings.Contains(out, e.user) || !strings.Contains(out, "Discovered agents") {
			t.Fatalf("laptop status: %v\n%s", err, out)
		}
		t.Logf("laptop status:\n%s", out)
	})

	step("grant removed from policy revokes within seconds", func(t *testing.T) {
		e.setPolicy()
		d := waitFor(t, "revocation", 30*time.Second, func() bool { return len(e.grants().Nodes) == 0 })
		t.Logf("revoked %v after the policy reload", d.Round(time.Millisecond))
		if d > 10*time.Second {
			t.Errorf("revocation took %v", d)
		}
		if out, err := e.ssh("web"); err == nil {
			t.Fatalf("login still works:\n%s", out)
		}
	})

	step("grant re-added restores access", func(t *testing.T) {
		e.setPolicy(e.userCap(`, "options": ["no-pty"]`))
		d := waitFor(t, "re-grant", 60*time.Second, e.granted)
		t.Logf("restored %v after the policy reload", d.Round(time.Millisecond))
		if d > 10*time.Second {
			t.Errorf("re-grant took %v", d)
		}
		if lines := e.authorizedKeys(e.user); !strings.Contains(lines, ",no-pty ssh-ed25519") {
			t.Fatalf("options missing:\n%s", lines)
		}
		if out, err := e.ssh("web"); err != nil || !strings.Contains(out, "tsid-ok") {
			t.Fatalf("ssh: %v\n%s", err, out)
		}
	})

	step("unknown option in the capability grants nothing", func(t *testing.T) {
		// Only the capability value changes here, which the netmap watch
		// may not report: this covers the periodic recheck.
		e.setPolicy(e.userCap(`, "options": ["permitopen=\"x:1\""]`))
		d := waitFor(t, "drop", 30*time.Second, func() bool { return len(e.grants().Nodes) == 0 })
		t.Logf("dropped %v after the value changed", d.Round(time.Millisecond))
		if d > 10*time.Second {
			t.Errorf("drop took %v", d)
		}
		e.setPolicy(e.userCap(""))
		waitFor(t, "re-grant", 30*time.Second, e.granted)
	})

	step("node_id that does not match WhoIs is refused", func(t *testing.T) {
		code, body := e.post(`{"proto":2,"node_id":"nSOMEONEELSE","login_keys":[]}`)
		if code != http.StatusForbidden || !strings.Contains(body, "node_id") {
			t.Fatalf("%d %s", code, body)
		}
	})

	step("oversized request is refused", func(t *testing.T) {
		code, body := e.post(`{"proto":2,"node_id":"x","login_keys":[{"key":"` + strings.Repeat("A", 70<<10) + `"}]}`)
		if code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%d %s", code, body)
		}
	})

	step("request flood is rate limited", func(t *testing.T) {
		limited := 0
		for range 30 {
			if code, _ := e.post(`{"proto":2,"node_id":"x"}`); code == http.StatusTooManyRequests {
				limited++
			}
		}
		if limited == 0 {
			t.Fatal("no request was rate limited")
		}
		t.Logf("%d of 30 rate limited", limited)
		// The bucket refills; the legitimate client recovers.
		time.Sleep(5 * time.Second)
	})

	step("server rebuilt with new host keys", func(t *testing.T) {
		before, _ := os.ReadFile(filepath.Join(e.laptop.dir, "state", "known_hosts"))
		e.server.agent.stop()
		keygen(t, filepath.Join(e.server.dir, "host_key"))
		e.startSshdOnNewPort()
		e.server.startAgent(e.serverConfig())
		waitFor(t, "new host keys on laptop", 90*time.Second, func() bool {
			now, _ := os.ReadFile(filepath.Join(e.laptop.dir, "state", "known_hosts"))
			return string(now) != string(before) && strings.Contains(string(now), "ssh-ed25519")
		})
	})

	step("killed agent fails closed", func(t *testing.T) {
		waitFor(t, "grant", 60*time.Second, e.granted)
		if e.authorizedKeys(e.user) == "" {
			t.Fatal("no keys before the agent is killed")
		}
		e.server.agent.cmd.Process.Kill()
		<-e.server.agent.done
		if e.authorizedKeys(e.user) == "" {
			t.Fatal("keys vanished immediately; they should last heartbeat_max_age")
		}
		t.Log("waiting out heartbeat_max_age (1m)")
		time.Sleep(62 * time.Second)
		if out := e.authorizedKeys(e.user); strings.Contains(out, "ssh-ed25519") && !strings.Contains(out, "stale") {
			t.Fatalf("stale state still authorizes:\n%s", out)
		}
		e.server.startAgent(e.serverConfig())
		waitFor(t, "recovery", 30*time.Second, func() bool {
			return strings.Contains(e.authorizedKeys(e.user), "\nfrom=") || strings.HasPrefix(e.authorizedKeys(e.user), "from=")
		})
	})

	step("expired node key drops the grant", func(t *testing.T) {
		waitFor(t, "grant", 60*time.Second, e.granted)
		e.headscale("nodes", "expire", "-i", e.nodeID("laptop"))
		d := waitFor(t, "drop", 30*time.Second, func() bool { return len(e.grants().Nodes) == 0 })
		t.Logf("dropped %v after expiry", d.Round(time.Millisecond))
	})

	step("node removed from the tailnet drops the grant", func(t *testing.T) {
		// Bring the laptop back, then delete it.
		laptopKey := e.authKey("--user", e.userID("laptop"))
		e.laptop.up(laptopKey)
		waitFor(t, "grant", 90*time.Second, e.granted)
		e.headscale("nodes", "delete", "-i", e.nodeID("laptop"), "--force")
		d := waitFor(t, "drop", 30*time.Second, func() bool { return len(e.grants().Nodes) == 0 })
		t.Logf("dropped %v after deletion", d.Round(time.Millisecond))
	})

	step("audit log records the history", func(t *testing.T) {
		b, err := os.ReadFile(filepath.Join(e.server.dir, "state", "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"grant_added", "grant_dropped", "capability removed", "rejected"} {
			if !strings.Contains(string(b), want) {
				t.Errorf("audit log lacks %q", want)
			}
		}
	})
}

// Personal servers choose their own account. No app capabilities are present.
func TestPersonalRotation(t *testing.T) {
	e := setup(t, true)
	keygen(t, filepath.Join(e.server.dir, "host_key"))
	e.startSshd()
	e.server.startAgent(e.serverConfig() + fmt.Sprintf("local_user = %q\n", e.user))
	waitFor(t, "personal server", 20*time.Second, func() bool { return strings.Contains(e.server.agent.log.String(), "listening") })
	home := e.laptop.dir
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	cfg := fmt.Sprintf("role = \"client\"\nsocket = \"ts.sock\"\nstate_dir = \"state\"\nsocks5 = %q\nrefresh_interval = \"10s\"\n", e.laptop.socks)
	write(t, filepath.Join(home, ".config/tsid/config.toml"), cfg)
	e.laptop.startAgent(cfg)
	waitFor(t, "personal grant", 60*time.Second, e.granted)
	if e.authorizedKeys("root") != "" {
		t.Fatal("granted root")
	}
	key := filepath.Join(home, ".ssh/tsid/id_ed25519")
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(home, "old_key"), string(before))
	if out, err := e.sshWithKey("web", key); err != nil {
		t.Fatalf("personal login: %v %s", err, out)
	}
	old := e.authorizedKeys(e.user)
	if out, err := e.laptop.tsid("rotate"); err != nil {
		t.Fatalf("rotate: %v %s", err, out)
	}
	waitFor(t, "new key", 40*time.Second, func() bool { v := e.authorizedKeys(e.user); return v != "" && v != old })
	if out, err := e.sshWithKey("web", key); err != nil {
		t.Fatalf("rotated login: %v %s", err, out)
	}
	if _, err := e.sshWithKey("web", "old_key"); err == nil {
		t.Fatal("retired key still works")
	}
}

// Both tailscaled instances forward into the same loopback namespace.
// Give each peer its own port and dial the other peer's port through SOCKS.
func TestBidirectionalPeers(t *testing.T) {
	e := setup(t, true)
	e.direct = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ports := []int{freePort(t), freePort(t)}
	for ports[0] == ports[1] {
		ports[1] = freePort(t)
	}
	var peers []*agent.Agent
	for i, n := range []*node{e.server, e.laptop} {
		keygen(t, filepath.Join(n.dir, "host_key"))
		if _, err := identity.Ensure(n.dir, false); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default(config.Peer, n.dir)
		cfg.LocalUser = e.user
		cfg.Port = ports[i]
		cfg.StateDir = filepath.Join(n.dir, "state")
		cfg.HostKeys = []string{filepath.Join(n.dir, "host_key.pub")}
		cfg.ExtraSourceAddrs = []string{"127.0.0.1", "::1"}
		cfg.Socket = filepath.Join(n.dir, "ts.sock")
		cfg.SOCKS5 = n.socks
		data, err := cfg.Encode()
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(n.dir, "config.toml"), string(data))
		a := agent.New(cfg, tailnet.NewLocal(cfg.Socket), slog.Default())
		a.Client.Port = ports[1-i]
		a.SyncTick = time.Second
		peers = append(peers, a)
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	waitFor(t, "reciprocal grants and host keys", 90*time.Second, func() bool {
		for _, a := range peers {
			if len(a.Server.Grants().Nodes) != 1 || len(a.Client.Hosts().Hosts) != 1 {
				return false
			}
		}
		return true
	})
	for i := range 2 {
		e.sshPort = freePort(t)
		e.startSshd()
		if out, err := e.sshWithKey(e.server.name, filepath.Join(e.laptop.dir, ".ssh/tsid/id_ed25519")); err != nil {
			t.Fatalf("%s to %s: %v %s", e.laptop.name, e.server.name, err, out)
		}
		if i == 0 {
			key := filepath.Join(e.laptop.dir, ".ssh/tsid/id_ed25519")
			old, err := os.ReadFile(key)
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(e.laptop.dir, "retired"), string(old))
			if _, err := identity.Ensure(e.laptop.dir, true); err != nil {
				t.Fatal(err)
			}
			pub, err := os.ReadFile(key + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			waitFor(t, "rotated managed key", 30*time.Second, func() bool {
				data, _ := os.ReadFile(filepath.Join(e.server.dir, ".ssh/authorized_keys"))
				return strings.Contains(string(data), strings.Fields(string(pub))[1])
			})
			if _, err := e.sshWithKey(e.server.name, "retired"); err == nil {
				t.Fatal("retired key still works")
			}
			if out, err := e.sshWithKey(e.server.name, key); err != nil {
				t.Fatalf("rotated login: %s %v", out, err)
			}
		}
		e.sshd.stop()
		e.server, e.laptop = e.laptop, e.server
	}
}
