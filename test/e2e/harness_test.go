//go:build e2e

// Package e2e runs tsid against a real control server and real tailscaled
// processes, all on this machine and unprivileged:
//
//   - headscale as the control server (it supports app capability grants)
//   - two tailscaled in userspace-networking mode, a "server" and a "laptop"
//   - the tsid binary as each node's agent
//   - an unprivileged sshd behind the server node, and ssh from the laptop
//     through `tailscale nc`
//
// Nothing touches the machine's own Tailscale, and nothing is sent to
// Tailscale's services. Run with scripts/e2e.sh, which fetches and builds the
// three binaries, or set HEADSCALE_BIN, TAILSCALED_BIN and TAILSCALE_BIN.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const capName = "github.com/jhnlsn/tailscale-id/cap/ssh"

type bins struct{ headscale, tailscaled, tailscale, tsid string }

type env struct {
	t    *testing.T
	root string // short path: unix sockets are limited to ~100 bytes
	b    bins
	user string // local account sshd runs as

	hsURL    string
	hsConfig string
	hs       *proc
	policy   string // policy file path

	server, laptop *node
	sshd           *proc
	sshPort        int
}

type node struct {
	cli     string // this node's build of tsid
	managed bool   // sshd reads the peer's managed file
	e       *env
	name    string
	dir     string
	socks   string
	daemon  *proc
	agent   *proc
	ip      string
}

type proc struct {
	name   string
	cmd    *exec.Cmd
	cancel context.CancelFunc
	log    *lockedBuffer
	done   chan struct{}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (e *env) start(name, dir string, environ []string, bin string, args ...string) *proc {
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), environ...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	p := &proc{name: name, cmd: cmd, cancel: cancel, log: &lockedBuffer{}, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = p.log, p.log
	if err := cmd.Start(); err != nil {
		e.t.Fatalf("starting %s: %v", name, err)
	}
	go func() { cmd.Wait(); close(p.done) }()
	e.t.Cleanup(func() {
		p.stop()
		if dir := os.Getenv("E2E_LOG_DIR"); dir != "" {
			os.WriteFile(filepath.Join(dir, name+".log"), []byte(p.log.String()), 0o600)
		}
		if e.t.Failed() {
			e.t.Logf("---- %s log (tail) ----\n%s", name, tail(p.log.String(), 40))
		}
	})
	return p
}

func (p *proc) stop() {
	p.cancel()
	<-p.done
}

func tail(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func freeUDPPort(t *testing.T) int {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// run executes a command in dir and returns its combined output.
func run(dir, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	return b.String(), err
}

func (e *env) must(dir, bin string, args ...string) string {
	e.t.Helper()
	out, err := run(dir, bin, args...)
	if err != nil {
		e.t.Fatalf("%s %s: %v\n%s", filepath.Base(bin), strings.Join(args, " "), err, out)
	}
	return out
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < timeout {
		if cond() {
			return time.Since(start)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, what)
	return 0
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func findBins(t *testing.T, root string) bins {
	b := bins{headscale: os.Getenv("HEADSCALE_BIN"), tailscaled: os.Getenv("TAILSCALED_BIN"), tailscale: os.Getenv("TAILSCALE_BIN")}
	if b.headscale == "" || b.tailscaled == "" || b.tailscale == "" {
		t.Skip("set HEADSCALE_BIN, TAILSCALED_BIN and TAILSCALE_BIN (or use scripts/e2e.sh)")
	}
	b.tsid = filepath.Join(root, "tsid")
	if out, err := run("", "go", "build", "-o", b.tsid, "../../cmd/tsid"); err != nil {
		t.Fatalf("building tsid: %v\n%s", err, out)
	}
	return b
}

func (e *env) startHeadscale() {
	t := e.t
	dir := filepath.Join(e.root, "hs")
	port := freePort(t)
	e.hsURL = "http://127.0.0.1:" + strconv.Itoa(port)
	e.policy = filepath.Join(dir, "policy.json")
	e.hsConfig = filepath.Join(dir, "config.yaml")
	// headscale's embedded DERP relay over plain HTTP on loopback (the
	// nodes set TS_DEBUG_USE_DERP_HTTP), so no traffic leaves this machine.
	write(t, e.hsConfig, fmt.Sprintf(`server_url: %s
listen_addr: 127.0.0.1:%d
metrics_listen_addr: 127.0.0.1:%d
grpc_listen_addr: 127.0.0.1:%d
noise:
  private_key_path: %s/noise.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: e2e
    region_name: e2e
    stun_listen_addr: 127.0.0.1:%d
    private_key_path: %s/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: %s/db.sqlite
log:
  level: info
policy:
  mode: file
  path: %s
dns:
  magic_dns: true
  base_domain: tsid.test
  override_local_dns: false
  nameservers:
    global: []
unix_socket: %s/hs.sock
unix_socket_permission: "0700"
logtail:
  enabled: false
`, e.hsURL, port, freePort(t), freePort(t), dir, freeUDPPort(t), dir, dir, e.policy, dir))
}

func (e *env) headscale(args ...string) string {
	e.t.Helper()
	return e.must(filepath.Join(e.root, "hs"), e.b.headscale, append([]string{"-c", e.hsConfig}, args...)...)
}

// setPolicy writes the policy file and reloads headscale.
func (e *env) setPolicy(capValues ...string) {
	e.t.Helper()
	app := ""
	if len(capValues) > 0 {
		app = fmt.Sprintf(`, "app": {%q: [%s]}`, capName, strings.Join(capValues, ","))
	}
	write(e.t, e.policy, fmt.Sprintf(`{
  "tagOwners": {"tag:server": ["ops@"]},
  "grants": [
    {"src": ["laptop@"], "dst": ["tag:server"], "ip": ["tcp:7843", "tcp:%d"]%s}
  ]
}`, e.sshPort, app))
	if e.hs != nil {
		e.hs.cmd.Process.Signal(syscall.SIGHUP)
	}
}

func (e *env) userCap(extra string) string {
	return fmt.Sprintf(`{"users": [%q]%s}`, e.user, extra)
}

func (e *env) createUser(name string) int {
	e.t.Helper()
	e.headscale("users", "create", name)
	var users []struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(e.headscale("users", "list", "-o", "json")), &users); err != nil {
		e.t.Fatal(err)
	}
	for _, u := range users {
		if u.Name == name {
			return u.ID
		}
	}
	e.t.Fatalf("user %s not found", name)
	return 0
}

func (e *env) authKey(args ...string) string {
	e.t.Helper()
	out := e.headscale(append([]string{"preauthkeys", "create", "--reusable", "--expiration", "1h", "-o", "json"}, args...)...)
	var k struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal([]byte(out), &k); err != nil || k.Key == "" {
		e.t.Fatalf("preauthkey output %q: %v", out, err)
	}
	return k.Key
}

// userID returns headscale's identifier for a user.
func (e *env) userID(name string) string {
	e.t.Helper()
	var users []struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(e.headscale("users", "list", "-o", "json")), &users); err != nil {
		e.t.Fatal(err)
	}
	for _, u := range users {
		if u.Name == name {
			return strconv.Itoa(u.ID)
		}
	}
	e.t.Fatalf("user %s not found", name)
	return ""
}

// nodeID returns headscale's identifier for a node by hostname.
func (e *env) nodeID(name string) string {
	e.t.Helper()
	var nodes []struct {
		ID        int    `json:"id"`
		Name      string `json:"name"`
		GivenName string `json:"given_name"`
	}
	out := e.headscale("nodes", "list", "-o", "json")
	if err := json.Unmarshal([]byte(out), &nodes); err != nil {
		e.t.Fatalf("%v: %s", err, out)
	}
	for _, n := range nodes {
		if n.GivenName == name || n.Name == name {
			return strconv.Itoa(n.ID)
		}
	}
	e.t.Fatalf("node %s not found in %s", name, out)
	return ""
}

func (e *env) newNode(name string) *node {
	n := &node{e: e, cli: e.b.tsid, name: name, dir: filepath.Join(e.root, name), socks: "127.0.0.1:" + strconv.Itoa(freePort(e.t))}
	if err := os.MkdirAll(n.dir, 0o700); err != nil {
		e.t.Fatal(err)
	}
	n.daemon = e.start(name+"-tailscaled", n.dir,
		[]string{"TS_NO_LOGS_NO_SUPPORT=true", "TS_DISABLE_PORTMAPPER=true", "TS_DEBUG_USE_DERP_HTTP=true"},
		e.b.tailscaled, "--tun=userspace-networking", "--socket=ts.sock", "--statedir=.", "--state=tailscaled.state",
		"--port=0", "--socks5-server="+n.socks, "--no-logs-no-support")
	waitFor(e.t, name+" socket", 20*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(n.dir, "ts.sock"))
		return err == nil
	})
	return n
}

func (n *node) ts(args ...string) string {
	n.e.t.Helper()
	return n.e.must(n.dir, n.e.b.tailscale, append([]string{"--socket=ts.sock"}, args...)...)
}

func (n *node) up(key string) {
	n.e.t.Helper()
	n.ts("up", "--login-server="+n.e.hsURL, "--authkey="+key, "--hostname="+n.name, "--accept-dns=false", "--reset", "--timeout=30s")
	n.ip = strings.TrimSpace(n.ts("ip", "-4"))
}

func (n *node) startAgent(config string) {
	write(n.e.t, filepath.Join(n.dir, "config.toml"), config)
	n.agent = n.e.start(n.name+"-agent", n.dir, []string{"SSH_AUTH_SOCK="}, n.cli, "agent", "--config", "config.toml", "--debug")
}

// tsid runs a tsid CLI command against this node's config.
func (n *node) tsid(args ...string) (string, error) {
	return run(n.dir, n.cli, args...)
}

// tsidDebug runs `tsid debug ...` against this node's LocalAPI.
func (n *node) tsidDebug(args ...string) (string, error) {
	cmd := exec.Command(n.cli, append([]string{"debug"}, args...)...)
	cmd.Dir = n.dir
	cmd.Env = append(os.Environ(), "TSID_SOCKET=ts.sock")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func setup(t *testing.T, personal bool) *env {
	base := os.Getenv("E2E_DIR")
	root, err := os.MkdirTemp(base, "tsid-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, root: root, user: u.Username, b: findBins(t, root), sshPort: freePort(t)}

	e.startHeadscale()
	if personal {
		write(t, e.policy, `{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`)
	} else {
		e.setPolicy(e.userCap(""))
	}
	e.hs = e.start("headscale", filepath.Join(root, "hs"), nil, e.b.headscale, "-c", e.hsConfig, "serve")
	waitFor(t, "headscale", 20*time.Second, func() bool {
		_, err := run(filepath.Join(root, "hs"), e.b.headscale, "-c", e.hsConfig, "users", "list")
		return err == nil
	})
	e.createUser("ops")
	laptopID := e.createUser("laptop")

	e.server = e.newNode("web")
	if personal {
		e.server.up(e.authKey("--user", strconv.Itoa(laptopID)))
	} else {
		e.server.up(e.authKey("--tags", "tag:server"))
	}
	e.laptop = e.newNode("laptop")
	e.laptop.up(e.authKey("--user", strconv.Itoa(laptopID)))
	return e
}
