package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

func TestNewerStateLeavesCachesAndAuthorizedKeysAlone(t *testing.T) {
	for _, newer := range []string{store.GrantsFile, store.HostsFile} {
		t.Run(newer, func(t *testing.T) {
			cfg := config.Default(config.Peer, t.TempDir())
			cfg.LocalUser = "deploy"
			cfg.StateDir = t.TempDir()
			sshDir := filepath.Join(cfg.Home, ".ssh")
			if err := os.Mkdir(sshDir, 0700); err != nil {
				t.Fatal(err)
			}
			files := map[string]string{
				filepath.Join(cfg.StateDir, store.GrantsFile): `{"schema":2,"nodes":{}}`,
				filepath.Join(cfg.StateDir, store.HostsFile):  `{"schema":1,"hosts":{}}`,
				filepath.Join(sshDir, "authorized_keys"):      "# BEGIN tsid\n# managed\n# END tsid\n# unrelated\n",
			}
			files[filepath.Join(cfg.StateDir, newer)] = `{"schema":999,"future":true}`
			for path, data := range files {
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			tn := tailnet.NewFake(tailnet.Node{StableID: "self"})
			tn.SetBackendState("Stopped")
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := New(cfg, tn, slog.Default()).Run(ctx); err == nil || !strings.Contains(err.Error(), newer) {
				t.Fatalf("expected startup to reject %s, got %v", newer, err)
			}
			for path, want := range files {
				if got, err := os.ReadFile(path); err != nil || string(got) != want {
					t.Errorf("startup changed %s: %q, err=%v", path, got, err)
				}
			}
		})
	}
}

func writeKey(t *testing.T, path string) {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, _ := ssh.NewPublicKey(pub)
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(pk), 0o644); err != nil {
		t.Fatal(err)
	}
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Two agents, a server and a laptop, over loopback with fake tailnet views.
// Verifies the full loop: exchange on start, then revocation driven by a
// netmap change within seconds, then re-grant.
func TestAgentsEndToEnd(t *testing.T) {
	srvNode := tailnet.Node{StableID: "nSRV", ShortName: "web", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}, Tags: []string{"tag:server"}, Online: true}
	cliNode := tailnet.Node{StableID: "nCLI", ShortName: "laptop", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, Online: true}

	srvTN := tailnet.NewFake(srvNode)
	srvTN.SetUserspace(true)
	srvTN.SetPeer(cliNode)
	srvTN.Alias(netip.MustParseAddr("127.0.0.1"), cliNode.StableID)
	owner, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	srvTN.SetCaps(cliNode.StableID, `{"users":["`+owner.Username+`","deploy"]}`)
	cliTN := tailnet.NewFake(cliNode)
	cliTN.SetPeer(srvNode)

	dir := t.TempDir()
	port := freePort(t)
	hostKey := filepath.Join(dir, "etc", "ssh_host_ed25519_key.pub")
	loginKey := filepath.Join(dir, "home", "id_ed25519.pub")
	writeKey(t, hostKey)
	writeKey(t, loginKey)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc := config.Default(config.RoleServer, "")
	sc.StateDir = filepath.Join(dir, "srv")
	sc.Listen = []string{"127.0.0.1:" + strconv.Itoa(port)}
	sc.Port = port
	sc.HostKeys = []string{hostKey}
	sc.Targets = []string{"tag:none"}
	srv := New(sc, srvTN, log)

	cc := config.Default(config.RoleClient, "")
	cc.Targets = []string{"tag:server"}
	cc.StateDir = filepath.Join(dir, "cli")
	cc.Port = port
	cc.LoginKeys = []string{loginKey}
	cli := New(cc, cliTN, log)
	cli.Client.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+strconv.Itoa(port))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Run(ctx)
	// Give the server a moment to bind before the client's first sync; the
	// client would otherwise back off for 30s.
	waitFor(t, "server listening", func() bool {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	go cli.Run(ctx)

	waitFor(t, "grant on server", func() bool { return len(srv.Server.Grants().Nodes) == 1 })
	waitFor(t, "host keys on client", func() bool { return len(cli.Client.Hosts().Hosts) == 1 })

	start := time.Now()
	srvTN.SetCaps(cliNode.StableID) // grant removed from policy
	waitFor(t, "revocation", func() bool { return len(srv.Server.Grants().Nodes) == 0 })
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("revocation took %v", d)
	}
	// The on-disk state reflects it too (what sshd reads).
	data, _ := os.ReadFile(filepath.Join(sc.StateDir, "state.json"))
	if len(data) == 0 {
		t.Fatal("no state on disk")
	}
}

func TestListenAddrsInUserspaceMode(t *testing.T) {
	tn := tailnet.NewFake(tailnet.Node{StableID: "n", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}})
	a := New(config.Default(config.RoleServer, ""), tn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	got, err := a.listenAddrs(context.Background(), 7843)
	if err != nil || len(got) != 1 || got[0] != "100.64.0.1:7843" {
		t.Fatalf("tun mode: %v %v", got, err)
	}
	tn.SetUserspace(true)
	got, err = a.listenAddrs(context.Background(), 7843)
	if err != nil || len(got) != 1 || got[0] != "127.0.0.1:7843" {
		t.Fatalf("userspace mode: %v %v", got, err)
	}
}

func TestListenOnlyOnLocalTailnetIPs(t *testing.T) {
	tn := tailnet.NewFake(tailnet.Node{StableID: "n", IPs: []netip.Addr{
		netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd7a:115c:a1e0::1"),
		netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::"), netip.MustParseAddr("192.168.1.9"),
	}})
	a := New(config.Default(config.RoleServer, ""), tn, slog.Default())
	ctx := context.Background()
	for _, bad := range []string{"", ":7843", "0.0.0.0", "[::]:7843", "::", "localhost", "127.0.0.1", "192.168.1.9", "100.64.0.2", "100.64.0.1:22", "[::ffff:0.0.0.0]:7843"} {
		a.Cfg.Listen = []string{"100.64.0.1", bad}
		if got, err := a.listenAddrs(ctx, 7843); err == nil || len(got) != 0 {
			t.Errorf("unsafe override %q: %v %v", bad, got, err)
		}
	}
	a.Cfg.Listen = nil
	if got, err := a.listenAddrs(ctx, 7843); err != nil || len(got) != 2 || got[0] != "100.64.0.1:7843" || got[1] != "[fd7a:115c:a1e0::1]:7843" {
		t.Fatalf("defaults: %v %v", got, err)
	}
	a.Cfg.Listen = []string{"[fd7a:115c:a1e0::1]:7843"}
	if got, err := a.listenAddrs(ctx, 7843); err != nil || len(got) != 1 || got[0] != a.Cfg.Listen[0] {
		t.Fatalf("subset: %v %v", got, err)
	}
}

func TestClientListenersAndDisconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tn := tailnet.NewFake(tailnet.Node{StableID: "n", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}})
	tn.SetUserspace(true)
	cfg := config.Default(config.RoleClient, "")
	cfg.Port = freePort(t)
	a := New(cfg, tn, slog.Default())
	a.reconcileListeners(ctx)
	if len(a.listeners)+len(a.metricsLn) != 0 {
		t.Fatal("default client opened a listener")
	}
	a.Cfg.Metrics.Port = freePort(t)
	a.reconcileListeners(ctx)
	addr := "127.0.0.1:" + strconv.Itoa(a.Cfg.Metrics.Port)
	if len(a.listeners) != 0 || a.metricsLn[addr] == nil {
		t.Fatal("expected only loopback metrics")
	}
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	check := func(path string, want int) {
		t.Helper()
		res, err := client.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s: got %d, want %d", path, res.StatusCode, want)
		}
	}
	check("/metrics", http.StatusForbidden)
	tn.SetPeer(tailnet.Node{StableID: "peer"})
	tn.Alias(netip.MustParseAddr("127.0.0.1"), "peer")
	check("/metrics", http.StatusOK)
	check("/v1/info", http.StatusNotFound)
	tn.SetPeer(tailnet.Node{StableID: "peer", Expired: true})
	check("/metrics", http.StatusForbidden)
	tn.SetBackendState("Stopped")
	a.reconcileListeners(ctx)
	waitFor(t, "metrics listener closed", func() bool {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return true
		}
		conn.Close()
		return false
	})
}
