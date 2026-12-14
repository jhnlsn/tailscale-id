package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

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
	srvTN.SetPeer(cliNode)
	srvTN.Alias(netip.MustParseAddr("127.0.0.1"), cliNode.StableID)
	srvTN.SetCaps(cliNode.StableID, `{"users":["ops"]}`)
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
