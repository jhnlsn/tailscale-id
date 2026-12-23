package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/jhnlsn/tailscale-id/internal/agent"
	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

func publicKey(t *testing.T) sshkeys.Key {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	k, err := sshkeys.Parse(string(ssh.MarshalAuthorizedKey(pk)), "")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPresentCommandsAndLocalAccess(t *testing.T) {
	home := t.TempDir()
	cfg := config.Default(config.Peer, home)
	cfg.LocalUser, cfg.StateDir = "alice", filepath.Join(home, "state")
	// Keep the socket short on macOS.
	dir, err := os.MkdirTemp("/tmp", "tsid-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cfg.Socket = filepath.Join(dir, "sock")
	ln, err := net.Listen("unix", cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("100.64.0.10")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/localapi/v0/status" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(ipnstate.Status{
			BackendState: "Running", TUN: true, Self: &ipnstate.PeerStatus{ID: "laptop", UserID: 7},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				{}: {ID: "nIPAD", UserID: 7, DNSName: "ipad.example.ts.net.", TailscaleIPs: []netip.Addr{ip}},
			},
		})
	})}
	go srv.Serve(ln)
	defer srv.Close()
	path := filepath.Join(home, "config.toml")
	data, err := cfg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(action string, args ...string) {
		t.Helper()
		if err := cmdPresent(t.Context(), append([]string{action, "--config", path}, args...)); err != nil {
			t.Fatal(err)
		}
	}
	k := publicKey(t)
	pubPath := filepath.Join(home, "termius.pub")
	if err := os.WriteFile(pubPath, []byte("# public keys\n"+k.String()+" iPad\n"+k.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", "--from", "ipad", "--dry-run", pubPath)
	if _, err := os.Stat(cfg.StateDir); !os.IsNotExist(err) {
		t.Fatal("dry run modified state")
	}
	run("add", "--from", "ipad", pubPath)
	run("add", "--from", ip.String(), "--key", k.String())
	run("list")
	keys, err := store.LoadPresented(cfg.StateDir)
	if err != nil || len(keys) != 1 || keys[0].Key.Fingerprint() != k.Fingerprint() || keys[0].SourceID != "nIPAD" {
		t.Fatalf("import: %+v %v", keys, err)
	}
	tn := tailnet.NewFake(tailnet.Node{StableID: "laptop", ShortName: "laptop", UserID: 7, IPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}})
	tablet := tailnet.Node{StableID: "nIPAD", ShortName: "renamed", UserID: 7, IPs: []netip.Addr{ip}}
	tn.SetPeer(tablet)
	a := agent.New(cfg, tn, slog.Default())
	check := func(want bool) {
		t.Helper()
		if _, err := a.Server.Recheck(t.Context()); err != nil {
			t.Fatal(err)
		}
		st, _ := tn.Status(t.Context())
		if got := a.Client.Presented(st); (len(got) == 1) != want {
			t.Fatalf("agent publishing: %+v", got)
		}
		authorized, err := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
		if err != nil || strings.Contains(string(authorized), k.String()) != want {
			t.Fatalf("managed block: %s %v", authorized, err)
		}
		if want && (!strings.Contains(string(authorized), `from="100.64.0.10",expiry-time="`) || !strings.Contains(string(authorized), "for:renamed:nIPAD")) {
			t.Fatalf("source and expiry: %s", authorized)
		}
	}
	check(true)
	tn.RemovePeer(tablet.StableID)
	check(false)
	tn.SetPeer(tablet)
	check(true)
	run("remove", "--from", "nIPAD", k.Fingerprint())
	check(false)
}

func TestPresentValidation(t *testing.T) {
	st := &tailnet.Status{BackendState: "Running", Self: tailnet.Node{StableID: "p", UserID: 7}}
	tablet := tailnet.Node{StableID: "n1", UserID: 7, ShortName: "ipad", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}}
	other := tablet
	other.StableID, other.UserID = "n2", 9
	st.Peers = []tailnet.Node{tablet, other}
	for _, name := range []string{"n2", "ipad", "absent", "p"} {
		if _, err := sourceDevice(st, name); err == nil {
			t.Fatalf("accepted %q", name)
		}
	}
	k := publicKey(t)
	for _, bad := range []string{"bad key", "no-pty " + k.String(), "-----BEGIN OPENSSH PRIVATE KEY-----", k.String() + "\n" + k.String()} {
		if _, err := selectPresented(tablet, []string{k.String(), bad}, ""); err == nil {
			t.Fatal("partially imported malformed input")
		}
	}
	dir := t.TempDir()
	if err := addPresented(dir, []store.PresentedKey{{SourceID: "n1", Key: k}}); err != nil {
		t.Fatal(err)
	}
	var batch []store.PresentedKey
	for range sshkeys.MaxKeys {
		batch = append(batch, store.PresentedKey{SourceID: "n2", Key: publicKey(t)})
	}
	if err := addPresented(dir, batch); err == nil {
		t.Fatal("accepted too many keys")
	}
	if got, err := store.LoadPresented(dir); err != nil || len(got) != 1 {
		t.Fatalf("failed batch changed state: %v %v", got, err)
	}
}

type githubTransport func(*http.Request) (*http.Response, error)

func (f githubTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHubSnapshot(t *testing.T) {
	a, b := publicKey(t), publicKey(t)
	body := fmt.Sprintf(`[{"id":1,"key":%q},{"id":2,"key":%q}]`, a.String(), b.String())
	client := &http.Client{Transport: githubTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.github.com/users/octocat/keys?per_page=100" || r.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected GitHub request: %v", r)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	if _, err := githubKeys(t.Context(), client, "../repos"); err == nil {
		t.Fatal("accepted invalid username")
	}
	lines, err := githubKeys(t.Context(), client, "octocat")
	if err != nil || len(lines) != 2 {
		t.Fatal(lines, err)
	}
	keys, err := selectPresented(tailnet.Node{StableID: "n1"}, lines, b.Fingerprint())
	if err != nil || len(keys) != 1 || keys[0].Key.String() != b.String() {
		t.Fatal(keys, err)
	}
	if _, err := selectPresented(tailnet.Node{}, lines, "SHA256:no-match"); err == nil {
		t.Fatal("accepted missing fingerprint")
	}
	body = strings.Repeat(" ", 256<<10+1)
	if _, err := githubKeys(t.Context(), client, "octocat"); err == nil {
		t.Fatal("accepted oversized response")
	}
}

func TestPresentRemoveReusedName(t *testing.T) {
	dir := t.TempDir()
	k := publicKey(t)
	if err := addPresented(dir, []store.PresentedKey{
		{SourceID: "old", Name: "ipad", Key: k},
		{SourceID: "new", Name: "ipad", Key: k},
	}); err != nil {
		t.Fatal(err)
	}
	if err := removePresented(dir, "ipad", k.Fingerprint()); err == nil {
		t.Fatal("ambiguous removal succeeded")
	}
	if err := removePresented(dir, "old", k.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	if got, err := store.LoadPresented(dir); err != nil || len(got) != 1 || got[0].SourceID != "new" {
		t.Fatalf("wrong device removed: %+v %v", got, err)
	}
	if err := removePresented(dir, "", k.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	if got, err := store.LoadPresented(dir); err != nil || len(got) != 0 {
		t.Fatalf("key survived removal: %+v %v", got, err)
	}
}

func TestPresentPreservesUnreadableImports(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, store.PresentedFile)
	for _, data := range []string{`{"schema":2,"keys":false}`, `{"schema":1,"keys":[{}]}`, `{"schema":1,`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := addPresented(dir, []store.PresentedKey{{SourceID: "nIPAD", Key: publicKey(t)}}); err == nil {
			t.Fatalf("accepted invalid state: %s", data)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != data {
			t.Fatalf("replaced invalid state: %s %v", got, err)
		}
	}
}
