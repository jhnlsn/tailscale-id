package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/identity"
	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

func saveState(t *testing.T, dir, file string, data any) {
	t.Helper()
	if err := store.WriteJSON(filepath.Join(dir, file), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCLIGrantInspection(t *testing.T) {
	state := cliHome(t, `local_user = "deploy"
extra_source_addrs = ["127.0.0.1"]
policy_only = true`)
	home := os.Getenv("HOME")
	fp, err := identity.Ensure(home, false)
	if err != nil {
		t.Fatal(err)
	}
	keys, errs := sshkeys.ReadFiles([]string{identity.PublicPath(home)})
	if len(keys) != 1 || len(errs) != 0 {
		t.Fatalf("read public key: %v, %v", keys, errs)
	}
	now := time.Now()
	node := &store.NodeGrant{
		StableID: "n1", Name: "laptop", Account: "deploy", UserLogin: "alex@example.com",
		IPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}, Keys: keys,
		Users:     policy.Grant{"deploy": {"no-pty"}, "other": {}},
		FirstSeen: now, Refreshed: now, Rechecked: now, Expires: now.Add(time.Hour),
	}
	g := &store.Grants{Heartbeat: now, Nodes: map[string]*store.NodeGrant{"n1": node}}
	saveState(t, state, store.GrantsFile, g)
	saveState(t, state, store.HostsFile, store.Hosts{Heartbeat: now, Hosts: map[string]*store.HostEntry{
		"n2": {StableID: "n2", Names: []string{"server", "server.example.ts.net"}, HostKeys: keys},
	}})

	for _, cmd := range []string{"status", "list"} {
		var got struct {
			LocalUser  string `json:"local_user"`
			StateDir   string `json:"state_dir"`
			PolicyOnly bool   `json:"policy_only"`
			Grants     store.Grants
			Hosts      store.Hosts
		}
		if err := json.Unmarshal([]byte(cliOutput(t, cmd, "--json")), &got); err != nil {
			t.Fatal(err)
		}
		if got.Grants.Nodes["n1"] == nil || got.Hosts.Hosts["n2"] == nil {
			t.Errorf("%s missing grant or host: %+v", cmd, got)
		}
		if cmd == "status" && (got.LocalUser != "deploy" || !got.PolicyOnly || got.StateDir != state) {
			t.Errorf("status missing configuration: %+v", got)
		}
	}
	list := strings.Join(strings.Fields(cliOutput(t, "list")), " ")
	requireText(t, list, "GRANTS", "laptop deploy no-pty "+fp, "laptop other - "+fp, "HOST KEYS", "server,server.example.ts.net")
	why := cliOutput(t, "why", "deploy")
	requireText(t, why, fp, "laptop (n1), owner alex@example.com", "100.64.0.1", "deploy (no-pty)", policy.DefaultCapability)
	if strings.Contains(why, "other (no options)") {
		t.Errorf("why returned another user's grant: %s", why)
	}
	out, stderr := invokeCLI(t, 1, "why", "missing")
	if stderr != "" || !strings.Contains(out, `No tsid grant matches "missing"`) {
		t.Fatalf("no match: stdout %q, stderr %q", out, stderr)
	}

	want := `from="100.64.0.1,127.0.0.1",no-pty ` + keys[0].String() + " tsid:laptop:n1\n"
	if got := cliOutput(t, "authorized-keys", "deploy"); got != want {
		t.Errorf("authorized-keys: %q, want %q", got, want)
	}
	for _, user := range []string{"other", "bad user"} {
		if got := cliOutput(t, "authorized-keys", user); got != "" {
			t.Errorf("unexpected keys for %q: %s", user, got)
		}
	}
	otherConfig := filepath.Join(home, "other.toml")
	if err := os.WriteFile(otherConfig, []byte("local_user = \"other\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := cliOutput(t, "authorized-keys", "--config", otherConfig, "--state-dir", state, "deploy"); got != "" {
		t.Errorf("state override bypassed configured login: %s", got)
	}

	g.Shadow = true
	saveState(t, state, store.GrantsFile, g)
	if got := cliOutput(t, "authorized-keys", "deploy"); got != want {
		t.Errorf("shadow preview: %q, want %q", got, want)
	}
	g.Heartbeat = now.Add(-time.Hour)
	node.OwnerID, node.Problems = 42, []string{"ignored entry"}
	saveState(t, state, store.GrantsFile, g)
	requireText(t, cliOutput(t, "why", fp), "same Tailscale owner", "other (no options)", "ignored entry", "state is stale", "shadow mode")
	out, stderr = invokeCLI(t, 0, "authorized-keys", "deploy")
	if out != "" || !strings.Contains(stderr, "state is stale") {
		t.Fatalf("stale state: stdout %q, stderr %q", out, stderr)
	}
}

func TestCLIStatusPresentedKeys(t *testing.T) {
	state := cliHome(t, `local_user = "deploy"`)
	tn := tailnet.NewFake(tailnet.Node{ShortName: "laptop"})
	keys := []store.PresentedKey{{SourceID: "tablet", Key: publicKey(t)}}
	if err := addPresented(state, keys); err != nil {
		t.Fatal(err)
	}
	requireText(t, statusText(t, tn), "1 imported, 0 in local grants")
	keys[0].Name, keys[0].Options = "iPad", []string{"no-pty"}
	local := &store.NodeGrant{StableID: "self", Name: "laptop", Account: "deploy", Users: policy.Grant{"deploy": nil}, Presented: keys}
	saveState(t, state, store.GrantsFile, store.Grants{Local: local})
	requireText(t, statusText(t, tn), "1 imported, 1 in local grants")
	requireText(t, cliOutput(t, "list"), "iPad (via laptop)", "no-pty")
	requireText(t, cliOutput(t, "why", "deploy"), "iPad (tablet)", "presented by: laptop (self)", "deploy (no-pty)")
	var got struct{ Presented []store.PresentedKey }
	if err := json.Unmarshal([]byte(cliOutput(t, "status", "--json")), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Presented) != 1 || got.Presented[0].SourceID != "tablet" {
		t.Fatalf("status missing presented key: %+v", got)
	}

	saveState(t, state, store.PresentedFile, map[string]int{"schema": 999})
	requireText(t, statusText(t, tn), "presented keys:", store.PresentedFile, "host heartbeat:")
	out, stderr := invokeCLI(t, 1, "status", "--json")
	if out != "" {
		t.Errorf("unexpected partial JSON: %q", out)
	}
	requireText(t, stderr, store.PresentedFile, "upgrade tsid")
}

func TestCLIKnownHostsSources(t *testing.T) {
	state := cliHome(t, `role = "client"`)
	h := store.Hosts{Heartbeat: time.Now(), Hosts: map[string]*store.HostEntry{
		"n2": {Names: []string{"server"}, HostKeys: []sshkeys.Key{{Type: "ssh-ed25519", Data: "fresh"}}},
	}}
	saveState(t, state, store.HostsFile, h)
	const want = "[server]:2222 ssh-ed25519 fresh\n"
	if got := cliOutput(t, "known-hosts", "[SERVER]:2222"); got != want {
		t.Errorf("known-hosts: %q, want %q", got, want)
	}
	if got := cliOutput(t, "known-hosts", "unknown"); got != "" {
		t.Errorf("returned unknown host: %q", got)
	}
	old, bad := t.TempDir(), t.TempDir()
	h.Heartbeat = time.Now().Add(-48 * time.Hour)
	h.Hosts["n2"].HostKeys[0].Data = "stale"
	saveState(t, old, store.HostsFile, h)
	saveState(t, bad, store.HostsFile, map[string]int{"schema": 999})
	got := cliOutput(t, "known-hosts", "--state-dir", old, "--state-dir", bad, "--state-dir", state, "[SERVER]:2222")
	if got != want {
		t.Errorf("mixed cache sources: %q, want %q", got, want)
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	other := "deploy"
	if u.Username == other {
		other = "other"
	}
	cfg := "local_user = \"" + other + "\"\nstate_dir = \"~/state\"\n"
	if err := os.WriteFile(config.UserConfigPath(os.Getenv("HOME")), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if got := cliOutput(t, "known-hosts", "server"); got != "" {
		t.Errorf("trusted another account's cache: %q", got)
	}
}

func TestCLIUnreadableState(t *testing.T) {
	state := cliHome(t, `local_user = "deploy"`)
	saveState(t, state, store.GrantsFile, map[string]int{"schema": 999})
	out, stderr := invokeCLI(t, 0, "authorized-keys", "deploy")
	if out != "" || !strings.Contains(stderr, "authorizing no keys") {
		t.Fatalf("unsafe grant fallback: stdout %q, stderr %q", out, stderr)
	}
	for _, args := range [][]string{{"list"}, {"why", "deploy"}} {
		_, stderr := invokeCLI(t, 1, args...)
		requireText(t, stderr, store.GrantsFile, "upgrade tsid")
	}

	state = cliHome(t, `role = "client"`)
	saveState(t, state, store.GrantsFile, map[string]int{"schema": 999})
	requireText(t, cliOutput(t, "status", "--json"), `"grants":null`)
	if got := cliOutput(t, "authorized-keys", "deploy"); got != "" {
		t.Errorf("client returned keys: %q", got)
	}
	saveState(t, state, store.HostsFile, map[string]int{"schema": 999})
	for _, cmd := range []string{"list", "status"} {
		out, stderr := invokeCLI(t, 1, cmd, "--json")
		if out != "" || !strings.Contains(stderr, store.HostsFile) {
			t.Fatalf("%s: stdout %q, stderr %q", cmd, out, stderr)
		}
	}
}

func TestCLIInvalidConfig(t *testing.T) {
	cliHome(t, `role = "client"
unknown_setting = true`)
	for _, args := range [][]string{{"agent"}, {"doctor"}, {"list"}, {"status", "--json"}, {"why", "deploy"}, {"rotate"}} {
		out, stderr := invokeCLI(t, 1, args...)
		if out != "" || !strings.Contains(stderr, "unknown_setting") {
			t.Errorf("tsid %v: stdout %q, stderr %q", args, out, stderr)
		}
	}
	for _, args := range [][]string{{"known-hosts", "server"}, {"authorized-keys", "deploy"}} {
		if got := cliOutput(t, args...); got != "" {
			t.Errorf("tsid %v returned keys despite invalid configuration: %q", args, got)
		}
	}
}

func TestCLIRotateManagedIdentity(t *testing.T) {
	// A legacy client uses HOME, while a peer resolves the actual OS account.
	cliHome(t, `role = "client"`)
	home := os.Getenv("HOME")
	before, err := identity.Ensure(home, false)
	if err != nil {
		t.Fatal(err)
	}
	out := cliOutput(t, "rotate")
	after, err := identity.Ensure(home, false)
	if err != nil || before == after || !strings.Contains(out, "New tsid identity "+after) {
		t.Fatalf("rotated %q to %q: %q, %v", before, after, out, err)
	}
	if err := os.WriteFile(config.UserConfigPath(home), []byte("role = \"client\"\nlogin_keys = [\"~/manual.pub\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, stderr := invokeCLI(t, 1, "rotate")
	requireText(t, stderr, "rotation only applies to the managed identity")
	if fp, err := identity.Ensure(home, false); err != nil || fp != after {
		t.Fatalf("failed rotation changed managed identity: %q, %v", fp, err)
	}
}
