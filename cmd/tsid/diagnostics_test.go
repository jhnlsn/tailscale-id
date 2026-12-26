package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/doctor"
	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

type diagnosticClient struct {
	*tailnet.Fake
	capability string
	statusErr  error
}

func (c *diagnosticClient) Status(ctx context.Context) (*tailnet.Status, error) {
	if c.statusErr != nil {
		return nil, c.statusErr
	}
	return c.Fake.Status(ctx)
}

func (c *diagnosticClient) WhoIs(ctx context.Context, addr, capName string) (*tailnet.WhoIs, error) {
	c.capability = capName
	return c.Fake.WhoIs(ctx, addr, capName)
}

// Deliver one notification and end the watch without timers or signals.
func (c *diagnosticClient) Watch(context.Context) (<-chan struct{}, error) {
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	close(ch)
	return ch, nil
}

func TestCLIDebug(t *testing.T) {
	tn := &diagnosticClient{Fake: tailnet.NewFake(tailnet.Node{StableID: "self"})}
	tn.SetInfo(tailnet.Info{Version: "test-version"})
	const addr = "100.64.0.2"
	tn.SetPeer(tailnet.Node{StableID: "peer", IPs: []netip.Addr{netip.MustParseAddr(addr)}})
	tn.SetCaps("peer", `{"users":["deploy"],"options":["no-pty"]}`, `{"users":["*"]}`)
	debug := func(args ...string) string {
		t.Helper()
		out, _ := captureCLI(t, func() {
			if err := runDebug(t.Context(), args, tn); err != nil {
				t.Fatal(err)
			}
		})
		return out
	}
	var status struct {
		Status tailnet.Status
		Info   tailnet.Info
	}
	if err := json.Unmarshal([]byte(debug("status")), &status); err != nil || status.Status.Self.StableID != "self" || status.Info.Version != "test-version" {
		t.Fatalf("status: %+v, %v", status, err)
	}
	var who struct {
		Node     tailnet.Node
		Caps     []string     `json:"cap_values"`
		Grant    policy.Grant `json:"effective_grant"`
		Problems []policy.Problem
	}
	if err := json.Unmarshal([]byte(debug("whois", addr)), &who); err != nil {
		t.Fatal(err)
	}
	if tn.capability != policy.DefaultCapability || who.Node.StableID != "peer" || len(who.Caps) != 2 ||
		!who.Grant.Equal(policy.Grant{"deploy": {"no-pty"}}) || len(who.Problems) != 1 || who.Problems[0].Entry != 1 {
		t.Fatalf("whois capability %q: %+v", tn.capability, who)
	}
	debug("whois", addr, "example.com/ssh")
	if tn.capability != "example.com/ssh" {
		t.Fatalf("ignored capability override: %s", tn.capability)
	}
	if err := runDebug(t.Context(), []string{"whois", "100.64.0.3"}, tn); !errors.Is(err, tailnet.ErrNotFound) {
		t.Fatalf("unknown peer: %v", err)
	}
	requireText(t, debug("watch"), "watching the IPN bus", "change: state=Running peers=1")
	tn.statusErr = errors.New("offline")
	requireText(t, debug("watch"), "change; status error: offline")
	if err := runDebug(t.Context(), []string{"status"}, tn); !errors.Is(err, tn.statusErr) {
		t.Fatalf("status error: %v", err)
	}
}

func statusText(t *testing.T, tn tailnet.Client) string {
	t.Helper()
	cfg, path, err := resolveConfig("")
	if err != nil {
		t.Fatal(err)
	}
	out, _ := captureCLI(t, func() {
		if err := runStatus(t.Context(), cfg, path, tn, false); err != nil {
			t.Fatal(err)
		}
	})
	return out
}

func TestCLIStatusReceipts(t *testing.T) {
	state := cliHome(t, `local_user = "deploy"
shadow = true`)
	tn := &diagnosticClient{Fake: tailnet.NewFake(tailnet.Node{ShortName: "desktop"})}
	now := time.Now()
	h := &store.Hosts{Heartbeat: now, Agents: map[string]store.Agent{
		"a": {Name: "workstation", Status: "online", LastSeen: now},
		"b": {Name: "laptop", Status: "offline", LastSeen: now},
	}, Receipts: map[string]*store.Receipt{
		"a": {PeerName: "workstation", Time: now, AcceptedUsers: []string{"deploy"}},
		"b": {PeerName: "laptop", Time: now, Error: "exchange failed",
			LastSuccess: &store.Receipt{Time: now.Add(-time.Minute), AcceptedUsers: []string{"deploy"}, AcceptedKeys: []string{"key"}},
			Rejected:    []store.Rejected{{Reason: "key rejected"}}},
	}}
	saveState(t, state, store.HostsFile, h)
	out := statusText(t, tn)
	requireText(t, out, "deploy (shadow mode)", "Running as desktop", "STALE", "exchange failed; last success", "(users deploy, 1 keys); key rejected")
	agents, receipts, ok := strings.Cut(out, "Receipts (")
	if !ok {
		t.Fatalf("missing receipt section: %s", out)
	}
	for _, section := range []string{agents, receipts} {
		requireText(t, section, "laptop", "workstation")
		if strings.Index(section, "laptop") > strings.Index(section, "workstation") {
			t.Errorf("peers out of order: %s", section)
		}
	}
	tn.statusErr = errors.New("offline")
	saveState(t, state, store.HostsFile, store.Hosts{})
	requireText(t, statusText(t, tn), "unreachable (offline)", "No exchanges yet")
}

func TestCLIDoctorReportsFailures(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // Keep the ssh -V probe isolated.
	cfg := config.Default(config.RoleClient, t.TempDir())
	cfg.StateDir = t.TempDir()
	tn := tailnet.NewFake(tailnet.Node{ShortName: "desktop"})
	var out strings.Builder
	if err := runDoctor(t.Context(), cfg, tn, false, &out); !errors.Is(err, exitError(1)) {
		t.Fatalf("expected a failed health check, got %v", err)
	}
	requireText(t, out.String(), "FAIL", "host state is stale")
	out.Reset()
	if err := runDoctor(t.Context(), cfg, tn, true, &out); err != nil {
		t.Fatal(err)
	}
	var checks []doctor.Check
	if err := json.Unmarshal([]byte(out.String()), &checks); err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		if c.Name == "host-state" && c.Level == doctor.Fail {
			return
		}
	}
	t.Fatalf("JSON omitted failed check: %v", checks)
}
