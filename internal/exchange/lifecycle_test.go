package exchange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

// TestPolicyGrantTransitions exercises every edge of a small policy model.
// Columns are the expected states from absent, pending and active respectively.
// Check both the persisted grant and the actual key visible to OpenSSH.
func TestPolicyGrantTransitions(t *testing.T) {
	const absent, pending, active = "absent", "pending", "active"
	for _, step := range []struct {
		name  string
		apply func(*harness)
		next  [3]string
	}{
		{"publish with grant", func(h *harness) {
			h.srvTN.SetCaps(clientNode.StableID, ownerCap)
			h.sync(true)
		}, [3]string{active, active, active}},
		{"publish without grant", func(h *harness) {
			h.srvTN.SetCaps(clientNode.StableID)
			h.sync(true)
		}, [3]string{pending, pending, pending}},
		{"withdraw keys", func(h *harness) {
			h.cli.LoginKeys = nil
			h.sync(true)
		}, [3]string{absent, absent, absent}},
		{"allow", func(h *harness) {
			h.srvTN.SetCaps(clientNode.StableID, ownerCap)
			h.recheck()
		}, [3]string{absent, active, active}},
		{"revoke", func(h *harness) {
			h.srvTN.SetCaps(clientNode.StableID)
			h.recheck()
		}, [3]string{absent, pending, pending}},
		{"offline", func(h *harness) {
			h.srvTN.SetBackendState("Stopped")
			h.recheck()
		}, [3]string{absent, pending, active}},
		{"expire", func(h *harness) {
			h.advance(h.srv.GrantTTL + time.Second)
			h.recheck()
		}, [3]string{absent, absent, absent}},
		{"change login", func(h *harness) {
			h.srv.PolicyAccount = testAccount + "_other"
		}, [3]string{absent, absent, absent}},
		{"change to personal", func(h *harness) {
			h.srv.LocalUser = testAccount
		}, [3]string{absent, absent, absent}},
	} {
		for i, from := range []string{absent, pending, active} {
			t.Run(from+"/"+step.name, func(t *testing.T) {
				h := newHarness(t)
				if from == pending {
					h.srvTN.SetCaps(clientNode.StableID)
				}
				if from != absent {
					h.sync(true)
				}
				checkGrantState(t, h, from)
				h.advance(time.Second)
				step.apply(h)
				if err := h.srv.Load(); err != nil {
					t.Fatal(err)
				}
				checkGrantState(t, h, step.next[i])
			})
		}
	}
}

func checkGrantState(t *testing.T, h *harness, want string) {
	t.Helper()
	g := h.srv.Grants()
	got := "absent"
	switch {
	case len(g.Nodes)+len(g.Pending) > 1:
		t.Fatalf("multiple records for one publication: %+v", g)
	case g.Nodes[testGrantID] != nil:
		got = "active"
	case g.Pending[testGrantID] != nil:
		got = "pending"
	case len(g.Nodes)+len(g.Pending) != 0:
		t.Fatalf("grant for an unexpected account: %+v", g)
	}
	if got != want {
		t.Fatalf("grant state %s, want %s", got, want)
	}
	var out strings.Builder
	n, err := sshd.AuthorizedKeys(&out, g, testAccount, h.clock(), 10*time.Minute)
	if want == "active" {
		if err != nil || n != 1 || !strings.Contains(out.String(), h.loginKey.String()) {
			t.Fatalf("active key missing: %q, %v", out.String(), err)
		}
	} else if n != 0 || out.Len() != 0 {
		t.Fatalf("%s authorized %q", want, out.String())
	}
}

func (h *harness) recheck() {
	h.t.Helper()
	if _, err := h.srv.Recheck(h.t.Context()); err != nil {
		h.t.Fatal(err)
	}
}

// Interleave a new publication between the recheck's snapshot and commit.
// Only the bare-IP lookup is from Recheck. Exchanges use an IP:port pair.
type duringRecheck struct {
	*tailnet.Fake
	publish func()
}

func (tn duringRecheck) WhoIs(ctx context.Context, addr, capability string) (*tailnet.WhoIs, error) {
	who, err := tn.Fake.WhoIs(ctx, addr, capability)
	if addr == clientNode.IPs[0].String() {
		tn.publish()
	}
	return who, err
}

func TestRecheckCannotUndoNewerPublication(t *testing.T) {
	h := newHarness(t)
	h.sync(true)
	h.srvTN.SetCaps(clientNode.StableID)
	next := newKey(t)
	h.srv.TN = duringRecheck{h.srvTN, func() {
		h.advance(time.Second)
		h.srvTN.SetCaps(clientNode.StableID, ownerCap)
		h.loginKey = next
		h.sync(true)
	}}
	if changed, err := h.srv.Recheck(t.Context()); err != nil || changed {
		t.Fatalf("stale recheck committed: changed=%t, err=%v", changed, err)
	}
	g := h.srv.Grants()
	ng := g.Nodes[testGrantID]
	if ng == nil || len(ng.Keys) != 1 || ng.Keys[0].String() != next.String() || len(g.Pending) > 0 {
		t.Fatalf("rotated key lost: %+v", ng)
	}
}

func TestPublicationFailureAndStop(t *testing.T) {
	h := newHarness(t)
	calls := 0
	h.srv.Publish = func(g *store.Grants) error {
		calls++
		return errors.New("SSH file unavailable")
	}
	h.sync(true)
	r := h.cli.Hosts().Receipts[serverNode.StableID]
	if r == nil || !strings.Contains(r.Error, "could not persist grants") || len(r.AcceptedKeys) > 0 || len(h.events) > 0 {
		t.Fatalf("failure reported as success: receipt=%+v events=%v", r, h.events)
	}
	h.srv.StopPublishing()
	h.advance(time.Minute)
	if err := h.srv.Heartbeat(); err != nil {
		t.Fatal(err)
	}
	g, err := store.LoadGrants(h.srv.StatePath)
	if err != nil || !g.Heartbeat.Equal(h.clock()) || calls != 1 {
		t.Fatalf("after stop: calls=%d state=%+v err=%v", calls, g, err)
	}
}

func TestClientCacheRecovery(t *testing.T) {
	h := newHarness(t)
	h.cli.IdentityHosts = filepath.Join(h.cli.StateDir, "hosts.conf")
	h.sync(true)
	for _, path := range []string{h.cli.IdentityHosts, filepath.Join(h.cli.StateDir, store.KnownHostsFile)} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	client := Client{StateDir: h.cli.StateDir, IdentityHosts: h.cli.IdentityHosts, Now: h.clock}
	if err := client.Load(); err != nil {
		t.Fatal(err)
	}
	h.advance(time.Minute)
	if err := client.Heartbeat(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		client.IdentityHosts: "Host web ",
		filepath.Join(client.StateDir, store.KnownHostsFile): h.hostKey.String(),
	} {
		if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), want) {
			t.Fatalf("restoring %s: %s %v", path, data, err)
		}
	}
	if err := os.WriteFile(client.HostsPath(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := client.Load(); err == nil || client.Hosts().Hosts[serverNode.StableID] == nil {
		t.Fatalf("bad reload lost previous state: %v", err)
	}
}

type expiredServer struct{ *tailnet.Fake }

func (tn expiredServer) WhoIs(ctx context.Context, addr, capability string) (*tailnet.WhoIs, error) {
	who, err := tn.Fake.WhoIs(ctx, addr, capability)
	if err == nil {
		who.Node.Expired = true
	}
	return who, err
}

// The status snapshot can become stale before the reply is verified.
func TestClientRechecksServerExpiry(t *testing.T) {
	h := newHarness(t)
	h.cli.TN = expiredServer{h.cliTN}
	h.sync(true)
	got := h.cli.Hosts()
	rc := got.Receipts[serverNode.StableID]
	if len(got.Hosts) != 0 || rc == nil || rc.Error == "" || len(rc.AcceptedKeys) > 0 {
		t.Fatalf("trusted a reply from an expired node: hosts=%v receipt=%+v", got.Hosts, rc)
	}
}

// Each node has its own pending allowance. Updates replace a slot even
// when the node is at capacity, and a different node still gets its own.
func TestPendingAccountLimit(t *testing.T) {
	h := newHarness(t)
	h.srvTN.SetCaps(clientNode.StableID)
	publish := func(nodeID, account, key string) {
		t.Helper()
		body, err := json.Marshal(Request{Proto: Proto, Account: account, NodeID: nodeID, LoginKeys: []LoginKey{{Key: key}}})
		if err != nil {
			t.Fatal(err)
		}
		if res, err := post(t, h, body); res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %v", res.Status, err)
		}
	}
	for i := range 33 {
		publish(clientNode.StableID, fmt.Sprintf("user%d", i), h.loginKey.String())
	}
	replacement := newKey(t)
	publish(clientNode.StableID, "user0", replacement.String())
	g := h.srv.Grants()
	first := g.Pending[grantID(clientNode.StableID, "user0")]
	if len(g.Nodes) != 0 || len(g.Pending) != 32 || g.Pending[grantID(clientNode.StableID, "user32")] != nil ||
		first == nil || len(first.Keys) != 1 || first.Keys[0].String() != replacement.String() {
		t.Fatalf("pending entries: %v", g.Pending)
	}
	other := clientNode
	other.StableID = "another-node"
	h.srvTN.SetPeer(other)
	h.srvTN.Alias(netip.MustParseAddr("127.0.0.1"), other.StableID)
	publish(other.StableID, "user0", h.loginKey.String())
	if h.srv.Grants().Pending[grantID(other.StableID, "user0")] == nil {
		t.Fatal("pending limit not scoped to node")
	}
}

func TestDiscoverySharesExchangeLimit(t *testing.T) {
	h := newHarness(t)
	h.srv.Rate, h.srv.Burst = rate.Every(time.Hour), 1
	h.cli.discover(t.Context(), map[string]*peerState{})
	if len(h.cli.Hosts().Agents) != 1 {
		t.Fatal("initial probe failed")
	}
	h.sync(true)
	rc := h.cli.Hosts().Receipts[serverNode.StableID]
	if rc == nil || !strings.Contains(rc.Error, "rate limited") || len(h.srv.Grants().Nodes) != 0 {
		t.Fatalf("exchange did not share discovery's limit: %+v", rc)
	}
}

func TestServerServeAndShutdown(t *testing.T) {
	h := newHarness(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx, ln) }()
	client := http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://" + ln.Addr().String() + infoPath)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatal(res.Status)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
	if err := h.srv.Serve(t.Context(), ln); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed listener: %v", err)
	}
}

func TestPersonalRecheckRequiresIdentity(t *testing.T) {
	for _, reason := range []string{"daemon stopped", "lookup failed"} {
		t.Run(reason, func(t *testing.T) {
			h := newHarness(t)
			server, peer := serverNode, clientNode
			server.UserID, peer.UserID, server.Tags = 7, 7, nil
			h.cliTN.SetSelf(peer)
			h.cliTN.SetPeer(server)
			h.srvTN.SetSelf(server)
			h.srvTN.SetPeer(peer)
			h.srv.LocalUser = "local_receiver"
			h.cli.Targets = []string{"autogroup:self"}
			useSigner(t, h)
			h.sync(true)
			h.recheck()
			if len(h.srv.Grants().Nodes) != 1 {
				t.Fatal("missing verified personal grant")
			}
			if reason == "daemon stopped" {
				h.srvTN.SetBackendState("Stopped")
			} else {
				h.srv.TN = &brokenWhoIs{Fake: h.srvTN, fail: true}
			}
			h.recheck()
			if g := h.srv.Grants(); len(g.Nodes)+len(g.Pending) != 0 {
				t.Fatal("kept personal access without identity verification")
			}
		})
	}
}

func TestHostKeyFilteringAndWithdrawal(t *testing.T) {
	h := newHarness(t)
	untrusted := serverNode
	untrusted.ShortName = "unverified"
	untrusted.DNSName = "unverified.example.ts.net"
	h.srvTN.SetSelf(untrusted)
	bad := sshkeys.Key{Type: "ssh-ed25519", Data: "AAAA"}
	h.srv.HostKeys = func() []sshkeys.Key { return []sshkeys.Key{bad, h.hostKey} }
	changes := 0
	h.cli.OnHostsChanged = func() { changes++ }
	h.sync(true)
	h.sync(true)
	e := h.cli.Hosts().Hosts[serverNode.StableID]
	if changes != 1 || e == nil || !slices.Equal(e.Names, serverNode.Names()) || len(e.HostKeys) != 1 || e.HostKeys[0].String() != h.hostKey.String() {
		t.Fatalf("host changes=%d, entry=%+v", changes, e)
	}
	h.srv.HostKeys = func() []sshkeys.Key { return []sshkeys.Key{bad} }
	h.sync(true)
	h.sync(true)
	if changes != 2 || len(h.cli.Hosts().Hosts) != 0 {
		t.Fatalf("invalid host keys retained or repeated notifications: %d", changes)
	}
}

func TestAuditFailureDoesNotBlockDecisions(t *testing.T) {
	h := newHarness(t)
	h.srv.Audit = store.NewAudit(t.TempDir()) // Opening a directory for append fails.
	h.cli.Audit = h.srv.Audit
	h.sync(true)
	if len(h.cli.Hosts().Hosts) != 1 || len(h.srv.Grants().Nodes) != 1 {
		t.Fatal("audit failure blocked exchange")
	}
	h.srvTN.SetCaps(clientNode.StableID)
	h.recheck()
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("audit failure blocked revocation")
	}
}

func TestExchangeCounters(t *testing.T) {
	h := newHarness(t)
	h.srvTN.SetCaps(clientNode.StableID)
	h.sync(true) // The exchange succeeded, even though the key was denied.
	h.srvTN.SetCaps(clientNode.StableID, ownerCap)
	h.sync(true)
	h.srvTN.RemovePeer(clientNode.StableID)
	h.sync(true) // Authentication failed before evaluation.
	if ok, failed := h.cli.Stats.Snapshot(); ok != 2 || failed != 1 {
		t.Fatalf("successful exchanges=%d failures=%d", ok, failed)
	}
	const reason = "no tsid capability for this source"
	evaluated, rejected := h.srv.Stats.Snapshot()
	if evaluated != 2 || rejected[reason] != 1 || rejected["source is not a tailnet node"] != 1 {
		t.Fatalf("evaluated=%d rejected=%v", evaluated, rejected)
	}
	delete(rejected, reason)
	if _, again := h.srv.Stats.Snapshot(); again[reason] != 1 {
		t.Fatal("caller mutated rejection counters")
	}
}
