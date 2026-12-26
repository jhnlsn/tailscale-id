package exchange

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/proof"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

func presentationHarness(t *testing.T, personal bool) (*harness, tailnet.Node, sshkeys.Key) {
	t.Helper()
	h := newHarness(t)
	useSigner(t, h)
	server, publisher := serverNode, clientNode
	publisher.UserID = 7
	if personal {
		server.UserID, server.Tags = 7, nil
		h.srv.LocalUser = testAccount
		h.cli.Targets = []string{"autogroup:self"}
		h.srvTN.SetCaps(publisher.StableID)
	}
	h.srvTN.SetSelf(server)
	h.srvTN.SetPeer(publisher)
	h.cliTN.SetSelf(publisher)
	h.cliTN.SetPeer(server)
	tablet := tailnet.Node{StableID: "nIPAD", ShortName: "ipad", UserID: 7, Online: true, IPs: []netip.Addr{
		netip.MustParseAddr("100.64.0.3"), netip.MustParseAddr("fd7a:115c:a1e0::3"),
	}}
	h.srvTN.SetPeer(tablet)
	h.cliTN.SetPeer(tablet)
	key := newKey(t)
	h.cli.Presented = func(*tailnet.Status) []sshkeys.DeviceKey {
		return []sshkeys.DeviceKey{{SourceID: tablet.StableID, Key: key.String()}}
	}
	return h, tablet, key
}

func TestPresentationExchangeAndWithdrawal(t *testing.T) {
	h, tablet, key := presentationHarness(t, true)
	h.sync(false)
	if err := h.srv.Load(); err != nil {
		t.Fatal(err)
	}
	g := h.srv.Grants()
	n := g.Nodes[testGrantID]
	if n == nil || len(n.Keys) != 1 || len(n.Presented) != 1 || n.Presented[0].SourceID != tablet.StableID {
		t.Fatalf("bad persisted grant: %+v", n)
	}
	if r := h.cli.Hosts().Receipts[serverNode.StableID]; len(r.Rejected) != 0 || !slices.Contains(r.AcceptedKeys, key.Fingerprint()) {
		t.Fatalf("receipt: %+v", r)
	}
	var b bytes.Buffer
	count, err := sshd.AuthorizedKeys(&b, g, testAccount, h.clock(), time.Minute, "127.0.0.1")
	if err != nil || count != 2 ||
		!strings.Contains(b.String(), `from="100.64.0.3,fd7a:115c:a1e0::3" `+key.String()+" tsid:laptop:nCLI:for:ipad:nIPAD") ||
		!strings.Contains(b.String(), `from="100.64.0.2,127.0.0.1" `+h.loginKey.String()) {
		t.Fatalf("source restrictions: %v\n%s", err, b.String())
	}
	if len(h.cli.Hosts().Hosts) != 1 || h.cli.Hosts().Hosts[tablet.StableID] != nil || h.cli.Hosts().Receipts[tablet.StableID] != nil {
		t.Fatal("presentation created an outgoing SSH destination")
	}

	tablet.IPs = []netip.Addr{netip.MustParseAddr("100.64.0.33")}
	h.srvTN.SetPeer(tablet)
	if changed, err := h.srv.Recheck(t.Context()); !changed || err != nil {
		t.Fatalf("address change: %v, %v", changed, err)
	}
	if got := h.srv.Grants().Nodes[testGrantID].Presented; len(got) != 1 || !slices.Equal(got[0].IPs, tablet.IPs) {
		t.Fatalf("source addresses: %+v", got)
	}

	// A withdrawal while the receiver is offline must replace its grant
	// as soon as it comes online, even if a regular refresh isn't due.
	st, _ := h.cliTN.Status(t.Context())
	server, _ := st.PeerByID(serverNode.StableID)
	server.Online = false
	h.cliTN.SetPeer(server)
	h.cli.Presented = nil
	h.sync(false)
	server.Online = true
	h.cliTN.SetPeer(server)
	h.sync(false)
	n = h.srv.Grants().Nodes[testGrantID]
	if n == nil || len(n.Presented) != 0 || len(n.Keys) != 1 {
		t.Fatalf("withdrawal: %+v", n)
	}
	audit, err := os.ReadFile(h.srv.Audit.Path())
	if err != nil || !bytes.Contains(audit, []byte(key.Fingerprint())) {
		t.Fatalf("audit: %v %s", err, audit)
	}
}

func TestPresentedSourceRechecked(t *testing.T) {
	for _, reason := range []string{"tagged", "unknown", "other owner", "shared", "expired", "replaced", "whois mismatch", "userspace"} {
		t.Run(reason, func(t *testing.T) {
			h, tablet, _ := presentationHarness(t, true)
			h.sync(false)
			if len(h.srv.Grants().Nodes[testGrantID].Presented) != 1 {
				t.Fatal("no initial presentation")
			}
			switch reason {
			case "tagged":
				tablet.Tags = []string{"tag:server"}
			case "unknown":
				tablet.UserID = 0
			case "other owner":
				tablet.UserID++
			case "shared":
				tablet.Shared = true
			case "expired":
				tablet.Expired = true
			case "replaced":
				h.srvTN.RemovePeer(tablet.StableID)
				tablet.StableID = "nREPLACEMENT"
			case "whois mismatch":
				h.srvTN.Alias(tablet.IPs[0], clientNode.StableID)
			case "userspace":
				h.srvTN.SetUserspace(true)
			}
			h.srvTN.SetPeer(tablet)
			if changed, err := h.srv.Recheck(t.Context()); !changed || err != nil {
				t.Fatalf("recheck: %v %v", changed, err)
			}
			for range 2 {
				n := h.srv.Grants().Nodes[testGrantID]
				if n == nil || len(n.Keys) != 1 || len(n.Presented) != 0 {
					t.Fatalf("grant: %+v", n)
				}
				h.sync(true)
			}
		})
	}
}

func TestPresentationRequiresActivePublisher(t *testing.T) {
	for _, reason := range []string{"expired grant", "publisher removed", "grant removed", "source grant removed", "tailscaled stopped", "require proof"} {
		t.Run(reason, func(t *testing.T) {
			h, tablet, _ := presentationHarness(t, false)
			h.srvTN.SetCaps(clientNode.StableID, `{"users":["`+testAccount+`"],"options":["no-pty"]}`)
			h.srvTN.SetCaps(tablet.StableID, `{"users":["`+testAccount+`"],"options":["no-port-forwarding"]}`)
			h.sync(true)
			got := h.srv.Grants().Nodes[testGrantID].Presented
			if len(got) != 1 || !slices.Equal(got[0].Options, []string{"no-pty", "no-port-forwarding"}) {
				t.Fatalf("combined options: %+v", got)
			}
			switch reason {
			case "expired grant":
				h.advance(2 * time.Hour)
			case "publisher removed":
				h.srvTN.RemovePeer(clientNode.StableID)
			case "grant removed":
				h.srvTN.SetCaps(clientNode.StableID)
			case "source grant removed":
				h.srvTN.SetCaps(tablet.StableID, `{"users":["another"]}`)
			case "tailscaled stopped":
				h.srvTN.SetBackendState("Stopped")
			case "require proof":
				h.srv.RequireProof = true
			}
			if _, err := h.srv.Recheck(t.Context()); err != nil {
				t.Fatal(err)
			}
			g := h.srv.Grants()
			for _, n := range []*store.NodeGrant{g.Nodes[testGrantID], g.Pending[testGrantID]} {
				if n != nil && len(n.Presented) != 0 {
					t.Fatalf("retained a presented key: %+v", n)
				}
			}
		})
	}
}

func TestPresentationProofAndParsing(t *testing.T) {
	h, tablet, key := presentationHarness(t, false)
	h.srvTN.SetCaps(tablet.StableID, ownerCap)
	for _, reason := range []string{"unsigned login", "unsigned presentation", "other account", "other server", "tampered", "stale", "options", "too many", "conflicting commands"} {
		t.Run(reason, func(t *testing.T) {
			lk, err := proof.Sign(h.cli.Signer, clientNode.StableID, serverNode.StableID, testAccount, h.loginKey, h.clock())
			if err != nil {
				t.Fatal(err)
			}
			server, account, now := serverNode.StableID, testAccount, h.clock()
			keys := h.cli.Presented(nil)
			switch reason {
			case "unsigned login":
				lk = nil
			case "other account":
				account = "other"
			case "other server":
				server = "other"
			case "stale":
				now = now.Add(-time.Hour)
			case "options":
				keys[0].Key = "no-pty " + key.String()
			case "too many":
				keys = slices.Repeat(keys, sshkeys.MaxKeys+1)
			case "conflicting commands":
				h.srvTN.SetCaps(clientNode.StableID, `{"users":["`+testAccount+`"],"options":["command=\"a\""]}`)
				h.srvTN.SetCaps(tablet.StableID, `{"users":["`+testAccount+`"],"options":["command=\"b\""]}`)
			}
			p, err := proof.SignPresentation(h.cli.Signer, clientNode.StableID, server, account, h.loginKey, keys, now)
			if err != nil {
				t.Fatal(err)
			}
			if reason == "tampered" {
				p.Keys[0].Key = newKey(t).String()
			}
			if reason == "unsigned presentation" {
				p.Proof = nil
			}
			body, _ := json.Marshal(Request{NodeID: clientNode.StableID, Proto: Proto, Account: testAccount, LoginKeys: []LoginKey{{Key: h.loginKey.String(), Proof: lk}}, Presentation: p})
			if res, _ := post(t, h, body); res.StatusCode != http.StatusOK {
				t.Fatal(res.StatusCode)
			}
			if n := h.srv.Grants().Nodes[testGrantID]; n == nil || len(n.Keys) != 1 || len(n.Presented) != 0 {
				t.Fatalf("bad presentation affected ordinary grant: %+v", n)
			}
		})
	}
}

// Protect source IDs and extra keys during a rolling upgrade. Even if the
// server rolls back between discovery and exchange, the receipt must not
// claim support without a positive acknowledgement.
func TestPresentationOlderPeer(t *testing.T) {
	for _, advertise := range []bool{false, true} {
		h, _, key := presentationHarness(t, false)
		legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == infoPath {
				writeJSON(w, http.StatusOK, agentInfo{Service: "tsid", NodeID: serverNode.StableID,
					Version: "v0.4.0", Protocol: Proto, Presentations: advertise})
				return
			}
			req, err := DecodeRequest(r.Body)
			if err != nil || (req.Presentation != nil) != advertise || len(req.LoginKeys) != 1 || req.LoginKeys[0].Key != h.loginKey.String() {
				t.Errorf("unexpected request: %+v %v", req, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			writeJSON(w, http.StatusOK, Response{Proto: Proto, NodeID: serverNode.StableID,
				Receipt: Receipt{AcceptedKeys: []string{h.loginKey.Fingerprint()}}})
		}))
		h.cli.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, legacy.Listener.Addr().String())
		}
		h.sync(true)
		legacy.Close()
		rc := h.cli.Hosts().Receipts[serverNode.StableID]
		if rc.Error != "" || !slices.Contains(rc.AcceptedKeys, h.loginKey.Fingerprint()) || slices.Contains(rc.AcceptedKeys, key.Fingerprint()) ||
			len(rc.Rejected) != 1 || !strings.Contains(rc.Rejected[0].Reason, "presented keys") {
			t.Fatalf("legacy receipt: %+v", rc)
		}
	}
}

func TestUnverifiedPresenterDoesNotExtendDirectGrant(t *testing.T) {
	for _, failure := range []string{"stopped", "whois"} {
		t.Run(failure, func(t *testing.T) {
			h, tablet, _ := presentationHarness(t, false)
			h.srvTN.SetCaps(tablet.StableID, ownerCap)
			h.sync(false)
			before := h.srv.Grants().Nodes[testGrantID]
			if len(before.Presented) != 1 {
				t.Fatal("missing presentation")
			}
			h.advance(9 * time.Minute)
			if failure == "stopped" {
				h.srvTN.SetBackendState("Stopped")
			} else {
				h.srv.TN = &brokenWhoIs{Fake: h.srvTN, fail: true}
			}
			if changed, err := h.srv.Recheck(t.Context()); !changed || (err != nil) != (failure == "whois") {
				t.Fatalf("recheck: %v %v", changed, err)
			}
			after := h.srv.Grants().Nodes[testGrantID]
			if after == nil || len(after.Presented) != 0 || !after.Rechecked.Equal(before.Rechecked) {
				t.Fatalf("unverified presenter: %+v", after)
			}
			h.advance(time.Minute)
			if err := h.srv.Heartbeat(); err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			if n, err := sshd.AuthorizedKeys(&b, h.srv.Grants(), testAccount, h.clock(), 10*time.Minute); err != nil || n != 0 {
				t.Fatalf("direct grant outlived its last successful check: %v %s", err, b.String())
			}
		})
	}
}
