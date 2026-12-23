package exchange

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/time/rate"

	"github.com/jhnlsn/tailscale-id/internal/proof"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

func newKey(t testing.TB) sshkeys.Key {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, _ := ssh.NewPublicKey(pub)
	k, err := sshkeys.Parse(string(ssh.MarshalAuthorizedKey(pk)), "me@laptop")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var (
	serverNode = tailnet.Node{StableID: "nSRV", ShortName: "web", DNSName: "web.example.ts.net",
		IPs:  []netip.Addr{netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")},
		Tags: []string{"tag:server"}, Online: true}
	clientNode = tailnet.Node{StableID: "nCLI", ShortName: "laptop", DNSName: "laptop.example.ts.net",
		IPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, Online: true, UserLogin: "me@example.com"}
)

var testAccount, _ = processAccount()
var testGrantID = grantID(clientNode.StableID, testAccount)
var ownerCap = `{"users":["` + testAccount + `"]}`

// harness wires a server and a client together over loopback, each with its
// own fake view of the tailnet.
type harness struct {
	t        *testing.T
	srvTN    *tailnet.Fake // the server's view: client is a peer
	cliTN    *tailnet.Fake // the client's view: server is a peer
	srv      *Server
	cli      *Client
	hs       *httptest.Server
	now      time.Time
	mu       sync.Mutex
	hostKey  sshkeys.Key
	loginKey sshkeys.Key
	events   []GrantEvent
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, now: time.Now().UTC()}
	h.hostKey, h.loginKey = newKey(t), newKey(t)
	h.srvTN = tailnet.NewFake(serverNode)
	h.srvTN.SetPeer(clientNode)
	h.srvTN.Alias(netip.MustParseAddr("127.0.0.1"), clientNode.StableID)
	h.srvTN.SetCaps(clientNode.StableID, ownerCap)
	h.cliTN = tailnet.NewFake(clientNode)
	h.cliTN.SetPeer(serverNode)

	dir := t.TempDir()
	h.srv = &Server{
		TN: h.srvTN, Capability: "example.com/cap/ssh", GrantTTL: time.Hour,
		StatePath: filepath.Join(dir, "srv", store.GrantsFile),
		Audit:     store.NewAudit(filepath.Join(dir, "srv", store.AuditFile)),
		HostKeys:  func() []sshkeys.Key { return []sshkeys.Key{h.hostKey} },
		OnChange:  func(e GrantEvent) { h.mu.Lock(); h.events = append(h.events, e); h.mu.Unlock() },
		Now:       h.clock,
		Rate:      rate.Inf,
	}
	os.MkdirAll(filepath.Join(dir, "srv"), 0o755)
	os.MkdirAll(filepath.Join(dir, "cli"), 0o755)
	h.hs = httptest.NewServer(h.srv.Handler())
	t.Cleanup(h.hs.Close)
	target := h.hs.Listener.Addr().String()
	h.cli = &Client{
		TN: h.cliTN, Port: 7843, Targets: []string{"tag:server"}, StateDir: filepath.Join(dir, "cli"),
		Refresh:   30 * time.Minute,
		LoginKeys: func() []sshkeys.Key { return []sshkeys.Key{h.loginKey} },
		Audit:     store.NewAudit(filepath.Join(dir, "cli", store.AuditFile)),
		Now:       h.clock,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.HasPrefix(addr, "100.64.0.1:") {
				return nil, &net.OpError{Op: "dial", Err: os.ErrNotExist}
			}
			return (&net.Dialer{}).DialContext(ctx, network, target)
		},
	}
	return h
}

func (h *harness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *harness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

func (h *harness) sync(force bool) {
	h.t.Helper()
	if err := h.cli.Sync(context.Background(), force); err != nil {
		h.t.Fatal(err)
	}
}

func TestHappyPath(t *testing.T) {
	h := newHarness(t)
	h.sync(false)

	g := h.srv.Grants()
	ng := g.Nodes[testGrantID]
	if ng == nil {
		t.Fatal("server holds no grant")
	}
	if _, ok := ng.Users[testAccount]; !ok || len(ng.Keys) != 1 || ng.Keys[0].String() != h.loginKey.String() {
		t.Fatalf("grant %+v", ng)
	}
	if !slices.Equal(ng.IPs, clientNode.IPs) {
		t.Fatalf("grant IPs %v", ng.IPs)
	}

	hosts := h.cli.Hosts()
	he := hosts.Hosts[serverNode.StableID]
	if he == nil || len(he.HostKeys) != 1 || he.HostKeys[0].String() != h.hostKey.String() {
		t.Fatalf("host entry %+v", he)
	}
	if !slices.Contains(he.Names, "web") || !slices.Contains(he.Names, "100.64.0.1") {
		t.Fatalf("names %v", he.Names)
	}
	rc := hosts.Receipts[serverNode.StableID]
	if rc == nil || rc.Error != "" || !slices.Equal(rc.AcceptedUsers, []string{testAccount}) {
		t.Fatalf("receipt %+v", rc)
	}
	// State files exist on disk with the right modes.
	if fi, err := os.Stat(h.srv.StatePath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("server state: %v %v", fi, err)
	}
	kh, _ := os.ReadFile(filepath.Join(h.cli.StateDir, store.KnownHostsFile))
	if !strings.Contains(string(kh), h.hostKey.String()) {
		t.Fatalf("managed known_hosts: %s", kh)
	}
	if len(h.events) != 1 || h.events[0].Event != store.EventGrantAdded {
		t.Fatalf("events %+v", h.events)
	}
}

func TestNoCapability(t *testing.T) {
	h := newHarness(t)
	h.srvTN.SetCaps(clientNode.StableID)
	h.sync(false)
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("grant without capability")
	}
	rc := h.cli.Hosts().Receipts[serverNode.StableID]
	if rc == nil || len(rc.Rejected) == 0 || !strings.Contains(rc.Rejected[len(rc.Rejected)-1].Reason, "no tsid capability") {
		t.Fatalf("receipt %+v", rc)
	}
	// Host keys are public; the client still learns them.
	if h.cli.Hosts().Hosts[serverNode.StableID] == nil {
		t.Fatal("host keys not delivered")
	}
}

func TestGrantRemovedAndReadded(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	h.srvTN.SetCaps(clientNode.StableID) // admin removes the grant
	if changed, err := h.srv.Recheck(context.Background()); err != nil || !changed {
		t.Fatalf("recheck changed=%v err=%v", changed, err)
	}
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("grant survived capability removal")
	}
	h.srvTN.SetCaps(clientNode.StableID, `{"users":["`+testAccount+`"],"options":["no-pty"]}`)
	h.sync(true)
	ng := h.srv.Grants().Nodes[testGrantID]
	if ng == nil || ng.Users[testAccount][0] != "no-pty" {
		t.Fatalf("re-added grant %+v", ng)
	}
}

func TestCapabilityNarrowedOnRecheck(t *testing.T) {
	h := newHarness(t)
	h.srvTN.SetCaps(clientNode.StableID, `{"users":["`+testAccount+`","other_account"]}`)
	h.sync(false)
	h.srvTN.SetCaps(clientNode.StableID, `{"users":["`+testAccount+`"],"options":["no-pty"]}`)
	h.srv.Recheck(context.Background())
	ng := h.srv.Grants().Nodes[testGrantID]
	if _, ok := ng.Users["other_account"]; ok || ng.Users[testAccount][0] != "no-pty" {
		t.Fatalf("grant not narrowed: %+v", ng.Users)
	}
}

func TestNodeRemovedAndExpired(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	h.srvTN.RemovePeer(clientNode.StableID)
	h.srv.Recheck(context.Background())
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("grant survived node removal")
	}

	h = newHarness(t)
	h.sync(false)
	exp := clientNode
	exp.Expired = true
	h.srvTN.SetPeer(exp)
	h.srv.Recheck(context.Background())
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("grant survived key expiry")
	}
	// And an expired node can't exchange.
	h.sync(true)
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("expired node granted")
	}
}

func TestTTL(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	h.advance(59 * time.Minute)
	h.srv.Recheck(context.Background())
	if len(h.srv.Grants().Nodes) != 1 {
		t.Fatal("grant dropped before TTL")
	}
	h.advance(2 * time.Minute)
	h.srv.Recheck(context.Background())
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("grant survived TTL")
	}
}

func TestServerRebuiltWithNewHostKeys(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	h.hostKey = newKey(t)
	// Rebuilt server: new node key, same stable ID.
	rebuilt := serverNode
	rebuilt.NodeKey = "nodekey:new"
	h.cliTN.SetPeer(rebuilt)
	h.sync(false)
	he := h.cli.Hosts().Hosts[serverNode.StableID]
	if len(he.HostKeys) != 1 || he.HostKeys[0].String() != h.hostKey.String() {
		t.Fatalf("host keys not replaced: %+v", he)
	}
}

func TestServerLeavesClientForgetsHostKeys(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	h.cliTN.RemovePeer(serverNode.StableID)
	h.sync(false)
	if len(h.cli.Hosts().Hosts) != 0 {
		t.Fatal("host keys kept for departed server")
	}
}

func post(t *testing.T, h *harness, body []byte) (*http.Response, ErrorResponse) {
	t.Helper()
	res, err := http.Post(h.hs.URL+Path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var er ErrorResponse
	json.NewDecoder(res.Body).Decode(&er)
	return res, er
}

func TestNodeIDMismatch(t *testing.T) {
	h := newHarness(t)
	body, _ := json.Marshal(Request{Proto: Proto, Account: testAccount, NodeID: "nOTHER", LoginKeys: []LoginKey{{Key: h.loginKey.String()}}})
	res, er := post(t, h, body)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(er.Error, "node_id") {
		t.Fatalf("status %d %+v", res.StatusCode, er)
	}
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("spoofed node granted")
	}
	audit, _ := os.ReadFile(h.srv.Audit.Path())
	if !strings.Contains(string(audit), `"rejected"`) {
		t.Fatalf("rejection not audited: %s", audit)
	}
}

// Browsers on a personal device share its tailnet identity, so a web page must
// not be able to change that device's grant or read this node's identity.
func TestBrowserRequestsAreRefused(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	before := h.srv.Grants().Nodes[grantID(clientNode.StableID, testAccount)]
	if before == nil {
		t.Fatal("no grant to protect")
	}
	noKeys := fmt.Sprintf(`{"proto":2,"node_id":%q,"account":%q,"login_keys":[]}`, clientNode.StableID, testAccount)
	newKeys, _ := json.Marshal(Request{Proto: Proto, Account: testAccount, NodeID: clientNode.StableID, LoginKeys: []LoginKey{{Key: newKey(t).String()}}})
	for _, tc := range []struct {
		name, method, path, body, host string
		header                         map[string]string
		want                           int
	}{
		{"form post", "POST", Path, noKeys, "", map[string]string{"Content-Type": "text/plain;charset=UTF-8"}, http.StatusUnsupportedMediaType},
		{"no content type", "POST", Path, noKeys, "", nil, http.StatusUnsupportedMediaType},
		{"cross-origin", "POST", Path, string(newKeys), "", map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}, http.StatusForbidden},
		{"opaque origin", "POST", Path, string(newKeys), "", map[string]string{"Content-Type": "application/json", "Origin": "null"}, http.StatusForbidden},
		{"fetch metadata", "GET", infoPath, "", "", map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusForbidden},
		{"rebound name", "POST", Path, string(newKeys), "evil.example:7843", map[string]string{"Content-Type": "application/json"}, http.StatusForbidden},
		{"rebound name reading info", "GET", infoPath, "", "evil.example:7843", nil, http.StatusForbidden},
		{"preflight", "OPTIONS", Path, "", "", map[string]string{"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"}, http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, h.hs.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = tc.host
			for k, v := range tc.header {
				req.Header.Set(k, v)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != tc.want || strings.Contains(string(body), serverNode.StableID) || res.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("status %d, want %d: %s", res.StatusCode, tc.want, body)
			}
			after := h.srv.Grants().Nodes[grantID(clientNode.StableID, testAccount)]
			if after == nil || !slices.Equal(fps(after.Keys), fps(before.Keys)) {
				t.Fatal("request changed the grant")
			}
		})
	}
	// What released agents send: an address as the host, over IPv4 or IPv6.
	for _, host := range []string{"100.64.0.1:7843", "[fd7a:115c:a1e0::1]:7843", "100.64.0.1"} {
		req, _ := http.NewRequest("GET", h.hs.URL+infoPath, nil)
		req.Host = host
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("host %s: status %d", host, res.StatusCode)
		}
	}
}

func TestUnknownSource(t *testing.T) {
	h := newHarness(t)
	h.srvTN.RemovePeer(clientNode.StableID)
	body, _ := json.Marshal(Request{Proto: Proto, Account: testAccount, NodeID: clientNode.StableID, LoginKeys: []LoginKey{{Key: h.loginKey.String()}}})
	if res, _ := post(t, h, body); res.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", res.StatusCode)
	}
	if g := h.srv.Grants(); len(g.Pending)+len(g.Nodes) != 0 {
		t.Fatal("unknown caller left a key")
	}
}

func TestOversizedAndMalformed(t *testing.T) {
	h := newHarness(t)
	big := []byte(`{"proto":1,"node_id":"nCLI","login_keys":[{"key":"` + strings.Repeat("A", MaxRequestBytes) + `"}]}`)
	if res, _ := post(t, h, big); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: status %d", res.StatusCode)
	}
	if res, _ := post(t, h, []byte(`{nope`)); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed: status %d", res.StatusCode)
	}
	body, _ := json.Marshal(Request{Proto: 99, NodeID: clientNode.StableID})
	res, er := post(t, h, body)
	if res.StatusCode != http.StatusBadRequest || er.MaxProto != Proto {
		t.Fatalf("bad proto: %d %+v", res.StatusCode, er)
	}
}

func TestRequestFloodIsRateLimited(t *testing.T) {
	h := newHarness(t)
	h.srv.Rate, h.srv.Burst = rate.Every(time.Hour), 3
	body, _ := json.Marshal(Request{Proto: Proto, Account: testAccount, NodeID: clientNode.StableID})
	limited := 0
	for range 20 {
		if res, _ := post(t, h, body); res.StatusCode == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 17 {
		t.Fatalf("limited %d of 20", limited)
	}
}

func TestBadKeysAndHints(t *testing.T) {
	h := newHarness(t)
	var keys []LoginKey
	keys = append(keys, LoginKey{Key: h.loginKey.String(), UserHint: "other_account"})
	keys = append(keys, LoginKey{Key: `command="sh" ` + h.loginKey.String()})
	keys = append(keys, LoginKey{Key: "ssh-ed25519 AAAA"})
	for range 20 {
		keys = append(keys, LoginKey{Key: newKey(t).String()})
	}
	body, _ := json.Marshal(Request{Proto: Proto, Account: testAccount, NodeID: clientNode.StableID, LoginKeys: keys})
	res, err := http.Post(h.hs.URL+Path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := DecodeResponse(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	reasons := ""
	for _, r := range resp.Receipt.Rejected {
		reasons += r.Reason + "\n"
	}
	for _, want := range []string{`user "other_account" not granted`, "options", "unparseable", "more than 16"} {
		if !strings.Contains(reasons, want) {
			t.Errorf("missing rejection %q in:\n%s", want, reasons)
		}
	}
	if n := len(h.srv.Grants().Nodes[testGrantID].Keys); n != 14 {
		t.Fatalf("stored %d keys, want 14", n)
	}
}

func TestClientRejectsImpostorServer(t *testing.T) {
	h := newHarness(t)
	// The server answers with a different node ID than the netmap shows.
	h.srvTN = tailnet.NewFake(tailnet.Node{StableID: "nIMPOSTOR", IPs: serverNode.IPs})
	h.srvTN.SetPeer(clientNode)
	h.srvTN.Alias(netip.MustParseAddr("127.0.0.1"), clientNode.StableID)
	h.srvTN.SetCaps(clientNode.StableID, ownerCap)
	h.srv.TN = h.srvTN
	h.sync(false)
	if len(h.cli.Hosts().Hosts) != 0 {
		t.Fatal("client accepted host keys from impostor")
	}
	if rc := h.cli.Hosts().Receipts[serverNode.StableID]; rc == nil || !strings.Contains(rc.Error, "claims node") {
		t.Fatalf("receipt %+v", rc)
	}
}

func TestBackoffAndTargets(t *testing.T) {
	h := newHarness(t)
	other := tailnet.Node{StableID: "nX", ShortName: "x", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.7")}, Tags: []string{"tag:server"}, Online: true}
	untagged := tailnet.Node{StableID: "nY", ShortName: "y", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.8")}, Online: true}
	h.cliTN.SetPeer(other)
	h.cliTN.SetPeer(untagged)
	h.sync(false)
	rcs := h.cli.Hosts().Receipts
	if rcs["nX"] == nil || rcs["nX"].Error == "" {
		t.Fatal("expected failure receipt for unreachable peer")
	}
	if rcs["nY"] != nil {
		t.Fatal("untagged peer contacted")
	}
	first := rcs["nX"].Time
	h.advance(10 * time.Second)
	h.sync(false)
	if !h.cli.Hosts().Receipts["nX"].Time.Equal(first) {
		t.Fatal("failing peer retried before backoff elapsed")
	}
	h.advance(25 * time.Second)
	h.sync(false)
	if h.cli.Hosts().Receipts["nX"].Time.Equal(first) {
		t.Fatal("failing peer not retried after backoff")
	}
	if backoff(1) != 30*time.Second || backoff(3) != 2*time.Minute || backoff(50) != 5*time.Minute {
		t.Fatal("backoff schedule")
	}
}

func TestRefreshKeepsGrantAlive(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	exp1 := h.srv.Grants().Nodes[testGrantID].Expires
	h.advance(31 * time.Minute)
	h.sync(false)
	exp2 := h.srv.Grants().Nodes[testGrantID].Expires
	if !exp2.After(exp1) {
		t.Fatal("refresh did not extend the grant")
	}
	// Login key change triggers an immediate exchange.
	h.loginKey = newKey(t)
	h.advance(time.Second)
	h.sync(false)
	if h.srv.Grants().Nodes[testGrantID].Keys[0].String() != h.loginKey.String() {
		t.Fatal("new login key not pushed")
	}
}

func FuzzDecodeRequest(f *testing.F) {
	f.Add([]byte(`{"proto":1,"node_id":"n1","login_keys":[{"key":"ssh-ed25519 AAAA"}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		req, err := DecodeRequest(bytes.NewReader(b))
		if err == nil && (len(b) > MaxRequestBytes || req.NodeID == "" || len(req.NodeID) > 128) {
			t.Fatal("invalid request accepted")
		}
	})
}

func FuzzDecodeResponse(f *testing.F) {
	f.Add([]byte(`{"proto":1,"node_id":"n1","host_keys":["ssh-ed25519 AAAA"]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		resp, err := DecodeResponse(bytes.NewReader(b))
		if err == nil && (len(b) > MaxResponseBytes || resp.NodeID == "") {
			t.Fatal("invalid response accepted")
		}
	})
}

func TestRequireProof(t *testing.T) {
	h := newHarness(t)
	h.srv.RequireProof = true
	h.sync(false)
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("granted without proof")
	}
	rc := h.cli.Hosts().Receipts[serverNode.StableID]
	if rc == nil || !strings.Contains(fmt.Sprint(rc.Rejected), "prove_keys") {
		t.Fatalf("receipt %+v", rc)
	}

	// With the private key, the same key is accepted.
	useSigner(t, h)
	h.sync(true)
	if len(h.srv.Grants().Nodes) != 1 {
		t.Fatalf("proven key rejected: %+v", h.cli.Hosts().Receipts[serverNode.StableID])
	}
}

// A proof that doesn't verify is rejected even when proofs are optional.
func TestBadProofRejected(t *testing.T) {
	h := newHarness(t)
	body, _ := json.Marshal(Request{Proto: Proto, Account: testAccount, NodeID: clientNode.StableID,
		LoginKeys: []LoginKey{{Key: h.loginKey.String(), Proof: &proof.Proof{Time: h.clock().Unix(), Signature: "AAAA"}}}})
	post(t, h, body)
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("bad proof accepted")
	}
}

// While tailscaled is stopped, WhoIs finds nobody; grants must survive that.
func TestRecheckKeepsGrantsWhileTailscaleStopped(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	h.srvTN.RemovePeer(clientNode.StableID)
	h.srvTN.SetBackendState("Starting")
	h.srv.Recheck(context.Background())
	if len(h.srv.Grants().Nodes) != 1 {
		t.Fatal("grant dropped while tailscaled was not running")
	}
	h.advance(2 * time.Hour)
	h.srv.Recheck(context.Background())
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("TTL not enforced while tailscaled was not running")
	}
}

// brokenWhoIs is a tailnet whose identity lookups can fail.
type brokenWhoIs struct {
	*tailnet.Fake
	fail bool
}

func (b *brokenWhoIs) WhoIs(ctx context.Context, addr, capability string) (*tailnet.WhoIs, error) {
	if b.fail {
		return nil, errors.New("LocalAPI unavailable")
	}
	return b.Fake.WhoIs(ctx, addr, capability)
}

// Heartbeats show that the agent is alive, not that a grant still holds.
// They must not extend a policy grant that can't be verified.
func TestUnverifiedPolicyGrantLapses(t *testing.T) {
	const maxAge = 10 * time.Minute
	h := newHarness(t)
	tn := &brokenWhoIs{Fake: h.srvTN}
	h.srv.TN = tn
	h.srv.GrantTTL = 24 * time.Hour
	published := 0
	h.srv.Publish = func(g *store.Grants) error {
		var b bytes.Buffer
		var err error
		published, err = sshd.AuthorizedKeys(&b, g, testAccount, h.clock(), maxAge)
		return err
	}
	pass := func(d time.Duration) {
		t.Helper()
		for end := h.clock().Add(d); h.clock().Before(end); {
			h.advance(time.Minute)
			h.srv.Recheck(t.Context())
			if err := h.srv.Heartbeat(); err != nil {
				t.Fatal(err)
			}
		}
	}
	h.sync(false)
	pass(time.Hour)
	if published != 1 {
		t.Fatal("verified grant lapsed")
	}
	tn.fail = true
	pass(maxAge - 2*time.Minute)
	if published != 1 {
		t.Fatal("a short lookup failure dropped the grant")
	}
	pass(4 * time.Minute)
	if published != 0 {
		t.Fatal("grant outlived heartbeat_max_age without verification")
	}
	// The key returns with the first successful recheck, not the next heartbeat.
	tn.fail = false
	if _, err := h.srv.Recheck(t.Context()); err != nil || published != 1 {
		t.Fatalf("grant not restored: published=%d err=%v", published, err)
	}
}

// A node that asked before the policy allowed it is granted as soon as the
// policy changes, without another exchange.
func TestPendingNodeGrantedOnPolicyChange(t *testing.T) {
	h := newHarness(t)
	h.srvTN.SetCaps(clientNode.StableID)
	h.sync(false)
	g := h.srv.Grants()
	if len(g.Nodes) != 0 || len(g.Pending) != 1 {
		t.Fatalf("nodes=%d pending=%d", len(g.Nodes), len(g.Pending))
	}
	h.srvTN.SetCaps(clientNode.StableID, ownerCap)
	h.srv.Recheck(context.Background())
	g = h.srv.Grants()
	if len(g.Nodes) != 1 || len(g.Pending) != 0 || len(g.Nodes[testGrantID].Keys) != 1 {
		t.Fatalf("not promoted: nodes=%d pending=%d", len(g.Nodes), len(g.Pending))
	}
	// Removal parks it again; removing the node forgets it.
	h.srvTN.SetCaps(clientNode.StableID)
	h.srv.Recheck(context.Background())
	if g = h.srv.Grants(); len(g.Nodes) != 0 || len(g.Pending) != 1 {
		t.Fatal("not parked")
	}
	h.srvTN.RemovePeer(clientNode.StableID)
	h.srv.Recheck(context.Background())
	if g = h.srv.Grants(); len(g.Pending) != 0 {
		t.Fatal("pending entry survived node removal")
	}
}

func TestPendingExpires(t *testing.T) {
	h := newHarness(t)
	h.srvTN.SetCaps(clientNode.StableID)
	h.sync(false)
	h.advance(2 * time.Hour)
	h.srvTN.SetCaps(clientNode.StableID, ownerCap)
	h.srv.Recheck(context.Background())
	if g := h.srv.Grants(); len(g.Nodes) != 0 || len(g.Pending) != 0 {
		t.Fatal("stale pending keys were activated")
	}
}

// Logging in again must not leave the client waiting out an old backoff.
func TestNewSelfIdentityResetsBackoff(t *testing.T) {
	h := newHarness(t)
	h.cli.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: os.ErrNotExist}
	}
	h.sync(false)
	h.sync(false)
	first := h.cli.Hosts().Receipts[serverNode.StableID].Time
	h.advance(time.Second)
	self := clientNode
	self.NodeKey = "nodekey:relogin"
	h.cliTN.SetSelf(self)
	h.sync(false)
	if h.cli.Hosts().Receipts[serverNode.StableID].Time.Equal(first) {
		t.Fatal("no immediate retry after the local identity changed")
	}
}

func TestTargetEligibility(t *testing.T) {
	for _, reason := range []string{"expired", "untagged"} {
		t.Run(reason, func(t *testing.T) {
			h := newHarness(t)
			h.sync(false)
			p := serverNode
			p.Online = false
			h.cliTN.SetPeer(p)
			h.sync(false)
			if h.cli.Hosts().Hosts[p.StableID] == nil {
				t.Fatal("lost offline target")
			}
			if reason == "expired" {
				p.Expired = true
			} else {
				p.Tags = nil
			}
			h.cliTN.SetPeer(p)
			h.sync(false)
			state, err := store.LoadHosts(filepath.Join(h.cli.StateDir, store.HostsFile))
			if err != nil || len(state.Hosts) != 0 || len(state.Receipts) != 0 {
				t.Fatalf("stale target: %+v %v", state, err)
			}
		})
	}
}

func TestReceiptAfterFailures(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	h.hs.Close()
	for range 2 {
		h.advance(time.Minute)
		h.sync(true)
		r := h.cli.Hosts().Receipts[serverNode.StableID]
		if r.Error == "" || r.LastSuccess == nil || r.LastSuccess.LastSuccess != nil || !slices.Equal(r.LastSuccess.AcceptedUsers, []string{testAccount}) {
			t.Fatalf("receipt %+v", r)
		}
	}
}

func TestOwnerOnlyAcrossPolicyChanges(t *testing.T) {
	h := newHarness(t)
	t.Setenv("USER", "other_account")
	t.Setenv("LOGNAME", "other_account")
	t.Setenv("SUDO_USER", "other_account")
	both := `{"users":["` + testAccount + `","other_account"]}`
	h.srvTN.SetCaps(clientNode.StableID, both)
	h.sync(false)
	check := func() {
		t.Helper()
		ng := h.srv.Grants().Nodes[testGrantID]
		if ng == nil || ng.Account != testAccount || !slices.Equal(ng.Users.Users(), []string{testAccount}) {
			t.Fatalf("wrong scope: %+v", ng)
		}
	}
	check()
	h.srvTN.SetCaps(clientNode.StableID, `{"users":["other_account"]}`)
	if _, err := h.srv.Recheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.srv.Grants().Nodes) != 0 {
		t.Fatal("policy change redirected a key")
	}
	h.srvTN.SetCaps(clientNode.StableID, both)
	if _, err := h.srv.Recheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestSeparateAccountsOnOneNode(t *testing.T) {
	h := newHarness(t)
	h.srvTN.SetCaps(clientNode.StableID, `{"users":["john","mary"]}`)
	publish := func(account string, k sshkeys.Key) {
		t.Helper()
		body, _ := json.Marshal(Request{Proto: Proto, NodeID: clientNode.StableID, Account: account, LoginKeys: []LoginKey{{Key: k.String()}}})
		if res, _ := post(t, h, body); res.StatusCode != http.StatusOK {
			t.Fatal(res.Status)
		}
	}
	mary := newKey(t)
	publish("john", h.loginKey)
	publish("mary", mary)
	publish("john", newKey(t))
	if err := h.srv.Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.Recheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	g := h.srv.Grants()
	m := g.Nodes[grantID(clientNode.StableID, "mary")]
	if len(g.Nodes) != 2 || m == nil || len(m.Keys) != 1 || m.Keys[0].String() != mary.String() || !slices.Equal(m.Users.Users(), []string{"mary"}) {
		t.Fatalf("Mary's grant changed: %+v", m)
	}
}

func TestRejectUnscopedPublication(t *testing.T) {
	h := newHarness(t)
	for _, req := range []Request{{Proto: 1, Account: testAccount}, {Proto: Proto}, {Proto: Proto, Account: "john,mary"}} {
		req.NodeID = clientNode.StableID
		req.LoginKeys = []LoginKey{{Key: h.loginKey.String()}}
		body, _ := json.Marshal(req)
		if res, _ := post(t, h, body); res.StatusCode != http.StatusBadRequest {
			t.Fatalf("accepted %+v", req)
		}
	}
	if g := h.srv.Grants(); len(g.Pending)+len(g.Nodes) > 0 {
		t.Fatal("stored unscoped keys")
	}
}

func TestLegacyGrantsRequireRepublication(t *testing.T) {
	h := newHarness(t)
	h.sync(false)
	g := h.srv.Grants()
	old := g.Nodes[testGrantID]
	old.Account = ""
	g.Schema = 1
	g.Nodes = map[string]*store.NodeGrant{clientNode.StableID: old}
	g.Pending = map[string]*store.NodeGrant{clientNode.StableID: old}
	if err := store.WriteJSON(h.srv.StatePath, g, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Load(); err != nil {
		t.Fatal(err)
	}
	if g := h.srv.Grants(); len(g.Nodes)+len(g.Pending) != 0 {
		t.Fatal("unscoped state survived upgrade")
	}
	h.sync(true)
	if h.srv.Grants().Nodes[testGrantID] == nil {
		t.Fatal("fresh publication failed")
	}
}

func useSigner(t *testing.T, h *harness) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	k, err := sshkeys.Parse(string(ssh.MarshalAuthorizedKey(signer.PublicKey())), "")
	if err != nil {
		t.Fatal(err)
	}
	h.loginKey = k
	h.cli.Signer = func(sshkeys.Key) (ssh.Signer, func(), error) { return signer, func() {}, nil }
}

func TestPersonalTrust(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*tailnet.Node)
	}{
		{"different owner", func(p *tailnet.Node) { p.UserID = 8 }},
		{"unknown owner", func(p *tailnet.Node) { p.UserID = 0 }},
		{"shared", func(p *tailnet.Node) { p.Shared = true }},
		{"tagged", func(p *tailnet.Node) { p.Tags = []string{"tag:server"} }},
		{"expired", func(p *tailnet.Node) { p.Expired = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			server, client := serverNode, clientNode
			server.UserID, client.UserID = 7, 7
			server.Tags = nil
			h.cliTN.SetSelf(client)
			h.cliTN.SetPeer(server)
			h.srvTN.SetSelf(server)
			h.srvTN.SetPeer(client)
			h.srvTN.SetCaps(client.StableID)
			h.cli.Targets = []string{"autogroup:self"}
			h.srv.LocalUser = "local_receiver"
			h.sync(true)
			if len(h.srv.Grants().Nodes) != 0 {
				t.Fatal("unsigned key authorized")
			}
			useSigner(t, h)
			h.sync(true)
			entry := h.srv.Grants().Nodes[grantID(client.StableID, h.srv.LocalUser)]
			if entry == nil || !slices.Equal(entry.Users.Users(), []string{"local_receiver"}) {
				t.Fatalf("wrong destination: %+v", entry)
			}
			tc.change(&client)
			h.srvTN.SetPeer(client)
			h.sync(true)
			if r := h.cli.Hosts().Receipts[server.StableID]; r == nil || r.Error == "" {
				t.Fatal("accepted changed caller")
			}
			if _, err := h.srv.Recheck(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(h.srv.Grants().Nodes) != 0 {
				t.Fatal("grant survived identity change")
			}
			tc.change(&server)
			h.cliTN.SetPeer(server)
			h.sync(true)
			if len(h.cli.Hosts().Hosts) != 0 {
				t.Fatal("client retained host key")
			}
		})
	}
}

func TestPeerPolicyIsLimitedToInstalledLogin(t *testing.T) {
	h := newHarness(t)
	h.srv.PolicyAccount = "john"
	h.srvTN.SetCaps(clientNode.StableID, `{"users":["john","mary"]}`)
	for account, want := range map[string]int{"john": http.StatusOK, "mary": http.StatusForbidden} {
		body, _ := json.Marshal(Request{Proto: Proto, NodeID: clientNode.StableID, Account: account, LoginKeys: []LoginKey{{Key: h.loginKey.String()}}})
		if res, _ := post(t, h, body); res.StatusCode != want {
			t.Fatalf("account %s: %d", account, res.StatusCode)
		}
	}
	g := h.srv.Grants()
	if len(g.Pending) != 0 || len(g.Nodes) != 1 || g.Nodes[grantID(clientNode.StableID, "john")] == nil {
		t.Fatal("wrong policy grant scope")
	}
}
