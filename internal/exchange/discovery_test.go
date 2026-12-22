package exchange

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/store"
)

func TestDiscoveryWithoutTargetTag(t *testing.T) {
	h := newHarness(t)
	p := serverNode
	p.Tags = nil
	h.cliTN.SetPeer(p)
	h.sync(false)
	retries := map[string]*peerState{}
	discover := func() { h.cli.discover(context.Background(), retries) }
	discover()
	state, err := store.LoadHosts(h.cli.HostsPath())
	if err != nil {
		t.Fatal(err)
	}
	a := state.Agents[p.StableID]
	if a.Status != "online" || a.Version == "" || a.Protocol != Proto || a.Name != p.ShortName {
		t.Fatalf("missing agent: %+v", a)
	}
	if len(state.Hosts)+len(state.Receipts)+len(h.events) != 0 || !state.Heartbeat.IsZero() {
		t.Fatal("discovery changed SSH state")
	}
	h.hs.Close()
	h.advance(14 * time.Minute)
	discover()
	if h.cli.Hosts().Agents[p.StableID] != a {
		t.Fatal("retried before refresh")
	}
	h.advance(time.Minute)
	discover()
	got := h.cli.Hosts().Agents[p.StableID]
	if got.Status != "unreachable" || got.LastSeen != a.LastSeen {
		t.Fatalf("failed refresh: %+v", got)
	}
	h.advance(29 * time.Second)
	discover()
	if retries[p.StableID].failures != 1 {
		t.Fatal("did not back off")
	}
	h.advance(time.Second)
	discover()
	if retries[p.StableID].failures != 2 {
		t.Fatal("did not retry")
	}
	p.Online = false
	h.cliTN.SetPeer(p)
	discover()
	if h.cli.Hosts().Agents[p.StableID].Status != "offline" {
		t.Fatal("missing offline state")
	}
	h.cliTN.RemovePeer(p.StableID)
	discover()
	if len(h.cli.Hosts().Agents)+len(retries) != 0 {
		t.Fatal("removed peer retained")
	}
}

func TestDiscoveryRequiresActiveCaller(t *testing.T) {
	h := newHarness(t)
	p := clientNode
	p.Expired = true
	h.srvTN.SetPeer(p)
	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "http://100.64.0.1:7843"+infoPath, nil)
		req.RemoteAddr = "127.0.0.1:1111"
		w := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("inactive peer got %d", w.Code)
		}
		h.srvTN.RemovePeer(p.StableID)
	}
}

func TestDiscoveryRejectsWrongIdentity(t *testing.T) {
	h := newHarness(t)
	p := serverNode
	h.cliTN.RemovePeer(p.StableID)
	p.StableID = "another-node"
	h.cliTN.SetPeer(p)
	h.cli.discover(context.Background(), map[string]*peerState{})
	if len(h.cli.Hosts().Agents) != 0 {
		t.Fatal("accepted mismatched stable ID")
	}
}

func TestLegacyServerStillExchanges(t *testing.T) {
	h := newHarness(t)
	mux := http.NewServeMux()
	mux.Handle("POST "+Path, h.srv.Handler())
	old := httptest.NewServer(mux)
	defer old.Close()
	h.cli.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, old.Listener.Addr().String())
	}
	h.cli.discover(context.Background(), map[string]*peerState{})
	h.sync(false)
	state := h.cli.Hosts()
	if len(state.Agents) != 0 || state.Hosts[serverNode.StableID] == nil || len(h.srv.Grants().Nodes) != 1 {
		t.Fatal("discovery failure interfered with key exchange")
	}
}
