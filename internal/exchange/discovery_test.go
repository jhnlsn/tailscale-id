package exchange

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"sync/atomic"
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

func TestDiscoveryPreservesClientState(t *testing.T) {
	h := newHarness(t)
	h.sync(true)
	before := h.cli.Hosts()
	h.advance(5 * time.Minute)
	wake := make(chan struct{}, 1)
	wake <- struct{}{}
	close(wake)
	h.cli.RunDiscovery(t.Context(), wake)
	after, err := store.LoadHosts(h.cli.HostsPath())
	if err != nil {
		t.Fatal(err)
	}
	if after.Agents[serverNode.StableID].Status != "online" || !after.Heartbeat.Equal(before.Heartbeat) ||
		!reflect.DeepEqual(after.Hosts, before.Hosts) || !reflect.DeepEqual(after.Receipts, before.Receipts) {
		t.Fatalf("discovery changed client state: before=%+v after=%+v", before, after)
	}
	if fi, err := os.Stat(h.cli.HostsPath()); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("discovery changed private host cache mode: %v %v", fi, err)
	}
}

func TestDiscoveryBudget(t *testing.T) {
	h := newHarness(t)
	for i := range 8 {
		p := serverNode
		p.StableID = fmt.Sprintf("extra%d", i)
		p.IPs = []netip.Addr{netip.AddrFrom4([4]byte{100, 64, 1, byte(i + 1)})}
		h.cliTN.SetPeer(p)
	}
	var attempts atomic.Int32
	h.cli.Dial = func(context.Context, string, string) (net.Conn, error) {
		attempts.Add(1)
		return nil, errors.New("offline")
	}
	retries := map[string]*peerState{}
	for i, want := range []int32{8, 1, 0} {
		h.cli.discover(t.Context(), retries)
		if got := attempts.Swap(0); got != want {
			t.Fatalf("pass %d: tried %d peers, want %d", i, got, want)
		}
	}
	if len(h.cli.Hosts().Agents) != 0 {
		t.Fatal("failed probes added agents")
	}
}
