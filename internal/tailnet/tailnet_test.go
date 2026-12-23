package tailnet

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
)

func TestSameOwner(t *testing.T) {
	self := Node{StableID: "self", UserID: 7}
	for _, tc := range []struct {
		name string
		peer Node
		want bool
	}{
		{"personal", Node{StableID: "peer", UserID: 7}, true},
		{"same node", self, false},
		{"missing stable ID", Node{UserID: 7}, false},
		{"different owner", Node{StableID: "peer", UserID: 8}, false},
		{"shared", Node{StableID: "peer", UserID: 7, Shared: true}, false},
		{"tagged", Node{StableID: "peer", UserID: 7, Tags: []string{"tag:web"}}, false},
		{"expired", Node{StableID: "peer", UserID: 7, Expired: true}, false},
	} {
		if self.SameOwner(tc.peer) != tc.want || tc.peer.SameOwner(self) != tc.want {
			t.Errorf("%s: want SameOwner=%v in both directions", tc.name, tc.want)
		}
	}
	for _, id := range []int64{0, -1} {
		if (Node{StableID: "self", UserID: id}).SameOwner(Node{StableID: "peer", UserID: id}) {
			t.Errorf("trusted invalid owner ID %d", id)
		}
	}
}

func TestNodeAddresses(t *testing.T) {
	v4, v6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd7a:115c:a1e0::2")
	n := Node{ShortName: "server", DNSName: "server.example.ts.net", IPs: []netip.Addr{v6, v4, v6}, Tags: []string{"tag:web"}}
	if got := n.Names(); !slices.Equal(got, []string{"server", "server.example.ts.net", v6.String(), v4.String()}) {
		t.Errorf("Names = %v", got)
	}
	if !n.HasAnyTag([]string{"tag:db", "tag:web"}) || n.HasAnyTag([]string{"tag:we"}) {
		t.Error("expected an exact tag match")
	}
	if got, ok := n.PreferredIP(); !ok || got != v4 {
		t.Errorf("PreferredIP = %v, %v, want IPv4", got, ok)
	}
	n.IPs = []netip.Addr{v6}
	if got, ok := n.PreferredIP(); !ok || got != v6 {
		t.Errorf("PreferredIP = %v, %v, want IPv6 fallback", got, ok)
	}
	n.IPs = nil
	n.DNSName = n.ShortName
	if _, ok := n.PreferredIP(); ok || !slices.Equal(n.Names(), []string{"server"}) {
		t.Errorf("unexpected address or duplicate name for %+v", n)
	}
}

func TestNodeFingerprint(t *testing.T) {
	n := Node{StableID: "peer", NodeKey: "key", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, Online: true}
	for _, change := range []func(*Node){
		func(p *Node) { p.StableID = "replacement" },
		func(p *Node) { p.NodeKey = "rotated" },
		func(p *Node) { p.IPs = nil },
		func(p *Node) { p.Online = false },
	} {
		peer := n
		change(&peer)
		if peer.Fingerprint() == n.Fingerprint() {
			t.Errorf("exchange fingerprint unchanged for %+v", peer)
		}
	}
}

func TestListenAddrs(t *testing.T) {
	v4 := netip.MustParseAddr("100.64.0.1")
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
	self := Node{StableID: "self", IPs: []netip.Addr{v6, v4, v6.WithZone("en0"), netip.MustParseAddr("192.0.2.1")}}
	kernel := Status{BackendState: "Running", Self: self}
	userspace := Status{BackendState: "Running", Self: self, Userspace: true}
	for _, tc := range []struct {
		name            string
		st              Status
		requested, want []string
		wantErr         bool
	}{
		{"active only", kernel, nil, []string{"100.64.0.1:7843", "[fd7a:115c:a1e0::1]:7843"}, false},
		{"subset", kernel, []string{"[fd7a:115c:a1e0::1]:7843"}, []string{"[fd7a:115c:a1e0::1]:7843"}, false},
		{"wrong port", kernel, []string{"100.64.0.1:22"}, nil, true},
		{"reject whole list", kernel, []string{"100.64.0.1", "100.64.0.2"}, nil, true},
		{"forwarding", userspace, []string{"127.0.0.1"}, []string{"127.0.0.1:7843"}, false},
		{"no direct userspace bind", userspace, []string{"100.64.0.1"}, nil, true},
		{"disconnected", Status{Self: self, BackendState: "Stopped"}, nil, nil, false},
		{"no identity", Status{BackendState: "Running", Self: Node{IPs: self.IPs}}, nil, nil, false},
		{"expired", Status{BackendState: "Running", Self: Node{StableID: "self", IPs: self.IPs, Expired: true}}, nil, nil, false},
		{"no forwarding without IP", Status{BackendState: "Running", Self: Node{StableID: "self"}, Userspace: true}, nil, nil, false},
	} {
		if got, err := tc.st.ListenAddrs(7843, tc.requested); (err != nil) != tc.wantErr || !slices.Equal(got, tc.want) {
			t.Errorf("%s: ListenAddrs = %v, %v, want %v, error=%v", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestFakePeerLifecycle(t *testing.T) {
	ctx := t.Context()
	f := NewFake(Node{StableID: "self"})
	peer := Node{StableID: "peer", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}}
	f.SetPeer(peer)
	f.Alias(netip.MustParseAddr("127.0.0.1"), peer.StableID)
	f.SetCaps(peer.StableID, `{"users":["me"]}`)
	for _, addr := range []string{"100.64.0.2", "[::ffff:100.64.0.2]:22", "127.0.0.1:7843"} {
		if who, err := f.WhoIs(ctx, addr, "tsid"); err != nil || who.Node.StableID != peer.StableID || len(who.Caps) != 1 {
			t.Errorf("WhoIs(%s) = %+v, %v", addr, who, err)
		}
	}
	if _, err := f.WhoIs(ctx, "invalid", "tsid"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("invalid address returned %v", err)
	}
	before, _ := f.Status(ctx)
	peer.IPs = []netip.Addr{netip.MustParseAddr("100.64.0.3")}
	f.SetPeer(peer)
	f.SetCaps(peer.StableID)
	after, _ := f.Status(ctx)
	original, ok := before.PeerByID(peer.StableID)
	if !ok || !slices.Equal(original.IPs, []netip.Addr{netip.MustParseAddr("100.64.0.2")}) || len(after.Peers) != 1 {
		t.Fatal("peer replacement changed prior snapshot or duplicated peer")
	}
	if _, err := f.WhoIs(ctx, "100.64.0.2", "tsid"); !errors.Is(err, ErrNotFound) {
		t.Errorf("old IP returned %v", err)
	}
	if p, ok := after.PeerByIP(peer.IPs[0]); !ok || p.StableID != peer.StableID {
		t.Errorf("replacement peer missing: %+v", p)
	}
	if who, err := f.WhoIs(ctx, "100.64.0.3", "tsid"); err != nil || len(who.Caps) != 0 {
		t.Errorf("WhoIs after revocation = %+v, %v", who, err)
	}
	f.SetPeer(Node{StableID: "other"})
	f.RemovePeer(peer.StableID)
	st, _ := f.Status(ctx)
	if _, ok := st.PeerByID("other"); !ok {
		t.Error("unrelated peer removed")
	}
	if _, ok := st.PeerByID(peer.StableID); ok {
		t.Error("removed peer still found by ID")
	}
	if _, ok := st.PeerByIP(peer.IPs[0]); ok {
		t.Error("removed peer still found by IP")
	}
	if _, err := f.WhoIs(ctx, "127.0.0.1", "tsid"); !errors.Is(err, ErrNotFound) {
		t.Errorf("alias of removed peer returned %v", err)
	}
}

func TestFakeWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		f := NewFake(Node{})
		ch, err := f.Watch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := <-ch; !ok {
			t.Fatal("missing initial notification")
		}
		f.SetSelf(Node{StableID: "self"})
		f.SetUserspace(true)
		f.SetBackendState("Stopped")
		f.SetInfo(Info{Version: "1.2.3"})
		synctest.Wait()
		if _, ok := <-ch; !ok {
			t.Fatal("missing change notification")
		}
		st, _ := f.Status(ctx)
		if st.Self.StableID != "self" || !st.Userspace || st.Running() {
			t.Errorf("Status = %+v", st)
		}
		if info, err := f.Info(ctx); err != nil || info.Version != "1.2.3" {
			t.Errorf("Info = %+v, %v", info, err)
		}
		cancel()
		if _, ok := <-ch; ok {
			t.Error("expected closed channel after coalesced updates and cancellation")
		}
	})
}
