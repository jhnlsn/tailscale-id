package tailnet

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn"
)

type localTransport func(*http.Request) (*http.Response, error)

func (f localTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type replies map[string]struct {
	code int
	body string
}

// Drive the real LocalAPI decoder without dialing or looking up local credentials.
func testLocal(t *testing.T, responses replies) *Local {
	t.Helper()
	l := NewLocal("")
	l.lc.OmitAuth = true
	l.lc.Transport = localTransport(func(r *http.Request) (*http.Response, error) {
		path, ok := strings.CutPrefix(r.URL.RequestURI(), "/localapi/v0/")
		reply, found := responses[path]
		if !ok || !found || r.Method != http.MethodGet {
			t.Fatalf("unexpected LocalAPI request %s %s", r.Method, r.URL)
		}
		w := httptest.NewRecorder()
		w.WriteHeader(reply.code)
		w.WriteString(reply.body)
		return w.Result(), nil
	})
	return l
}

const peerKey = "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestLocalSocketOverride(t *testing.T) {
	for _, socket := range []string{"", "test.sock"} {
		l := NewLocal(socket)
		if l.lc.Socket != socket || l.lc.UseSocketOnly != (socket != "") {
			t.Errorf("NewLocal(%q) selected socket %q, socket only=%v", socket, l.lc.Socket, l.lc.UseSocketOnly)
		}
	}
}

func TestLocalSharing(t *testing.T) {
	for _, tc := range []struct {
		name, status, whois string
		shared              bool
	}{
		{"ordinary", "", "", false},
		{"shared by another user", `,"AltSharerUserID":8`, `,"Sharer":8`, true},
		{"owned by share recipient", `,"ShareeNode":true`, `,"Hostinfo":{"ShareeNode":true}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testLocal(t, replies{
				"status": {200, `{
					"Self":{"ID":"self","UserID":7},
					"Peer":{"` + peerKey + `":{"ID":"peer","UserID":7` + tc.status + `}}
				}`},
				"whois?addr=100.64.0.2": {200, `{"Node":{"StableID":"peer","User":7` + tc.whois + `}}`},
			})
			st, err := l.Status(t.Context())
			if err != nil || len(st.Peers) != 1 {
				t.Fatalf("Status = %+v, %v", st, err)
			}
			who, err := l.WhoIs(t.Context(), "100.64.0.2", "")
			if err != nil {
				t.Fatal(err)
			}
			wantSameOwner := !tc.shared
			for source, peer := range map[string]Node{"Status": st.Peers[0], "WhoIs": who.Node} {
				if peer.Shared != tc.shared || st.Self.SameOwner(peer) != wantSameOwner {
					t.Errorf("%s peer = %+v, want Shared=%v and SameOwner=%v", source, peer, tc.shared, wantSameOwner)
				}
			}
		})
	}
}

func TestLocalNodeMapping(t *testing.T) {
	l := testLocal(t, replies{
		"status": {200, `{
			"BackendState":"Running","TUN":true,"CurrentTailnet":{"MagicDNSSuffix":"example.ts.net"},
			"Self":{"ID":"self","HostName":"laptop"},"TailscaleIPs":["100.64.0.1"],
			"User":{"7":{"LoginName":"me@example.com"}},
			"Peer":{"` + peerKey + `":{
				"ID":"peer","UserID":7,"PublicKey":"` + peerKey + `",
				"DNSName":"server.example.ts.net.","HostName":"old",
				"TailscaleIPs":["100.64.0.2","fd7a:115c:a1e0::2"],"Tags":["tag:web"],
				"Online":true,"KeyExpiry":"2000-01-01T00:00:00Z"
			}}
		}`},
		"whois?addr=100.64.0.2%3A7843": {200, `{
			"Node":{
				"StableID":"peer","User":7,"Key":"` + peerKey + `",
				"Name":"server.example.ts.net.","ComputedName":"old",
				"Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128","10.0.0.0/8"],
				"Tags":["tag:web"],"Online":true,"KeyExpiry":"2000-01-01T00:00:00Z"
			},
			"UserProfile":{"LoginName":"me@example.com"},
			"CapMap":{"example.com/tsid":[{"users":["me"]},{"users":["deploy"]}],"other":[{"users":["root"]}]}
		}`},
	})
	st, err := l.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Running() || st.Userspace || st.MagicDNSSuffix != "example.ts.net" ||
		st.Self.ShortName != "laptop" || !slices.Equal(st.Self.IPs, []netip.Addr{netip.MustParseAddr("100.64.0.1")}) {
		t.Fatalf("Status = %+v", st)
	}
	want := Node{
		StableID: "peer", UserID: 7, UserLogin: "me@example.com", NodeKey: peerKey,
		ShortName: "server", DNSName: "server.example.ts.net", Tags: []string{"tag:web"},
		IPs:    []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd7a:115c:a1e0::2")},
		Online: true, Expired: true, KeyExpiry: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	if !reflect.DeepEqual(st.Peers, []Node{want}) {
		t.Errorf("Status peers = %+v, want [%+v]", st.Peers, want)
	}
	who, err := l.WhoIs(t.Context(), "100.64.0.2:7843", "example.com/tsid")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(who.Node, want) {
		t.Errorf("WhoIs node = %+v, want %+v", who.Node, want)
	}
	wantCaps := []json.RawMessage{json.RawMessage(`{"users":["me"]}`), json.RawMessage(`{"users":["deploy"]}`)}
	if !reflect.DeepEqual(who.Caps, wantCaps) {
		t.Errorf("WhoIs caps = %s", who.Caps)
	}
}

func TestLocalMissingState(t *testing.T) {
	l := testLocal(t, replies{
		"status":                {200, `{"BackendState":"NeedsLogin"}`},
		"whois?addr=100.64.0.2": {200, `{"Node":{"ComputedName":"fallback","Expired":true},"CapMap":{"other":[{}]}}`},
	})
	st, err := l.Status(t.Context())
	if err != nil || st.Running() || !st.Userspace || st.Self.StableID != "" || st.MagicDNSSuffix != "" {
		t.Fatalf("Status = %+v, %v", st, err)
	}
	who, err := l.WhoIs(t.Context(), "100.64.0.2", "example.com/tsid")
	if err != nil || who.Node.ShortName != "fallback" || who.Node.Online || !who.Node.Expired || len(who.Caps) != 0 {
		t.Fatalf("WhoIs = %+v, %v", who, err)
	}
	l = testLocal(t, replies{"status": {200, `{"Self":{"DNSName":"single.","HostName":"other","Expired":true}}`}})
	if st, err := l.Status(t.Context()); err != nil || st.Self.ShortName != "single" || !st.Self.Expired {
		t.Fatalf("single-label name and explicit expiry = %+v, %v", st, err)
	}
}

func TestLocalWhoIsErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		code     int
		body     string
		notFound bool
	}{
		{"unknown peer", 404, "", true},
		{"missing node", 200, `{"UserProfile":{"LoginName":"me"}}`, true},
		{"daemon failure", 500, "unavailable", false},
		{"malformed reply", 200, "{", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testLocal(t, replies{"whois?addr=100.64.0.2": {tc.code, tc.body}})
			who, err := l.WhoIs(t.Context(), "100.64.0.2", "")
			if who != nil || err == nil || errors.Is(err, ErrNotFound) != tc.notFound {
				t.Fatalf("WhoIs = %+v, %v, want error with ErrNotFound=%v", who, err, tc.notFound)
			}
		})
	}
}

func TestLocalInfo(t *testing.T) {
	l := testLocal(t, replies{
		"status?peers=false": {200, `{"Version":"1.2.3","Self":{"Online":true}}`},
		"prefs":              {200, `{"RunSSH":false}`},
		"tka/status":         {200, `{"Enabled":true}`},
	})
	want := Info{Version: "1.2.3", ControlReachable: true, TailscaleSSH: new(false), TailnetLock: new(true)}
	if got, err := l.Info(t.Context()); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Info = %+v, %v, want %+v", got, err, want)
	}
	l = testLocal(t, replies{
		"status?peers=false": {200, `{"Version":"1.2.3"}`},
		"prefs":              {403, "denied"},
		"tka/status":         {404, "unavailable"},
	})
	if got, err := l.Info(t.Context()); err != nil || got != (Info{Version: "1.2.3"}) {
		t.Fatalf("unavailable optional diagnostics = %+v, %v", got, err)
	}
}

func TestLocalWatch(t *testing.T) {
	mask, err := (ipn.NotifyInitialState | ipn.NotifyPeerChanges).MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	path := "watch-ipn-bus?mask=" + string(mask)
	for _, tc := range []struct {
		event string
		want  int
	}{
		{`{"State":6}`, 1},
		{`{"SelfChange":{}}`, 1},
		{`{"PeersChanged":[{}]}`, 1},
		{`{"PeersRemoved":[1]}`, 1},
		{`{"PeerChangedPatch":[{}]}`, 1},
		{`{"InitialStatus":{}}`, 1},
		{`{"State":6} {"PeersRemoved":[1]}`, 1},
		{`{"Version":"1.2.3"}`, 0},
		{`{`, 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			l := testLocal(t, replies{path: {200, tc.event}})
			ch, err := l.Watch(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait() // Let the watcher coalesce a burst before reading.
			count := 0
			for range ch {
				count++
			}
			if count != tc.want {
				t.Errorf("Watch(%s) sent %d signals, want %d", tc.event, count, tc.want)
			}
		})
	}
	l := testLocal(t, replies{path: {403, "denied"}})
	if ch, err := l.Watch(t.Context()); err == nil || ch != nil {
		t.Fatalf("Watch when denied = %v, %v", ch, err)
	}
}

func TestLocalStatusFailure(t *testing.T) {
	l := testLocal(t, replies{
		"status":             {500, "unavailable"},
		"status?peers=false": {500, "unavailable"},
	})
	if st, err := l.Status(t.Context()); err == nil || st != nil {
		t.Errorf("Status = %+v, %v", st, err)
	}
	if info, err := l.Info(t.Context()); err == nil || info != (Info{}) {
		t.Errorf("Info = %+v, %v", info, err)
	}
}
