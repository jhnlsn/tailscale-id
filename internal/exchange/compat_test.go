package exchange

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// Use the literal v0.3.0 paths, protocol numbers and field names here.
// Sharing the production codec on both ends can hide a breaking change.
func TestV2PolicyRequestCompatibility(t *testing.T) {
	h := newHarness(t)
	h.srv.PolicyAccount = "deploy"
	h.srvTN.SetCaps("nCLI", `{"users":["deploy","other"],"options":["no-pty"]}`)
	handler := h.srv.Handler()
	send := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://100.64.0.1:7843/v1/exchange", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	for _, body := range []string{
		`{"proto":2,"node_id":"nCLI","account":"deploy","login_keys":[{"key":%q}]}`,
		`{"proto":2,"node_id":"nCLI","account":"deploy","login_keys":[{"key":%q,"future_key":true}],"future":{"account":"other"}}`,
	} {
		w := send(fmt.Sprintf(body, h.loginKey.String()))
		var reply struct {
			Proto    int      `json:"proto"`
			NodeID   string   `json:"node_id"`
			HostKeys []string `json:"host_keys"`
			Receipt  struct {
				Users []string `json:"accepted_users"`
				Keys  []string `json:"accepted_keys"`
			} `json:"receipt"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &reply) != nil ||
			reply.Proto != 2 || reply.NodeID != "nSRV" || !slices.Equal(reply.HostKeys, []string{h.hostKey.String()}) ||
			!slices.Equal(reply.Receipt.Users, []string{"deploy"}) || !slices.Equal(reply.Receipt.Keys, []string{h.loginKey.Fingerprint()}) {
			t.Fatalf("request %s got %d: %s", body, w.Code, w.Body)
		}
	}

	// Neither version mismatches nor new metadata may replace a valid grant
	// or select an account outside the configured login.
	otherKey := newKey(t)
	for _, tc := range []struct {
		proto   int
		account string
		want    int
	}{
		{1, "deploy", http.StatusBadRequest},
		{99, "deploy", http.StatusBadRequest},
		{2, "", http.StatusForbidden},
		{2, "other", http.StatusForbidden},
	} {
		body := fmt.Sprintf(`{"proto":%d,"node_id":"nCLI","account":%q,"login_keys":[{"key":%q}],"future":{"account":"deploy"}}`, tc.proto, tc.account, otherKey.String())
		if w := send(body); w.Code != tc.want {
			t.Fatalf("proto %d account %q got %d: %s", tc.proto, tc.account, w.Code, w.Body)
		}
	}
	grants := h.srv.Grants()
	g := grants.Nodes["nCLI:deploy"]
	if len(grants.Nodes) != 1 || len(grants.Pending) != 0 || g == nil || len(g.Keys) != 1 || g.Keys[0].String() != h.loginKey.String() ||
		len(g.Users) != 1 || !slices.Equal(g.Users["deploy"], []string{"no-pty"}) {
		t.Fatalf("unexpected grants: %+v, deploy: %+v", grants, g)
	}
}

func TestV2PersonalResponseCompatibility(t *testing.T) {
	const info = `{"service":"tsid","node_id":"nSRV","version":"v0.3.0","protocol":2,"personal":true}`
	const reply = `{"proto":2,"node_id":"nSRV","host_keys":[%q],"names":["web"],"receipt":{"accepted_users":["deploy"],"accepted_keys":[%q]}}`
	for _, tc := range []struct {
		name, discovery, response string
		status                    int
		wantPosts                 int32
		wantSuccess               bool
	}{
		{"baseline", info, reply, 200, 1, true},
		{"optional fields",
			`{"service":"tsid","node_id":"nSRV","version":"v9.0.0","protocol":2,"personal":true,"future":["extra"]}`,
			`{"proto":2,"node_id":"nSRV","host_keys":[%q],"names":["web"],"future":true,"receipt":{"accepted_users":["deploy"],"accepted_keys":[%q],"extra":{}}}`,
			200, 1, true},
		{"unscoped discovery", strings.Replace(info, `"protocol":2`, `"protocol":1`, 1), reply, 200, 0, false},
		{"unknown discovery", strings.Replace(info, `"protocol":2`, `"protocol":99`, 1), reply, 200, 0, false},
		{"policy peer", strings.Replace(info, `"personal":true`, `"personal":false`, 1), reply, 200, 0, false},
		{"unscoped response", info, strings.Replace(reply, `"proto":2`, `"proto":1`, 1), 200, 1, false},
		{"unknown response", info, strings.Replace(reply, `"proto":2`, `"proto":99`, 1), 200, 1, false},
		{"downgrade refused", info, `{"error":"unsupported protocol","min_proto":1,"max_proto":1}`, 400, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			useSigner(t, h)
			server, client := serverNode, clientNode
			server.UserID, client.UserID, server.Tags = 7, 7, nil
			h.cliTN.SetSelf(client)
			h.cliTN.SetPeer(server)
			h.cli.Targets = []string{"autogroup:self"}

			var posts atomic.Int32
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/info":
					fmt.Fprint(w, tc.discovery)
				case "POST /v1/exchange":
					posts.Add(1)
					var req struct {
						Proto   int    `json:"proto"`
						Account string `json:"account"`
						NodeID  string `json:"node_id"`
						Keys    []struct {
							Key string `json:"key"`
						} `json:"login_keys"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Proto != 2 || req.Account != "" ||
						req.NodeID != "nCLI" || len(req.Keys) != 1 || req.Keys[0].Key != h.loginKey.String() {
						t.Errorf("incompatible publication: %+v (%v)", req, err)
					}
					w.WriteHeader(tc.status)
					if tc.status == http.StatusOK {
						fmt.Fprintf(w, tc.response, h.hostKey.String(), h.loginKey.Fingerprint())
					} else {
						fmt.Fprint(w, tc.response)
					}
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer peer.Close()
			h.cli.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
			}

			h.sync(true)
			state := h.cli.Hosts()
			host, rc := state.Hosts["nSRV"], state.Receipts["nSRV"]
			if posts.Load() != tc.wantPosts || rc == nil {
				t.Fatalf("published %d times, want %d; receipt %+v", posts.Load(), tc.wantPosts, rc)
			}
			if !tc.wantSuccess {
				if rc.Error == "" || host != nil || len(rc.AcceptedKeys)+len(rc.AcceptedUsers) != 0 {
					t.Fatalf("trusted incompatible response: host %+v, receipt %+v", host, rc)
				}
				return
			}
			if rc.Error != "" || !slices.Equal(rc.AcceptedUsers, []string{"deploy"}) ||
				!slices.Equal(rc.AcceptedKeys, []string{h.loginKey.Fingerprint()}) ||
				host == nil || len(host.HostKeys) != 1 || host.HostKeys[0].String() != h.hostKey.String() {
				t.Fatalf("host %+v, receipt %+v", host, rc)
			}
		})
	}
}
