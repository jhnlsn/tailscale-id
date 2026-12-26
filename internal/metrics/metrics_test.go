package metrics

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/exchange"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
)

func TestMetrics(t *testing.T) {
	now := time.Unix(123456, 0).UTC()
	srv := &exchange.Server{StatePath: filepath.Join(t.TempDir(), store.GrantsFile)}
	cli := &exchange.Client{StateDir: t.TempDir()}
	g := store.Grants{
		Heartbeat: now.Add(-90 * time.Second),
		Nodes: map[string]*store.NodeGrant{
			"n:ops": {StableID: "n", Account: "ops", Users: map[string][]string{"ops": nil}, Keys: make([]sshkeys.Key, 2)},
		},
		Pending: map[string]*store.NodeGrant{"p:ops": {StableID: "p", Account: "ops", Keys: make([]sshkeys.Key, 1)}},
	}
	h := store.Hosts{
		Heartbeat: now.Add(-3 * time.Second),
		Hosts:     map[string]*store.HostEntry{"s": {StableID: "s"}},
		Agents:    map[string]store.Agent{"s": {}, "untrusted": {}},
	}
	if err := store.WriteJSON(srv.StatePath, g, 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(cli.HostsPath(), h, 0600); err != nil {
		t.Fatal(err)
	}
	if err := srv.Load(); err != nil {
		t.Fatal(err)
	}
	if err := cli.Load(); err != nil {
		t.Fatal(err)
	}
	srv.Stats.Exchanges = 5
	srv.Stats.Rejections = map[string]int64{"bad \"key\"\nreason": 2, strings.Repeat("x", 110): 1}
	cli.Stats.Exchanges, cli.Stats.Failures = 4, 3
	src := Source{Server: srv, Client: cli, Now: func() time.Time { return now }}
	w := httptest.NewRecorder()
	src.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/plain; version=0.0.4" {
		t.Fatalf("status %d, headers %v", w.Code, w.Header())
	}
	var samples []string
	for line := range strings.Lines(w.Body.String()) {
		if !strings.HasPrefix(line, "#") {
			samples = append(samples, line)
		}
	}
	want := `tsid_server_grants 1
tsid_server_granted_users 1
tsid_server_keys 2
tsid_server_heartbeat_age_seconds 90
tsid_server_exchanges_total 5
tsid_server_rejections_total{reason="bad \"key\" reason"} 2
tsid_server_rejections_total{reason="` + strings.Repeat("x", 100) + `"} 1
tsid_client_hosts 1
tsid_client_heartbeat_age_seconds 3
tsid_client_exchanges_total 4
tsid_client_exchange_failures_total 3
`
	if got := strings.Join(samples, ""); got != want {
		t.Fatalf("samples:\n%s\nwant:\n%s", got, want)
	}
}

func TestMetricsRoutingAndMissingState(t *testing.T) {
	src := Source{Client: &exchange.Client{}}
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/metrics", http.StatusOK},
		{"POST", "/metrics", http.StatusMethodNotAllowed},
		{"GET", "/", http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		src.Handler().ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		body := w.Body.String()
		if w.Code != tc.status || strings.Contains(body, "tsid_server_") ||
			strings.Contains(body, "\ntsid_client_heartbeat_age_seconds -1\n") != (tc.status == 200) {
			t.Errorf("%s %s got %d: %s", tc.method, tc.path, w.Code, body)
		}
	}
}
