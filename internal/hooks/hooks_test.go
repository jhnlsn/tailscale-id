package hooks

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/exchange"
	"github.com/jhnlsn/tailscale-id/internal/policy"
)

func TestCommandAndWebhook(t *testing.T) {
	var mu sync.Mutex
	var got []Payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p Payload
		json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
	}))
	defer srv.Close()

	out := filepath.Join(t.TempDir(), "out")
	h := &Hooks{Command: `echo "$TSID_EVENT $TSID_NODE $TSID_USERS" >> ` + out, Webhook: srv.URL}
	h.Dispatch(exchange.GrantEvent{Event: "grant_added", Node: "n1", Users: policy.Grant{"ops": {}}})
	h.Dispatch(exchange.GrantEvent{Event: "grant_dropped", Node: "n1", Reason: "gone"})
	h.Close()
	// Events arriving during shutdown are ignored, not a panic.
	h.Dispatch(exchange.GrantEvent{Event: "grant_added", Node: "late"})
	h.Close()

	data, _ := os.ReadFile(out)
	if string(data) != "grant_added n1 ops\ngrant_dropped n1 \n" {
		t.Fatalf("command output %q", data)
	}
	if len(got) != 2 || got[1].Reason != "gone" {
		t.Fatalf("webhook got %+v", got)
	}
}

func TestDisabled(t *testing.T) {
	var h *Hooks
	h.Dispatch(exchange.GrantEvent{})
	h.Close()
	h2 := &Hooks{}
	if h2.Enabled() {
		t.Fatal("enabled without config")
	}
	h2.Dispatch(exchange.GrantEvent{Event: "x"})
}
