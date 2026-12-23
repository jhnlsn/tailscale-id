package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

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
	t.Setenv("OUT", out)
	h := &Hooks{Command: `echo "$TSID_EVENT $TSID_NODE $TSID_USERS $TSID_NODE_NAME $TSID_KEYS $TSID_REASON" >> "$OUT"
cat > "$OUT.$TSID_EVENT"`, Webhook: srv.URL}
	h.Dispatch(exchange.GrantEvent{Event: "grant_added", Node: "n1", Name: "web", Keys: []string{"a", "b"}, Users: policy.Grant{"ops": {}}})
	h.Dispatch(exchange.GrantEvent{Event: "grant_dropped", Node: "n1", Reason: "gone"})
	h.Close()
	// Events arriving during shutdown are ignored, not a panic.
	h.Dispatch(exchange.GrantEvent{Event: "grant_added", Node: "late"})
	h.Close()

	data, _ := os.ReadFile(out)
	if string(data) != "grant_added n1 ops web a,b \ngrant_dropped n1    gone\n" {
		t.Fatalf("command output %q", data)
	}
	if len(got) != 2 || got[1].Reason != "gone" {
		t.Fatalf("webhook got %+v", got)
	}
	for _, p := range got {
		want, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		stdin, err := os.ReadFile(out + "." + p.Event)
		if err != nil || !bytes.Equal(stdin, want) {
			t.Fatalf("command stdin %q, webhook %q, err %v", stdin, want, err)
		}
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

type hookTransport func(*http.Request) (*http.Response, error)

func (f hookTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHookFailuresDoNotStopDelivery(t *testing.T) {
	var logs bytes.Buffer
	var nodes []string
	h := Hooks{Command: "exit 1", Webhook: "http://example.invalid", Log: slog.New(slog.NewTextHandler(&logs, nil))}
	h.Client = &http.Client{Transport: hookTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		var p Payload
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&p) != nil {
			t.Error("expected a JSON POST")
		}
		nodes = append(nodes, p.Node)
		switch p.Node {
		case "offline":
			return nil, errors.New("offline")
		case "busy":
			return &http.Response{StatusCode: 503, Status: "503 Service Unavailable", Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})}
	for _, node := range []string{"offline", "busy", "ok"} {
		h.Dispatch(exchange.GrantEvent{Node: node})
	}
	h.Close()
	if strings.Join(nodes, ",") != "offline,busy,ok" {
		t.Fatalf("deliveries: %v", nodes)
	}
	for _, message := range []string{"hook command failed", "webhook failed", "503 Service Unavailable"} {
		if !strings.Contains(logs.String(), message) {
			t.Errorf("missing %q in %s", message, &logs)
		}
	}
}

func TestSlowHookDropsOverflowAndDrains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		gate := make(chan struct{})
		var delivered int
		h := Hooks{Webhook: "http://example.invalid", Log: slog.New(slog.NewTextHandler(&logs, nil))}
		h.Client = &http.Client{Transport: hookTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			<-gate
			delivered++
			_, _ = io.Copy(io.Discard, r.Body)
			return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
		})}
		h.Dispatch(exchange.GrantEvent{Node: "first"})
		synctest.Wait() // The worker is blocked inside the first delivery.
		for range cap(h.ch) {
			h.Dispatch(exchange.GrantEvent{Node: "queued"})
		}
		h.Dispatch(exchange.GrantEvent{Node: "overflow"})
		close(gate)
		h.Close()
		if delivered != cap(h.ch)+1 || !strings.Contains(logs.String(), "node=overflow") {
			t.Fatalf("delivered %d, log %s", delivered, &logs)
		}
	})
}
