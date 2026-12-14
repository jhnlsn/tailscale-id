// Package hooks notifies an external command or webhook when a grant is
// added, changed or dropped.
package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/exchange"
)

// Payload is what the webhook receives.
type Payload struct {
	Time   time.Time           `json:"time"`
	Host   string              `json:"host"`
	Event  string              `json:"event"`
	Node   string              `json:"node"`
	Name   string              `json:"name"`
	Users  map[string][]string `json:"users,omitempty"`
	Keys   []string            `json:"keys,omitempty"`
	Reason string              `json:"reason,omitempty"`
}

// Hooks dispatches events. Dispatch never blocks the caller; deliveries run
// one at a time in the background so events keep their order.
type Hooks struct {
	Command string
	Webhook string
	Log     *slog.Logger
	Client  *http.Client

	once   sync.Once
	ch     chan Payload
	wg     sync.WaitGroup
	mu     sync.Mutex // guards closed and sends on ch
	closed bool
}

// Enabled reports whether any hook is configured.
func (h *Hooks) Enabled() bool { return h != nil && (h.Command != "" || h.Webhook != "") }

func (h *Hooks) start() {
	h.ch = make(chan Payload, 256)
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		for p := range h.ch {
			h.deliver(p)
		}
	}()
}

// Dispatch queues an event. Events are dropped (and logged) if the queue is
// full, so a slow hook can never stall access decisions.
func (h *Hooks) Dispatch(e exchange.GrantEvent) {
	if !h.Enabled() {
		return
	}
	h.once.Do(h.start)
	host, _ := os.Hostname()
	p := Payload{Time: time.Now().UTC(), Host: host, Event: e.Event, Node: e.Node, Name: e.Name,
		Users: e.Users, Keys: e.Keys, Reason: e.Reason}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	select {
	case h.ch <- p:
	default:
		h.log().Warn("hook queue full; event dropped", "event", e.Event, "node", e.Node)
	}
}

// Close waits for queued deliveries.
func (h *Hooks) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	wasClosed := h.closed
	h.closed = true
	h.mu.Unlock()
	if wasClosed || !h.Enabled() {
		return
	}
	h.once.Do(h.start)
	close(h.ch)
	h.wg.Wait()
}

func (h *Hooks) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func (h *Hooks) deliver(p Payload) {
	body, _ := json.Marshal(p)
	if h.Command != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", h.Command)
		var users []string
		for u := range p.Users {
			users = append(users, u)
		}
		cmd.Env = append(os.Environ(),
			"TSID_EVENT="+p.Event,
			"TSID_NODE="+p.Node,
			"TSID_NODE_NAME="+p.Name,
			"TSID_USERS="+strings.Join(users, ","),
			"TSID_KEYS="+strings.Join(p.Keys, ","),
			"TSID_REASON="+p.Reason,
		)
		cmd.Stdin = bytes.NewReader(body)
		if out, err := cmd.CombinedOutput(); err != nil {
			h.log().Warn("hook command failed", "err", err, "output", strings.TrimSpace(string(out)))
		}
		cancel()
	}
	if h.Webhook != "" {
		c := h.Client
		if c == nil {
			c = &http.Client{Timeout: 10 * time.Second}
		}
		res, err := c.Post(h.Webhook, "application/json", bytes.NewReader(body))
		if err != nil {
			h.log().Warn("webhook failed", "err", err)
			return
		}
		res.Body.Close()
		if res.StatusCode >= 300 {
			h.log().Warn("webhook returned an error", "status", res.Status)
		}
	}
}
