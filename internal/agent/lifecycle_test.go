package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

type restartingWatch struct {
	tailnet.Client
	calls   atomic.Int32
	changes chan struct{}
}

func (tn *restartingWatch) Watch(context.Context) (<-chan struct{}, error) {
	if tn.calls.Add(1) <= 2 {
		return nil, errors.New("daemon starting")
	}
	tn.changes = make(chan struct{}, 3)
	return tn.changes, nil
}

func TestWatchReconnectAndCoalesce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tn := &restartingWatch{}
		a := &Agent{TN: tn, Log: slog.New(slog.DiscardHandler)}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		out := make(chan struct{}, 1)
		go a.watch(ctx, out)
		// Two initial failures retry after one and then two seconds.
		for i, want := range []int32{1, 2, 2, 3} {
			synctest.Wait()
			if got := tn.calls.Load(); got != want {
				t.Fatalf("second %d: got %d attempts, want %d", i, got, want)
			}
			if i < 3 {
				time.Sleep(time.Second)
			}
		}
		for range 3 {
			tn.changes <- struct{}{}
		}
		synctest.Wait()
		if len(out) != 1 || len(tn.changes) != 0 {
			t.Fatal("watch failed to coalesce updates")
		}
		<-out
		close(tn.changes)
		synctest.Wait()
		if len(out) != 1 {
			t.Fatal("lost disconnect notification")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := tn.calls.Load(); got != 4 {
			t.Fatalf("watch was not reopened: %d", got)
		}
		cancel()
		close(tn.changes)
		synctest.Wait()
	})
}

func TestPeerHeartbeatAndShutdown(t *testing.T) {
	cfg := config.Default(config.Peer, t.TempDir())
	cfg.LocalUser = "ops"
	cfg.StateDir = t.TempDir()
	cfg.PolicyOnly = true
	cfg.Shadow = true
	tn := tailnet.NewFake(tailnet.Node{StableID: "self"})
	tn.SetBackendState("Stopped") // Keep all network listeners closed.
	a := New(cfg, tn, slog.New(slog.DiscardHandler))
	if a.Server.PolicyAccount != "ops" || a.Server.LocalUser != "" || a.Client.Signer == nil {
		t.Fatal("policy peer not scoped to the installed login")
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		synctest.Wait()
		if lock, err := sshd.LockAgent(cfg.Home); err == nil {
			lock.Close()
			t.Fatal("second writer admitted while running")
		}
		start := time.Now()
		time.Sleep(HeartbeatInterval + time.Second)
		synctest.Wait()
		g, err := store.LoadGrants(a.Server.StatePath)
		if err != nil || !g.Heartbeat.After(start) || !g.Shadow {
			t.Fatalf("server heartbeat: %+v, %v", g, err)
		}
		h, err := store.LoadHosts(a.Client.HostsPath())
		if err != nil || !h.Heartbeat.After(start) || len(h.Hosts) > 0 {
			t.Fatalf("client heartbeat: %+v, %v", h, err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
	lock, err := sshd.LockAgent(cfg.Home)
	if err != nil {
		t.Fatal(err)
	}
	lock.Close()
	if a.Server.Publish != nil {
		t.Fatal("publisher still active after shutdown")
	}
}

func TestKeyReadWarnings(t *testing.T) {
	cfg := config.Default(config.RoleClient, t.TempDir())
	path := filepath.Join(cfg.Home, "login.pub")
	cfg.LoginKeys = []string{path}
	var log strings.Builder
	a := New(cfg, tailnet.NewFake(tailnet.Node{}), slog.New(slog.NewTextHandler(&log, nil)))
	for _, valid := range []bool{false, false, true, false} {
		if valid {
			writeKey(t, path)
		} else if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
			t.Fatal(err)
		}
		if got := a.loginKeys(); (len(got) == 1) != valid {
			t.Fatalf("valid=%v got %v", valid, got)
		}
	}
	if strings.Count(log.String(), "reading login key") != 2 {
		t.Fatalf("expected one warning per failure episode: %s", &log)
	}
}

func TestSOCKSProxyRefusal(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			// Refuse the SOCKS5 greeting without making an outbound connection.
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			var greeting [3]byte
			if _, err = io.ReadFull(conn, greeting[:]); err == nil {
				if greeting != [3]byte{5, 1, 0} {
					t.Errorf("unexpected SOCKS greeting %v", greeting)
				}
				_, err = conn.Write([]byte{5, 255})
			}
		}
		done <- err
	}()
	cfg := config.Default(config.RoleClient, t.TempDir())
	cfg.SOCKS5 = ln.Addr().String()
	a := New(cfg, tailnet.NewFake(tailnet.Node{}), slog.New(slog.DiscardHandler))
	if a.Client.Dial == nil {
		t.Fatal("ignored configured proxy")
	}
	conn, err := a.Client.Dial(t.Context(), "tcp", "peer.invalid:7843")
	if err == nil {
		conn.Close()
		t.Fatal("ignored SOCKS refusal")
	}
	ln.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
