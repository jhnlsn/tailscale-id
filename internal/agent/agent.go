// Package agent runs both directions of exchange in one process, driven by
// the same network map and heartbeat.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/exchange"
	"github.com/jhnlsn/tailscale-id/internal/hooks"
	"github.com/jhnlsn/tailscale-id/internal/identity"
	"github.com/jhnlsn/tailscale-id/internal/metrics"
	"github.com/jhnlsn/tailscale-id/internal/proof"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

// HeartbeatInterval is how often state files are rewritten. It must be well
// under heartbeat_max_age.
const HeartbeatInterval = time.Minute

// Agent is the running tsid process.
type Agent struct {
	Cfg    *config.Config
	TN     tailnet.Client
	Log    *slog.Logger
	Server *exchange.Server // nil only for legacy outbound-only configurations
	Client *exchange.Client
	Hooks  *hooks.Hooks

	// SyncTick is how often due exchanges and login-key changes are
	// checked; defaults to 10 seconds. A check that finds nothing due costs
	// one LocalAPI status call and reading the key files.
	SyncTick time.Duration

	lnMu      sync.Mutex
	listeners map[string]context.CancelFunc
	metricsLn map[string]context.CancelFunc

	lastKeyErrs         string
	lastPresentationErr string
}

// New builds an agent from configuration.
func New(cfg *config.Config, tn tailnet.Client, log *slog.Logger) *Agent {
	a := &Agent{Cfg: cfg, TN: tn, Log: log,
		Hooks: &hooks.Hooks{Command: cfg.Hooks.Command, Webhook: cfg.Hooks.Webhook, Log: log}}
	audit := store.NewAudit(filepath.Join(cfg.StateDir, store.AuditFile))
	if cfg.Role != config.RoleClient {
		a.Server = &exchange.Server{
			TN: tn, LocalUser: cfg.LocalUser, Capability: cfg.Capability, GrantTTL: cfg.GrantTTL.Duration,
			StatePath: filepath.Join(cfg.StateDir, store.GrantsFile),
			Shadow:    cfg.Shadow, Audit: audit, Log: log,
			RequireProof: cfg.RequireProof,
			HostKeys:     a.hostKeys,
			OnChange:     a.Hooks.Dispatch,
		}
		if cfg.Role == config.Peer {
			a.Server.LocalPresented = a.presentedKeys
			a.Server.Publish = func(g *store.Grants) error {
				return sshd.Sync(cfg.Home, cfg.LocalUser, g, cfg.HeartbeatMaxAge.Duration, cfg.ExtraSourceAddrs...)
			}
			if cfg.PolicyOnly {
				a.Server.LocalUser = ""
				a.Server.PolicyAccount = cfg.LocalUser
			}
		}
	}
	a.Client = &exchange.Client{
		TN: tn, Port: cfg.Port, Targets: cfg.Targets, StateDir: cfg.StateDir,
		Refresh: cfg.RefreshInterval.Duration, Audit: audit, Log: log,
		LoginKeys: a.loginKeys,
	}
	if cfg.Role == config.Peer {
		a.Client.Presented = a.presentedKeys
	}
	home := cfg.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	managed := cfg.Role != config.RoleServer && home != "" && slices.Equal(cfg.LoginKeys, []string{identity.PublicPath(home)})
	if managed {
		a.Client.IdentityHosts = filepath.Join(filepath.Dir(cfg.LoginKeys[0]), "hosts.conf")
	}
	if managed || cfg.ProveKeys || slices.Contains(cfg.Targets, "autogroup:self") {
		a.Client.Signer = proof.Local(cfg.LoginKeys)
	}
	if cfg.SOCKS5 != "" {
		a.Client.Dial = socksDialer(cfg.SOCKS5)
	}
	return a
}

func (a *Agent) hostKeys() []sshkeys.Key {
	keys, errs := sshkeys.ReadFiles(a.Cfg.HostKeys)
	for _, err := range errs {
		a.Log.Warn("reading host key", "err", err)
	}
	return keys
}

func (a *Agent) loginKeys() []sshkeys.Key {
	keys, errs := sshkeys.ReadFiles(a.Cfg.LoginKeys)
	msg := fmt.Sprint(errs)
	if len(errs) > 0 && msg != a.lastKeyErrs {
		for _, err := range errs {
			a.Log.Warn("reading login key", "err", err)
		}
	}
	a.lastKeyErrs = msg
	return keys
}

// Read on each sync and recheck. Missing or invalid imports withdraw the
// published set without disturbing the dedicated login identity.
func (a *Agent) presentedKeys(st *tailnet.Status) []sshkeys.DeviceKey {
	keys, err := store.LoadPresented(a.Cfg.StateDir)
	if err != nil {
		if err.Error() != a.lastPresentationErr {
			a.Log.Warn("reading presented keys", "err", err)
		}
		a.lastPresentationErr = err.Error()
		return nil
	}
	a.lastPresentationErr = ""
	var out []sshkeys.DeviceKey
	for _, p := range keys {
		if device, ok := st.PeerByID(p.SourceID); ok && st.Self.SameOwner(device) {
			out = append(out, sshkeys.DeviceKey{SourceID: p.SourceID, Key: p.Key.String()})
		}
	}
	return out
}

// Run runs until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	if a.Cfg.Role == config.Peer {
		lock, err := sshd.LockAgent(a.Cfg.Home)
		if err != nil {
			return err
		}
		defer lock.Close()
		defer a.Server.StopPublishing()
	}
	if err := os.MkdirAll(a.Cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	// Load both caches before rechecking grants or publishing a heartbeat.
	// Either file may be from a newer installation after a rollback.
	if err := a.Client.Load(); err != nil {
		return err
	}
	if a.Server != nil {
		if err := a.Server.Load(); err != nil {
			return err
		}
		if a.Cfg.LocalUser != "" {
			a.recheck(ctx)
		}
		if err := a.Server.Heartbeat(); err != nil {
			return fmt.Errorf("writing server state: %w", err)
		}
	}
	if a.Client.IdentityHosts != "" {
		home := a.Cfg.Home
		if home == "" {
			home, _ = os.UserHomeDir()
		}
		if _, err := identity.Ensure(home, false); err != nil {
			return err
		}
	}
	if err := a.Client.Heartbeat(); err != nil {
		return fmt.Errorf("writing client state: %w", err)
	}
	defer a.Hooks.Close()
	defer a.closeListeners()

	a.Log.Info("tsid agent started", "local_user", a.Cfg.LocalUser, "shadow", a.Cfg.Shadow, "targets", a.Cfg.Targets, "state_dir", a.Cfg.StateDir)

	changes := make(chan struct{}, 1)
	go a.watch(ctx, changes)

	tick := a.SyncTick
	if tick == 0 {
		tick = 10 * time.Second
	}
	heartbeat := time.NewTicker(min(HeartbeatInterval, a.Cfg.HeartbeatMaxAge.Duration/3))
	defer heartbeat.Stop()
	// Published keys expire heartbeat_max_age after the last recheck.
	recheck := time.NewTicker(min(a.Cfg.RecheckInterval.Duration, a.Cfg.HeartbeatMaxAge.Duration/3))
	defer recheck.Stop()
	syncT := time.NewTicker(tick)
	defer syncT.Stop()

	// Discovery must never delay grant rechecks or heartbeats.
	discover := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { defer close(done); a.Client.RunDiscovery(ctx, discover) }()
	defer func() { <-done }()
	wakeDiscovery := func() {
		select {
		case discover <- struct{}{}:
		default:
		}
	}
	a.onNetmapChange(ctx, true)
	wakeDiscovery()
	for {
		select {
		case <-ctx.Done():
			a.Log.Info("tsid agent stopping")
			return nil
		case <-changes:
			// Debounce bursts of netmap updates.
			timer := time.NewTimer(500 * time.Millisecond)
		drain:
			for {
				select {
				case <-changes:
				case <-timer.C:
					break drain
				case <-ctx.Done():
					timer.Stop()
					return nil
				}
			}
			a.onNetmapChange(ctx, false)
			wakeDiscovery()
		case <-recheck.C:
			a.recheck(ctx)
		case <-syncT.C:
			a.reconcileListeners(ctx)
			wakeDiscovery()
			if err := a.Client.Sync(ctx, false); err != nil {
				a.Log.Warn("client sync", "err", err)
			}
		case <-heartbeat.C:
			a.heartbeat()
		}
	}
}

func (a *Agent) heartbeat() {
	// launchd appends our output to this file and never rotates it.
	if err := store.TrimLog(os.Stderr, filepath.Join(a.Cfg.StateDir, store.AgentLogFile), store.MaxLogBytes); err != nil {
		a.Log.Warn("trimming agent log", "err", err)
	}
	if a.Server != nil {
		if err := a.Server.Heartbeat(); err != nil {
			a.Log.Error("server heartbeat", "err", err)
		}
	}
	if err := a.Client.Heartbeat(); err != nil {
		a.Log.Error("client heartbeat", "err", err)
	}
}

func (a *Agent) recheck(ctx context.Context) {
	if a.Server == nil {
		return
	}
	if _, err := a.Server.Recheck(ctx); err != nil {
		a.Log.Warn("grant recheck incomplete", "err", err)
	}
}

func (a *Agent) onNetmapChange(ctx context.Context, initial bool) {
	a.reconcileListeners(ctx)
	a.recheck(ctx)
	if err := a.Client.Sync(ctx, initial); err != nil {
		a.Log.Warn("client sync", "err", err)
	}
}

// watch keeps an IPN bus watch open, forwarding change signals. If the
// watch can't be established it backs off and retries; the periodic
// recheck and sync keep working meanwhile.
func (a *Agent) watch(ctx context.Context, out chan<- struct{}) {
	delay := time.Second
	for ctx.Err() == nil {
		ch, err := a.TN.Watch(ctx)
		if err != nil {
			a.Log.Warn("watching tailscaled", "err", err, "retry_in", delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			delay = min(delay*2, time.Minute)
			continue
		}
		delay = time.Second
		for range ch {
			select {
			case out <- struct{}{}:
			default:
			}
		}
		// Channel closed: tailscaled restarted or the watch broke.
		select {
		case out <- struct{}{}:
		default:
		}
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
		}
	}
}

// listenAddrs computes the addresses the server should bind.
func (a *Agent) listenAddrs(ctx context.Context, port int) ([]string, error) {
	st, err := a.TN.Status(ctx)
	if err != nil {
		return nil, err
	}
	var requested []string
	if port == a.Cfg.Port {
		requested = a.Cfg.Listen
	}
	return st.ListenAddrs(port, requested)
}

func (a *Agent) reconcileListeners(ctx context.Context) {
	if a.Server != nil {
		a.reconcile(ctx, a.Cfg.Port, &a.listeners, a.Server.Handler(), "exchange")
	}
	if a.Cfg.Metrics.Port > 0 {
		src := &metrics.Source{Server: a.Server, Client: a.Client}
		handler := src.Handler()
		a.reconcile(ctx, a.Cfg.Metrics.Port, &a.metricsLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			who, err := a.TN.WhoIs(r.Context(), r.RemoteAddr, "")
			if err != nil || who.Node.StableID == "" || who.Node.Expired {
				http.Error(w, "tailnet peer required", http.StatusForbidden)
				return
			}
			handler.ServeHTTP(w, r)
		}), "metrics")
	}
}

func (a *Agent) reconcile(ctx context.Context, port int, set *map[string]context.CancelFunc, h http.Handler, what string) {
	want, err := a.listenAddrs(ctx, port)
	if err != nil {
		a.Log.Warn("cannot determine listen addresses", "what", what, "err", err)
		want = nil // Close existing sockets when the bind addresses cannot be verified.
	}
	a.lnMu.Lock()
	defer a.lnMu.Unlock()
	if *set == nil {
		*set = map[string]context.CancelFunc{}
	}
	for addr, cancel := range *set {
		if !slices.Contains(want, addr) {
			cancel()
			delete(*set, addr)
			a.Log.Info("stopped listening", "what", what, "addr", addr)
		}
	}
	for _, addr := range want {
		if _, ok := (*set)[addr]; ok {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			a.Log.Warn("cannot listen", "what", what, "addr", addr, "err", err)
			continue
		}
		lctx, cancel := context.WithCancel(ctx)
		(*set)[addr] = cancel
		a.Log.Info("listening", "what", what, "addr", addr)
		go func() {
			hs := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
				WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
			go func() {
				<-lctx.Done()
				sctx, c := context.WithTimeout(context.Background(), 2*time.Second)
				defer c()
				_ = hs.Shutdown(sctx)
			}()
			if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.Log.Warn("listener stopped", "what", what, "addr", addr, "err", err)
				a.lnMu.Lock()
				delete(*set, addr)
				a.lnMu.Unlock()
			}
		}()
	}
}

func (a *Agent) closeListeners() {
	a.lnMu.Lock()
	defer a.lnMu.Unlock()
	for _, c := range a.listeners {
		c()
	}
	for _, c := range a.metricsLn {
		c()
	}
}

// socksDialer reaches peers through tailscaled's SOCKS5 server, for
// userspace networking mode.
func socksDialer(addr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		d, err := proxy.SOCKS5("tcp", addr, nil, &net.Dialer{Timeout: 5 * time.Second})
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return d.(proxy.ContextDialer).DialContext(ctx, network, target)
	}
}
