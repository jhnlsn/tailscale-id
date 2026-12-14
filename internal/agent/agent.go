// Package agent runs tsid's long-lived process: the server endpoint (on
// servers), the client loop (everywhere), the netmap watch that drives
// both, and the heartbeat that lets readers fail closed.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/exchange"
	"github.com/jhnlsn/tailscale-id/internal/hooks"
	"github.com/jhnlsn/tailscale-id/internal/metrics"
	"github.com/jhnlsn/tailscale-id/internal/proof"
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
	Server *exchange.Server // nil for clients
	Client *exchange.Client
	Hooks  *hooks.Hooks

	// SyncTick is how often due exchanges and login-key changes are
	// checked; defaults to 10 seconds. A check that finds nothing due costs
	// one LocalAPI status call and reading the key files.
	SyncTick time.Duration

	lnMu      sync.Mutex
	listeners map[string]context.CancelFunc
	metricsLn map[string]context.CancelFunc

	lastKeyErrs string
}

// New builds an agent from configuration.
func New(cfg *config.Config, tn tailnet.Client, log *slog.Logger) *Agent {
	a := &Agent{Cfg: cfg, TN: tn, Log: log,
		Hooks: &hooks.Hooks{Command: cfg.Hooks.Command, Webhook: cfg.Hooks.Webhook, Log: log}}
	audit := store.NewAudit(filepath.Join(cfg.StateDir, store.AuditFile))
	if cfg.Role == config.RoleServer {
		a.Server = &exchange.Server{
			TN: tn, Capability: cfg.Capability, GrantTTL: cfg.GrantTTL.Duration,
			StatePath: filepath.Join(cfg.StateDir, store.GrantsFile),
			Shadow:    cfg.Shadow, Audit: audit, Log: log,
			RequireProof: cfg.RequireProof,
			HostKeys:     a.hostKeys,
			StateMode:    stateMode(),
			OnChange:     a.Hooks.Dispatch,
		}
	}
	a.Client = &exchange.Client{
		TN: tn, Port: cfg.Port, Targets: cfg.Targets, StateDir: cfg.StateDir,
		Refresh: cfg.RefreshInterval.Duration, Audit: audit, Log: log,
		LoginKeys: a.loginKeys,
	}
	if cfg.ProveKeys {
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

// Run runs until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	if err := os.MkdirAll(a.Cfg.StateDir, 0o755); err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	if a.Server != nil {
		if err := a.Server.Load(); err != nil {
			return err
		}
		if err := a.Server.Heartbeat(); err != nil {
			return fmt.Errorf("writing server state: %w", err)
		}
	}
	if err := a.Client.Load(); err != nil {
		return err
	}
	if err := a.Client.Heartbeat(); err != nil {
		return fmt.Errorf("writing client state: %w", err)
	}
	defer a.Hooks.Close()
	defer a.closeListeners()

	a.Log.Info("tsid agent started", "role", a.Cfg.Role, "shadow", a.Cfg.Shadow, "targets", a.Cfg.Targets, "state_dir", a.Cfg.StateDir)

	changes := make(chan struct{}, 1)
	go a.watch(ctx, changes)

	tick := a.SyncTick
	if tick == 0 {
		tick = 10 * time.Second
	}
	heartbeat := time.NewTicker(HeartbeatInterval)
	defer heartbeat.Stop()
	recheck := time.NewTicker(a.Cfg.RecheckInterval.Duration)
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
	var out []string
	if len(a.Cfg.Listen) > 0 && port == a.Cfg.Port {
		for _, l := range a.Cfg.Listen {
			if _, _, err := net.SplitHostPort(l); err != nil {
				l = net.JoinHostPort(l, strconv.Itoa(port))
			}
			out = append(out, l)
		}
		return out, nil
	}
	st, err := a.TN.Status(ctx)
	if err != nil {
		return nil, err
	}
	ips := st.Self.IPs
	if st.Userspace {
		// Userspace tailscaled delivers tailnet connections to loopback and
		// there is no interface carrying the tailnet IPs. WhoIs still
		// identifies the real source, and refuses anything else.
		ips = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
	}
	for _, ip := range ips {
		out = append(out, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	}
	sort.Strings(out)
	return out, nil
}

func (a *Agent) reconcileListeners(ctx context.Context) {
	if a.Server != nil {
		a.reconcile(ctx, a.Cfg.Port, &a.listeners, a.Server.Handler(), "exchange")
	}
	if a.Cfg.Metrics.Port > 0 {
		src := &metrics.Source{Server: a.Server, Client: a.Client}
		a.reconcile(ctx, a.Cfg.Metrics.Port, &a.metricsLn, src.Handler(), "metrics")
	}
}

func (a *Agent) reconcile(ctx context.Context, port int, set *map[string]context.CancelFunc, h http.Handler, what string) {
	want, err := a.listenAddrs(ctx, port)
	if err != nil {
		a.Log.Warn("cannot determine listen addresses", "what", what, "err", err)
		return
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

func stateMode() os.FileMode {
	if runtime.GOOS == "darwin" {
		return 0o644
	}
	return 0o640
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
