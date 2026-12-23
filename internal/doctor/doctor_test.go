package doctor

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/identity"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/sys"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

func fixture(t *testing.T, sshVersion string) (Options, *tailnet.Fake) {
	t.Helper()
	home := t.TempDir()
	cfg := config.Default(config.Peer, home)
	cfg.LocalUser = "me"
	cfg.StateDir = t.TempDir()
	cfg.HostKeys = []string{filepath.Join(home, "host.pub")}
	tn := tailnet.NewFake(tailnet.Node{StableID: "n1", ShortName: "laptop", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}})
	tn.SetUserspace(true) // Even with probing enabled, only dial loopback.
	env := &sys.Env{Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "ssh" || len(args) != 1 || args[0] != "-V" {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		return []byte(sshVersion), nil
	}}
	return Options{Cfg: cfg, TN: tn, Env: env, SkipNet: true}, tn
}

// An empty level means the check should be omitted.
func expect(t *testing.T, checks []Check, name string, level Level, detail string) {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			if c.Level != level || !strings.Contains(c.Detail, detail) {
				t.Errorf("got %+v, want %s containing %q", c, level, detail)
			}
			return
		}
	}
	if level != "" {
		t.Errorf("missing %q in %+v", name, checks)
	}
}

func TestHealthyPeer(t *testing.T) {
	o, tn := fixture(t, "OpenSSH_8.5")
	tn.SetInfo(tailnet.Info{TailscaleSSH: new(false), TailnetLock: new(true)})
	cfg := o.Cfg
	cfg.ExtraSourceAddrs = []string{"127.0.0.1"}
	if _, err := identity.Ensure(cfg.Home, false); err != nil {
		t.Fatal(err)
	}
	cfg.HostKeys = cfg.LoginKeys
	if err := os.WriteFile(filepath.Join(cfg.Home, ".ssh", "authorized_keys"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := store.WriteJSON(filepath.Join(cfg.StateDir, store.GrantsFile), store.Grants{Heartbeat: now}, 0600); err != nil {
		t.Fatal(err)
	}
	h := store.Hosts{Heartbeat: now, Receipts: map[string]*store.Receipt{"n2": {ClockSkew: -60}}}
	if err := store.WriteJSON(filepath.Join(cfg.StateDir, store.HostsFile), h, 0600); err != nil {
		t.Fatal(err)
	}
	checks := Run(t.Context(), o)
	expect(t, checks, "localapi", OK, "")
	expect(t, checks, "backend", OK, "laptop (100.64.0.1)")
	expect(t, checks, "tailscale-ssh", OK, "off")
	expect(t, checks, "tailnet-lock", Info, "true")
	expect(t, checks, "authorized-keys", Info, "check incoming keys")
	expect(t, checks, "heartbeat", OK, "0 account grant")
	expect(t, checks, "host-state", OK, "0 peer")
	expect(t, checks, "clock", OK, "60s")
	expect(t, checks, "host-keys", OK, "1 host key")
	expect(t, checks, "login-keys", OK, "1 login key")
	expect(t, checks, "ssh", OK, "KnownHostsCommand")
	expect(t, checks, "userspace", "", "")
	expect(t, checks, "port", "", "")
}

func TestUnhealthyPeer(t *testing.T) {
	o, tn := fixture(t, "OpenSSH_8.4")
	tn.SetInfo(tailnet.Info{TailscaleSSH: new(true)})
	tn.SetBackendState("NeedsLogin")
	o.SkipNet = false
	checks := Run(t.Context(), o)
	expect(t, checks, "backend", Fail, "NeedsLogin")
	expect(t, checks, "tailscale-ssh", Warn, "port 22")
	expect(t, checks, "tailnet-lock", "", "")
	expect(t, checks, "userspace", Warn, "extra_source_addrs")
	expect(t, checks, "port", Fail, "no active")
	expect(t, checks, "authorized-keys", Info, "no readable")
	expect(t, checks, "host-keys", Warn, "no readable")
	expect(t, checks, "login-keys", Warn, "nothing will be published")
	expect(t, checks, "heartbeat", Fail, "missing")
	expect(t, checks, "host-state", Fail, "missing")
	expect(t, checks, "clock", "", "")
	expect(t, checks, "ssh", Info, "known_hosts")

	o.Cfg.Shadow = true
	for _, path := range []string{store.GrantsFile, store.HostsFile} {
		if err := os.WriteFile(filepath.Join(o.Cfg.StateDir, path), []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	checks = Run(t.Context(), o)
	expect(t, checks, "authorized-keys", Info, "shadow mode")
	expect(t, checks, "heartbeat", Fail, "unreadable")
	expect(t, checks, "host-state", Fail, "unreadable")
}

func TestStaleHeartbeatAndInvalidKey(t *testing.T) {
	o, _ := fixture(t, "OpenSSH_9.0")
	stale := time.Now().Add(-2 * o.Cfg.HeartbeatMaxAge.Duration)
	if err := store.WriteJSON(filepath.Join(o.Cfg.StateDir, store.GrantsFile), store.Grants{Heartbeat: stale}, 0600); err != nil {
		t.Fatal(err)
	}
	h := store.Hosts{Heartbeat: stale, Receipts: map[string]*store.Receipt{"n2": {ClockSkew: 90}}}
	if err := store.WriteJSON(filepath.Join(o.Cfg.StateDir, store.HostsFile), h, 0600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(o.Cfg.Home, "bad.pub")
	if err := os.WriteFile(bad, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	o.Cfg.LoginKeys = []string{bad}
	checks := Run(t.Context(), o)
	expect(t, checks, "heartbeat", Fail, "stale")
	expect(t, checks, "host-state", Fail, "stale")
	expect(t, checks, "clock", "", "") // Ignore receipts from stale state.
	expect(t, checks, "login-keys", Warn, "unparseable key")
}

type unavailable struct{ tailnet.Client }

func (unavailable) Status(context.Context) (*tailnet.Status, error) {
	return nil, errors.New("socket unavailable")
}

func TestClientDiagnosticsWithoutLocalAPI(t *testing.T) {
	o, tn := fixture(t, "OpenSSH_9.0")
	o.TN = unavailable{tn}
	o.Cfg.Role = config.RoleClient
	if _, err := identity.Ensure(o.Cfg.Home, false); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(o.Cfg.Home, "bad.pub")
	if err := os.WriteFile(bad, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	o.Cfg.LoginKeys = append(o.Cfg.LoginKeys, bad)
	h := store.Hosts{Heartbeat: time.Now(), Receipts: map[string]*store.Receipt{
		"n2": {ClockSkew: 12}, "n3": {ClockSkew: -65},
	}}
	if err := store.WriteJSON(filepath.Join(o.Cfg.StateDir, store.HostsFile), h, 0600); err != nil {
		t.Fatal(err)
	}
	checks := Run(t.Context(), o)
	expect(t, checks, "localapi", Fail, "socket unavailable")
	expect(t, checks, "login-keys", Warn, "bad.pub")
	expect(t, checks, "clock", Warn, "65s")
	for _, name := range []string{"backend", "authorized-keys", "heartbeat", "host-keys", "userspace", "port"} {
		expect(t, checks, name, "", "")
	}
}

func TestPortProbe(t *testing.T) {
	o, _ := fixture(t, "OpenSSH_9.0")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	o.SkipNet = false
	o.Cfg.Port = ln.Addr().(*net.TCPAddr).Port
	expect(t, Run(t.Context(), o), "port", OK, ln.Addr().String())
	o.Cfg.Listen = []string{"0.0.0.0"}
	expect(t, Run(t.Context(), o), "port", Fail, "invalid listener")
	o.Cfg.Listen = nil
	o.Cfg.Port = 0 // Force a failed dial without racing for an unused loopback port.
	expect(t, Run(t.Context(), o), "port", Fail, "nothing answers")
}

func TestPrint(t *testing.T) {
	var out strings.Builder
	warning := Check{"ssh", Warn, "old client"}
	failure := Check{"backend", Fail, "stopped"}
	if Print(&out, []Check{warning}) || !strings.Contains(out.String(), "old client") {
		t.Fatalf("warning should be printed without failing: %q", out.String())
	}
	out.Reset()
	if !Print(&out, []Check{failure, warning}) || !strings.Contains(out.String(), "FAIL  backend") || !strings.Contains(out.String(), "old client") {
		t.Fatalf("failure should be reported alongside warning: %q", out.String())
	}
}
