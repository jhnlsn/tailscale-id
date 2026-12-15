// Package doctor checks that a tsid installation is healthy.
package doctor

import (
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/sshclient"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/sys"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

// Level is a check outcome.
type Level string

const (
	OK   Level = "ok"
	Info Level = "info"
	Warn Level = "warn"
	Fail Level = "FAIL"
)

// Check is one result.
type Check struct {
	Name   string `json:"name"`
	Level  Level  `json:"level"`
	Detail string `json:"detail"`
}

// Options select what to check.
type Options struct {
	Cfg     *config.Config
	TN      tailnet.Client
	Env     *sys.Env
	SkipNet bool // skip the port probe
}

// Run performs every applicable check.
func Run(ctx context.Context, o Options) []Check {
	var out []Check
	add := func(name string, l Level, f string, a ...any) {
		out = append(out, Check{Name: name, Level: l, Detail: fmt.Sprintf(f, a...)})
	}
	cfg := o.Cfg
	server := cfg.Role != config.RoleClient

	// Tailscale.
	var st *tailnet.Status
	if s, err := o.TN.Status(ctx); err != nil {
		add("localapi", Fail, "cannot reach tailscaled: %v", err)
	} else {
		st = s
		add("localapi", OK, "tailscaled reachable")
		if s.Running() {
			add("backend", OK, "running as %s (%s)", s.Self.ShortName, joinIPs(s.Self))
		} else {
			add("backend", Fail, "tailscale state is %s; run `tailscale up`", s.BackendState)
		}
	}
	if info, err := o.TN.Info(ctx); err == nil {
		if info.TailscaleSSH != nil {
			if *info.TailscaleSSH {
				add("tailscale-ssh", Warn, "Tailscale SSH is on; tailscaled also accepts SSH on port 22 of the tailnet IP. Turn it off with `tailscale set --ssh=false` once tsid works")
			} else {
				add("tailscale-ssh", OK, "Tailscale SSH is off")
			}
		}
		if info.TailnetLock != nil {
			add("tailnet-lock", Info, "Tailnet Lock enabled: %v", *info.TailnetLock)
		}
	}

	// Server side.
	if server {
		hostKeys, keyErrs := sshkeys.ReadFiles(cfg.HostKeys)
		if cfg.Shadow {
			add("authorized-keys", Info, "shadow mode: managed keys are disabled")
		} else {
			path := filepath.Join(cfg.Home, ".ssh", "authorized_keys")
			if _, err := o.Env.ReadFile(path); err != nil {
				add("authorized-keys", Info, "no readable %s yet; confirm OpenSSH uses this path", path)
			} else {
				add("authorized-keys", Info, "check incoming keys in %s", path)
			}
		}
		g, err := store.LoadGrants(filepath.Join(cfg.StateDir, store.GrantsFile))
		switch {
		case err != nil:
			add("heartbeat", Fail, "grant state unreadable: %v", err)
		case !store.Fresh(g.Heartbeat, time.Now(), cfg.HeartbeatMaxAge.Duration):
			add("heartbeat", Fail, "grant state is stale (heartbeat %s); is the agent running? managed keys expire without refresh", ago(g.Heartbeat))
		default:
			add("heartbeat", OK, "grant heartbeat %s, %d account grant(s)", ago(g.Heartbeat), len(g.Nodes))
		}
		if keys, errs := hostKeys, keyErrs; len(keys) == 0 {
			add("host-keys", Warn, "no readable host keys in %v %v", cfg.HostKeys, errs)
		} else {
			add("host-keys", OK, "%d host key(s) published", len(keys))
		}
		if st != nil && st.Userspace && len(cfg.ExtraSourceAddrs) == 0 {
			add("userspace", Warn, `tailscaled uses userspace networking, so sshd sees logins coming from 127.0.0.1 and from= refuses them; set extra_source_addrs = ["127.0.0.1", "::1"] in the config`)
		}
		if !o.SkipNet && st != nil {
			addrs, err := st.ListenAddrs(cfg.Port, cfg.Listen)
			if err != nil {
				add("port", Fail, "invalid listener configuration: %v", err)
			} else if len(addrs) == 0 {
				add("port", Fail, "no active Tailscale address available")
			} else {
				addr := addrs[0]
				c, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					add("port", Fail, "nothing answers on %s: %v", addr, err)
				} else {
					c.Close()
					add("port", OK, "agent listening on %s; peers also need a grant allowing tcp:%d", addr, cfg.Port)
				}
			}
		}
	}

	// Client side.
	h, err := store.LoadHosts(filepath.Join(cfg.StateDir, store.HostsFile))
	switch {
	case err != nil:
		add("host-state", Fail, "host state unreadable: %v", err)
	case !store.Fresh(h.Heartbeat, time.Now(), cfg.HeartbeatMaxAge.Duration):
		add("host-state", Fail, "host state is stale (heartbeat %s); is the agent running?", ago(h.Heartbeat))
	default:
		add("host-state", OK, "host heartbeat %s, host keys for %d peer(s)", ago(h.Heartbeat), len(h.Hosts))
		maxSkew := 0.0
		for _, r := range h.Receipts {
			if s := abs(r.ClockSkew); s > maxSkew {
				maxSkew = s
			}
		}
		if maxSkew > 60 {
			add("clock", Warn, "clock differs from a peer by %.0fs; grant expiry and heartbeats use local time", maxSkew)
		} else if len(h.Receipts) > 0 {
			add("clock", OK, "clock within %.0fs of peers", maxSkew)
		}
	}
	if !server || len(cfg.LoginKeys) > 0 {
		keys, errs := sshkeys.ReadFiles(cfg.LoginKeys)
		switch {
		case len(keys) == 0:
			msg := fmt.Sprintf("no login keys found in %v; nothing will be published", cfg.LoginKeys)
			if len(errs) > 0 {
				msg += fmt.Sprintf(": %v", errs)
			}
			add("login-keys", Warn, "%s", msg)
		case len(errs) > 0:
			add("login-keys", Warn, "%d key(s) published; problems: %v", len(keys), errs)
		default:
			add("login-keys", OK, "%d login key(s) published", len(keys))
		}
	}
	if sshclient.SupportsKnownHostsCommand(ctx, o.Env) {
		add("ssh", OK, "ssh supports KnownHostsCommand")
	} else {
		add("ssh", Info, "ssh is older than 8.5; using the managed known_hosts file")
	}
	return out
}

// Print writes checks as a table and returns whether any failed.
func Print(w io.Writer, checks []Check) bool {
	failed := false
	for _, c := range checks {
		if c.Level == Fail {
			failed = true
		}
		fmt.Fprintf(w, "%-5s %-14s %s\n", c.Level, c.Name, c.Detail)
	}
	return failed
}

func joinIPs(n tailnet.Node) string {
	var s []string
	for _, ip := range n.IPs {
		s = append(s, ip.String())
	}
	return strings.Join(s, ", ")
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "missing"
	}
	return time.Since(t).Round(time.Second).String() + " ago"
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}
