// Package config loads tsid's TOML configuration and supplies defaults.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/jhnlsn/tailscale-id/internal/identity"
	"github.com/jhnlsn/tailscale-id/internal/policy"
)

// New installations have one peer configuration. Only v0.1 files have roles.
// Keep reading those files without opening a listener on an old client.
const (
	Peer       = ""
	RoleServer = "server"
	RoleClient = "client"
)

// Well-known system paths.
const (
	DefaultPort = 7843
)

// SystemConfigPath and SystemStateDir follow each platform's layout.
var (
	SystemConfigPath = systemPaths(runtime.GOOS).config
	SystemStateDir   = systemPaths(runtime.GOOS).state
)

type paths struct{ config, state string }

func systemPaths(goos string) paths {
	if goos == "freebsd" {
		return paths{"/usr/local/etc/tsid/config.toml", "/var/db/tsid"}
	}
	return paths{"/etc/tsid/config.toml", "/var/lib/tsid"}
}

// Duration is a time.Duration that reads from TOML strings like "30m".
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// Config is the agent configuration.
type Config struct {
	Home       string `toml:"-"` // Supplied by the caller, never by the peer or TOML file.
	LocalUser  string `toml:"local_user"`
	Role       string `toml:"role,omitempty"`
	PolicyOnly bool   `toml:"policy_only,omitempty"`
	Capability string `toml:"capability"`
	Port       int    `toml:"port"`
	// Listen restricts binding to a subset of this node's active tailnet
	// addresses. Userspace mode permits only the loopback forwarding address.
	Listen []string `toml:"listen"`
	// SOCKS5 is the address of a SOCKS5 proxy used to reach peers. Only
	// needed with tailscaled in userspace networking mode
	// (--socks5-server), which has no network interface to dial through.
	SOCKS5 string `toml:"socks5"`
	// ExtraSourceAddrs are added to the from= restriction on authorized
	// keys. Userspace networking delivers tailnet connections from
	// 127.0.0.1, so sshd there needs ["127.0.0.1", "::1"].
	ExtraSourceAddrs []string `toml:"extra_source_addrs"`
	// RequireProof (server) rejects login keys that don't come with a
	// signature proving the client holds the private key.
	RequireProof bool `toml:"require_proof"`
	// ProveKeys (client) signs each login key, using ssh-agent or an
	// unencrypted private key next to the .pub file.
	ProveKeys bool `toml:"prove_keys"`

	// Targets selects same-owner devices and/or explicitly trusted server tags.
	Targets []string `toml:"targets"`
	// LoginKeys are public key files (globs allowed) to publish.
	LoginKeys []string `toml:"login_keys"`
	// HostKeys are the server's host public key files.
	HostKeys []string `toml:"host_keys"`

	GrantTTL        Duration `toml:"grant_ttl"`
	RefreshInterval Duration `toml:"refresh_interval"`
	RecheckInterval Duration `toml:"recheck_interval"`
	HeartbeatMaxAge Duration `toml:"heartbeat_max_age"`

	Shadow   bool   `toml:"shadow"`
	StateDir string `toml:"state_dir"`
	// Socket overrides the tailscaled LocalAPI socket.
	Socket string `toml:"socket"`

	Metrics MetricsConfig `toml:"metrics"`
	Hooks   HooksConfig   `toml:"hooks"`
}

// MetricsConfig enables the Prometheus endpoint.
type MetricsConfig struct {
	// Port on the tailnet IPs; 0 disables metrics.
	Port int `toml:"port"`
}

// HooksConfig runs a command or calls a webhook when grants change.
type HooksConfig struct {
	Command string `toml:"command"`
	Webhook string `toml:"webhook"`
}

// Default uses the login account’s home for the dedicated identity.
func Default(role, home string) *Config {
	c := &Config{
		Role:            role,
		Home:            home,
		Capability:      policy.DefaultCapability,
		Port:            DefaultPort,
		Targets:         []string{"autogroup:self"},
		HostKeys:        []string{"/etc/ssh/ssh_host_*_key.pub"},
		GrantTTL:        Duration{24 * time.Hour},
		RefreshInterval: Duration{30 * time.Minute},
		// Rechecks are local WhoIs calls. The netmap watch doesn't report
		// every policy change (a changed capability value alone can pass
		// silently), so this bounds how long such a change takes to apply.
		RecheckInterval: Duration{5 * time.Second},
		HeartbeatMaxAge: Duration{10 * time.Minute},
	}
	switch role {
	case RoleServer:
		c.StateDir = SystemStateDir
		c.Targets = []string{}
	default:
		c.StateDir = UserStateDir(home)
		if home != "" {
			c.LoginKeys = []string{identity.PublicPath(home)}
			c.ProveKeys = true
		}
	}
	return c
}

func UserBinary(home string) string { return filepath.Join(home, ".local", "bin", "tsid") }

// UserConfigPath is the client config location for a user.
func UserConfigPath(home string) string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "tsid", "config.toml")
	}
	return filepath.Join(home, ".config", "tsid", "config.toml")
}

// UserStateDir is the client state location for a user.
func UserStateDir(home string) string {
	if home == "" {
		return ""
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "tsid", "state")
	}
	if x := os.Getenv("XDG_STATE_HOME"); x != "" {
		return filepath.Join(x, "tsid")
	}
	return filepath.Join(home, ".local", "state", "tsid")
}

// Load reads path over the defaults for its role. A missing file returns
// the defaults for fallbackRole.
func Load(path, fallbackRole, home string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		c := Default(fallbackRole, home)
		return c, c.Validate()
	}
	if err != nil {
		return nil, err
	}
	return Decode(data, path, fallbackRole, home)
}

// Decode validates generated configurations before installation.
func Decode(data []byte, path, fallbackRole, home string) (*Config, error) {
	var probe struct {
		LocalUser string `toml:"local_user"`
		Role      string `toml:"role"`
	}
	if _, err := toml.Decode(string(data), &probe); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	role := probe.Role
	if role == "" && probe.LocalUser == "" {
		role = fallbackRole
	}
	c := Default(role, home)
	md, err := toml.Decode(string(data), c)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		var keys []string
		for _, k := range und {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("%s: unknown settings: %s", path, strings.Join(keys, ", "))
	}
	c.expandHome(home)
	return c, c.Validate()
}

func (c *Config) expandHome(home string) {
	for i, p := range c.LoginKeys {
		if strings.HasPrefix(p, "~/") && home != "" {
			c.LoginKeys[i] = filepath.Join(home, p[2:])
		}
	}
	if strings.HasPrefix(c.StateDir, "~/") && home != "" {
		c.StateDir = filepath.Join(home, c.StateDir[2:])
	}
}

// Validate checks the configuration for mistakes.
func (c *Config) Validate() error {
	var errs []error
	if c.Role != Peer && c.Role != RoleServer && c.Role != RoleClient {
		errs = append(errs, fmt.Errorf("role must be %q or %q, got %q", RoleServer, RoleClient, c.Role))
	}
	if c.Role == Peer && c.LocalUser == "" {
		errs = append(errs, errors.New("local_user is required"))
	}
	if c.PolicyOnly && c.Role != Peer {
		errs = append(errs, errors.New("policy_only requires a peer configuration"))
	}
	if c.LocalUser != "" && (c.Role == RoleClient || !policy.ValidUser(c.LocalUser) || c.LocalUser == "root" || c.LocalUser == "tsid") {
		errs = append(errs, errors.New("local_user must name a non-root login account"))
	}
	if c.Capability == "" || strings.ContainsAny(c.Capability, " \t\n") || !strings.Contains(c.Capability, "/") {
		errs = append(errs, fmt.Errorf("capability %q must be a namespaced name such as %s", c.Capability, policy.DefaultCapability))
	}
	if c.Port <= 0 || c.Port > 65535 {
		errs = append(errs, fmt.Errorf("port %d out of range", c.Port))
	}
	for _, t := range c.Targets {
		if t != "autogroup:self" && !strings.HasPrefix(t, "tag:") {
			errs = append(errs, fmt.Errorf("target %q must be autogroup:self or a tag (tag:name)", t))
		}
	}
	for _, a := range c.ExtraSourceAddrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			if p.Bits() == 0 {
				errs = append(errs, fmt.Errorf("extra_source_addrs: %q would allow any source", a))
			}
		} else if _, err := netip.ParseAddr(a); err != nil {
			errs = append(errs, fmt.Errorf("extra_source_addrs: %q is not an address or CIDR", a))
		}
	}
	if c.SOCKS5 != "" {
		if _, _, err := net.SplitHostPort(c.SOCKS5); err != nil {
			errs = append(errs, fmt.Errorf("socks5 %q must be host:port", c.SOCKS5))
		}
	}
	if c.GrantTTL.Duration < time.Minute {
		errs = append(errs, errors.New("grant_ttl must be at least 1m"))
	}
	if c.RefreshInterval.Duration < 10*time.Second {
		errs = append(errs, errors.New("refresh_interval must be at least 10s"))
	}
	if c.RefreshInterval.Duration >= c.GrantTTL.Duration {
		errs = append(errs, errors.New("refresh_interval must be shorter than grant_ttl, or grants expire between refreshes"))
	}
	if c.RecheckInterval.Duration < time.Second {
		errs = append(errs, errors.New("recheck_interval must be at least 1s"))
	}
	if c.HeartbeatMaxAge.Duration < time.Minute {
		errs = append(errs, errors.New("heartbeat_max_age must be at least 1m"))
	}
	if c.StateDir == "" {
		errs = append(errs, errors.New("state_dir is empty"))
	}
	if c.Metrics.Port < 0 || c.Metrics.Port > 65535 {
		errs = append(errs, fmt.Errorf("metrics.port %d out of range", c.Metrics.Port))
	}
	if c.Hooks.Webhook != "" && !strings.HasPrefix(c.Hooks.Webhook, "https://") && !strings.HasPrefix(c.Hooks.Webhook, "http://") {
		errs = append(errs, errors.New("hooks.webhook must be an http(s) URL"))
	}
	return errors.Join(errs...)
}

// Encode renders the config as TOML, for writing the initial file.
func (c *Config) Encode() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("# tsid configuration. See https://github.com/jhnlsn/tailscale-id\n")
	if err := toml.NewEncoder(&b).Encode(c); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
