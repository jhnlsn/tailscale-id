// Package install implements `tsid install` and `tsid uninstall`. Each step
// can be repeated safely, so re-running the installer upgrades in place.
package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/identity"
	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/service"
	"github.com/jhnlsn/tailscale-id/internal/sshclient"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/sys"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

// Options configure an install.
type Options struct {
	LocalUser  string
	Shadow     bool
	Targets    []string // nil keeps the configured value
	Capability string   // empty keeps the configured value
	PolicyOnly bool
	Home       string // the user's home directory
	Self       string // path of the running tsid binary
	TN         tailnet.Client
	// WaitHeartbeat is how long to wait for the agent's first heartbeat.
	WaitHeartbeat time.Duration
}

// Peer installs only files owned by the invoking login. No system service
// or sshd configuration is created, changed, or removed.
func Peer(ctx context.Context, e *sys.Env, o Options) (bool, error) {
	if e.IsRoot() || !policy.ValidUser(o.LocalUser) || o.LocalUser == "root" || o.LocalUser == "tsid" || !filepath.IsAbs(o.Home) {
		return false, errors.New("run tsid install as your regular login")
	}
	if service.SystemInstalled(e) {
		return false, errors.New("an older system-wide tsid service is installed; have its administrator retire it before starting a user agent")
	}
	if !e.DryRun {
		if err := checkTailscale(ctx, o.TN); err != nil {
			return false, err
		}
	}
	clearKeys := o.Shadow
	cfgPath := config.UserConfigPath(o.Home)
	if e.Exists(cfgPath) {
		old, err := config.Load(e.P(cfgPath), config.Peer, o.Home)
		if err != nil {
			return false, err
		}
		if old.Role == config.RoleServer || old.LocalUser != "" && old.LocalUser != o.LocalUser {
			return false, errors.New("configuration does not belong to this login")
		}
		clearKeys = clearKeys || old.Role != config.Peer || (o.PolicyOnly && !old.PolicyOnly)
		o.PolicyOnly = o.PolicyOnly || old.PolicyOnly
	}
	if !e.DryRun {
		if err := sshd.Prepare(e.P(o.Home)); err != nil {
			return false, err
		}
		for _, name := range []string{"authorized_keys", "config"} {
			if err := sshd.CheckFile(e.P(o.Home), name); err != nil {
				return false, err
			}
		}
	}
	bin, err := ensureBinary(e, o.Self, o.Home)
	if err != nil {
		return false, err
	}
	if err := writeConfig(e, o); err != nil {
		return false, err
	}
	cfg := config.Default(config.Peer, o.Home)
	if !e.DryRun {
		cfg, err = config.Load(e.P(cfgPath), config.Peer, o.Home)
		if err != nil {
			return false, err
		}
	}
	if err := e.MkdirAll(cfg.StateDir, 0700); err != nil {
		return false, err
	}
	if !e.DryRun {
		fp, err := identity.Ensure(e.P(o.Home), false)
		if err != nil {
			return false, err
		}
		e.Logf("tsid identity: %s", fp)
	}
	if err := sshclient.EnableUser(ctx, e, bin, o.Home, cfg.StateDir); err != nil {
		return false, err
	}
	if err := service.RemoveUser(ctx, e, o.Home); err != nil {
		return false, err
	}
	if e.DryRun {
		action := "manage expiring keys in"
		if o.Shadow {
			action = "remove managed keys from"
		}
		e.Logf("[dry-run] %s %s", action, filepath.Join(o.Home, ".ssh", "authorized_keys"))
	} else {
		// Manual agents must be stopped before reconfiguration.
		lock, err := lockAfterStop(ctx, e.P(o.Home))
		if err != nil {
			return false, err
		}
		if clearKeys {
			err = sshd.Sync(e.P(o.Home), o.LocalUser, nil, 0)
		}
		lock.Close()
		if err != nil {
			return false, err
		}
	}
	start := time.Now()
	started, err := service.InstallUser(ctx, e, bin, cfgPath, o.Home, filepath.Join(cfg.StateDir, store.AgentLogFile))
	if err != nil {
		return false, err
	}
	if !started {
		e.Logf("No active user service manager. Run %q agent in your session.", bin)
		return false, nil
	}
	if !e.DryRun && o.WaitHeartbeat > 0 {
		if err := waitHeartbeat(e.P(filepath.Join(cfg.StateDir, store.HostsFile)), start, o.WaitHeartbeat); err != nil {
			return false, err
		}
	}
	return true, nil
}

type UninstallOptions struct {
	Purge bool
	Home  string
}

func Uninstall(ctx context.Context, e *sys.Env, o UninstallOptions) error {
	if e.IsRoot() || !filepath.IsAbs(o.Home) {
		return errors.New("run tsid uninstall as your regular login")
	}
	if err := service.RemoveUser(ctx, e, o.Home); err != nil {
		return err
	}
	if !e.DryRun {
		if e.Exists(filepath.Join(o.Home, ".ssh", "tsid")) {
			lock, err := lockAfterStop(ctx, e.P(o.Home))
			if err != nil {
				return err
			}
			defer lock.Close()
		}
		for _, name := range []string{"authorized_keys", "config"} {
			if err := sshd.UpdateFile(e.P(o.Home), name, ""); err != nil {
				return err
			}
		}
	} else {
		e.Logf("[dry-run] remove managed SSH blocks")
	}
	if err := e.RemoveAll(config.UserStateDir(o.Home)); err != nil {
		return err
	}
	if o.Purge {
		return e.Remove(config.UserConfigPath(o.Home))
	}
	return nil
}

// launchctl may return just before the old process releases its lock.
func lockAfterStop(ctx context.Context, home string) (*os.File, error) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		lock, err := sshd.LockAgent(home)
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			return lock, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func checkTailscale(ctx context.Context, tn tailnet.Client) error {
	if tn == nil {
		return nil
	}
	st, err := tn.Status(ctx)
	if err != nil {
		return fmt.Errorf("cannot reach tailscaled (%v); install Tailscale and run `tailscale up` first: https://tailscale.com/download", err)
	}
	if !st.Running() {
		return fmt.Errorf("tailscale is %s; run `tailscale up` first", st.BackendState)
	}
	return nil
}

// Copy an extracted or packaged binary to the login's private install path.
func ensureBinary(e *sys.Env, self, home string) (string, error) {
	dst := config.UserBinary(home)
	if self == e.P(dst) {
		return dst, nil
	}
	if !e.Exists(filepath.Dir(dst)) {
		if err := e.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			return "", err
		}
	}
	if e.DryRun {
		e.Logf("[dry-run] install %s", dst)
		return dst, nil
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	return dst, store.WriteFileAtomic(e.P(dst), data, 0755)
}

// writeConfig creates the config if missing, otherwise updates the keys
// the install flags control while keeping the rest (and comments) intact.
func writeConfig(e *sys.Env, o Options) error {
	path := config.UserConfigPath(o.Home)
	cur, err := e.ReadFile(path)
	var s string
	if errors.Is(err, os.ErrNotExist) {
		c := config.Default(config.Peer, o.Home)
		c.LocalUser = o.LocalUser
		data, err := c.Encode()
		if err != nil {
			return err
		}
		s = string(data)
	} else if err != nil {
		return err
	} else {
		s = string(cur)
		// Migrate an existing user configuration.
		if old, err := config.Load(e.P(path), config.Peer, o.Home); err != nil {
			return err
		} else if old.Role == config.RoleClient {
			s = regexp.MustCompile(`(?m)^role[ \t]*=.*\n?`).ReplaceAllString(s, "")
			if len(old.Targets) == 0 && o.Targets == nil {
				o.Targets = []string{"autogroup:self"}
			}
		}
	}
	s = SetTOMLKey(s, "local_user", fmt.Sprintf("%q", o.LocalUser))
	s = SetTOMLKey(s, "login_keys", fmt.Sprintf("[%q]", identity.PublicPath(o.Home)))
	s = SetTOMLKey(s, "prove_keys", "true")
	s = SetTOMLKey(s, "policy_only", fmt.Sprint(o.PolicyOnly))
	s = SetTOMLKey(s, "shadow", fmt.Sprint(o.Shadow))
	if o.Targets != nil {
		var q []string
		for _, t := range o.Targets {
			q = append(q, fmt.Sprintf("%q", t))
		}
		s = SetTOMLKey(s, "targets", "["+strings.Join(q, ", ")+"]")
	}
	if o.Capability != "" {
		s = SetTOMLKey(s, "capability", fmt.Sprintf("%q", o.Capability))
	}
	cfg, err := config.Decode([]byte(s), path, config.Peer, o.Home)
	if err != nil {
		return err
	}
	if cfg.Role != config.Peer || cfg.LocalUser != o.LocalUser {
		return errors.New("invalid peer configuration")
	}
	if s != string(cur) {
		if err := e.WriteFile(path, []byte(s), 0o600); err != nil {
			return err
		}
		e.Logf("config: updated %s", path)
	} else {
		e.Logf("config: kept %s", path)
	}
	return nil
}

// SetTOMLKey sets a top-level key, replacing an existing assignment or
// inserting one before the first table header.
func SetTOMLKey(content, key, value string) string {
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(key) + `\s*=.*$`)
	lines := strings.Split(content, "\n")
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			break // past the top-level table
		}
		if re.MatchString(l) {
			lines[i] = key + " = " + value
			return strings.Join(lines, "\n")
		}
	}
	// Insert before the first table header (or at the end).
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "[") {
			out := append([]string{}, lines[:i]...)
			out = append(out, key+" = "+value)
			out = append(out, lines[i:]...)
			return strings.Join(out, "\n")
		}
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return content + key + " = " + value + "\n"
}

func waitHeartbeat(path string, after time.Time, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fi, err := os.Stat(path); err == nil && !fi.ModTime().Before(after.Add(-time.Second)) {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("the agent did not write its first heartbeat to %s within %v; check its logs (journalctl --user -u tsid or agent.log)", path, timeout)
}

// SelfPath returns the running executable's path.
func SelfPath() string {
	p, err := os.Executable()
	if err != nil {
		if lp, err := exec.LookPath(os.Args[0]); err == nil {
			return lp
		}
		return ""
	}
	return p
}
