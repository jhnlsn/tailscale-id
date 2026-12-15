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
	"slices"
	"strings"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/identity"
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
	UserOnly   bool     // client: write ~/.ssh/config instead of the system drop-in
	Home       string   // client: the user's home directory
	Self       string   // path of the running tsid binary
	TN         tailnet.Client
	// WaitHeartbeat is how long to wait for the agent's first heartbeat.
	WaitHeartbeat time.Duration
}

// Server performs `tsid install --server`.
// It reports whether a service manager started the agent.
func Server(ctx context.Context, e *sys.Env, o Options) (started bool, err error) {
	// 1. Preconditions.
	if !e.IsRoot() {
		return false, errors.New("tsid install --server must run as root (try sudo)")
	}
	if err := checkTailscale(ctx, o.TN); err != nil {
		return false, err
	}
	if _, err := sshd.Binary(e); err != nil {
		return false, err
	}
	if out, err := e.Query(ctx, "ssh", "-V"); err == nil {
		e.Logf("ssh: %s", strings.TrimSpace(string(out)))
	}

	// The binary sshd runs must be root-owned in a root-owned directory.
	bin, err := ensureBinary(e, o.Self)
	if err != nil {
		return false, err
	}

	// 2. Service account and state directory.
	ownAccount := e.OS() == "linux" || e.OS() == "freebsd"
	if ownAccount {
		if err := ensureUser(ctx, e); err != nil {
			return false, err
		}
	}
	if err := e.MkdirAll(config.SystemStateDir, 0o755); err != nil {
		return false, err
	}
	if ownAccount {
		if _, err := e.Exec(ctx, "chown", "-R", "tsid:tsid", e.P(config.SystemStateDir)); err != nil {
			return false, err
		}
	}

	// 3. Configuration (kept if present; shadow/targets updated).
	if err := writeConfig(e, config.SystemConfigPath, config.RoleServer, "", o); err != nil {
		return false, err
	}

	if err := sshd.EnableSELinux(ctx, e); err != nil {
		return false, err
	}

	// 4–6. sshd wiring, validated and reloaded; or unwired for shadow mode.
	if o.Shadow {
		changed, err := sshd.Disable(ctx, e)
		if err != nil {
			return false, err
		}
		if changed {
			e.Logf("sshd: shadow mode, removed tsid's sshd configuration")
		} else {
			e.Logf("sshd: shadow mode, sshd left untouched")
		}
	} else if err := sshd.Enable(ctx, e, bin); err != nil {
		return false, err
	}

	// 8. Client role at system level, so servers can reach each other.
	if err := sshclient.EnableSystem(ctx, e, bin, config.SystemStateDir); err != nil {
		return false, err
	}

	// 7 + 9. Service, then wait for the first heartbeat.
	start := time.Now()
	kind, err := service.InstallSystem(ctx, e, bin, config.SystemConfigPath)
	if errors.Is(err, service.ErrNoManager) {
		user := ""
		if ownAccount {
			user = " as the tsid user"
		}
		e.Logf("warning: %v. Run `%s agent --config %s`%s under your own supervisor; until it runs, tsid authorizes no keys", err, bin, config.SystemConfigPath, user)
		return false, nil
	}
	if errors.Is(err, service.ErrNotRunning) {
		e.Logf("warning: %v; the tsid service is enabled and will start at boot. Until it runs, tsid authorizes no keys", err)
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("installing %s service: %w", kind, err)
	}
	e.Logf("service: %s service installed and started", kind)
	if !e.DryRun && o.WaitHeartbeat > 0 {
		if err := waitHeartbeat(e.P(filepath.Join(config.SystemStateDir, store.GrantsFile)), start, o.WaitHeartbeat); err != nil {
			return false, err
		}
		e.Logf("agent: first heartbeat received")
	}
	return true, nil
}

// Client performs `tsid install --client`.
// It reports whether a service manager started the agent.
func Client(ctx context.Context, e *sys.Env, o Options) (started bool, err error) {
	if o.Home == "" {
		return false, errors.New("cannot determine home directory")
	}
	if err := checkTailscale(ctx, o.TN); err != nil {
		return false, err
	}
	bin := config.BinaryPath
	if !e.Exists(bin) {
		bin = o.Self
	}
	cfgPath := config.UserConfigPath(o.Home)
	if err := writeConfig(e, cfgPath, config.RoleClient, o.Home, o); err != nil {
		return false, err
	}
	cfg, err := config.Load(e.P(cfgPath), config.RoleClient, o.Home)
	if e.DryRun && err != nil {
		cfg = config.Default(config.RoleClient, o.Home)
	} else if err != nil {
		return false, err
	}
	if err := e.MkdirAll(cfg.StateDir, 0o755); err != nil {
		return false, err
	}

	managed := slices.Equal(cfg.LoginKeys, []string{identity.PublicPath(o.Home)})
	if managed {
		if e.DryRun {
			e.Logf("[dry-run] ensure dedicated Ed25519 identity in ~/.ssh/tsid")
		} else {
			fp, err := identity.Ensure(e.P(o.Home), false)
			if err != nil {
				return false, err
			}
			e.Logf("tsid client identity: %s", fp)
		}
	}
	// ssh client configuration.
	modern := sshclient.SupportsKnownHostsCommand(ctx, e)
	switch {
	case managed || o.UserOnly || !modern:
		if err := sshclient.EnableUser(ctx, e, bin, o.Home, cfg.StateDir, managed); err != nil {
			return false, err
		}
	case e.IsRoot():
		if err := sshclient.EnableSystem(ctx, e, bin, config.SystemStateDir); err != nil {
			return false, err
		}
	default:
		// The system drop-in needs root; ask sudo for just that step.
		_, err := e.Exec(ctx, "sudo", bin, "install", "--ssh-config-only")
		if err != nil {
			e.Logf("ssh: could not write the system drop-in with sudo (%v); using ~/.ssh/config instead", err)
			if err := sshclient.EnableUser(ctx, e, bin, o.Home, cfg.StateDir, managed); err != nil {
				return false, err
			}
		}
	}

	start := time.Now()
	ok, err := service.InstallUser(ctx, e, bin, cfgPath, o.Home, filepath.Join(cfg.StateDir, "agent.log"))
	if err != nil {
		return false, fmt.Errorf("installing user service: %w", err)
	}
	if !ok {
		e.Logf("service: no per-user service manager found. Run `%s agent` from your session startup, or enable lingering with `loginctl enable-linger` and re-run", bin)
		return false, nil
	}
	e.Logf("service: per-user agent installed and started")
	if e.OS() == "linux" {
		e.Logf("service: to keep the agent running after you log out, run `loginctl enable-linger %s`", os.Getenv("USER"))
	}
	if !e.DryRun && o.WaitHeartbeat > 0 {
		if err := waitHeartbeat(e.P(filepath.Join(cfg.StateDir, store.HostsFile)), start, o.WaitHeartbeat); err != nil {
			return false, err
		}
		e.Logf("agent: first heartbeat received")
	}
	return true, nil
}

// SSHConfigOnly writes the system ssh client drop-in (run via sudo by a
// client install).
func SSHConfigOnly(ctx context.Context, e *sys.Env, self string) error {
	if !e.IsRoot() {
		return errors.New("--ssh-config-only must run as root")
	}
	bin := config.BinaryPath
	if !e.Exists(bin) {
		bin = self
	}
	return sshclient.EnableSystem(ctx, e, bin, config.SystemStateDir)
}

// UninstallOptions configure `tsid uninstall`.
type UninstallOptions struct {
	Purge bool
	Home  string
}

// Uninstall removes services, configuration drop-ins and state. Static
// authorized_keys files are never touched.
func Uninstall(ctx context.Context, e *sys.Env, o UninstallOptions) error {
	var errs []error
	if o.Home != "" {
		errs = append(errs, service.RemoveUser(ctx, e, o.Home))
		errs = append(errs, sshclient.DisableUser(e, o.Home))
		errs = append(errs, e.RemoveAll(config.UserStateDir(o.Home)))
		if o.Purge {
			errs = append(errs, e.RemoveAll(filepath.Dir(config.UserConfigPath(o.Home))))
		}
	}
	systemParts := e.Exists(service.SystemdSystemPath) || e.Exists(service.OpenRCPath) || e.Exists(service.RCPath) || e.Exists(service.LaunchDaemonPath) ||
		e.Exists(sshd.DropInPath) || e.Exists(sshclient.DropInPath) || e.Exists(config.SystemStateDir)
	if !e.IsRoot() {
		if systemParts {
			e.Logf("system-wide parts are installed; run `sudo %s uninstall` to remove them", config.BinaryPath)
		}
		return errors.Join(errs...)
	}
	errs = append(errs, service.RemoveSystem(ctx, e))
	if changed, err := sshd.Disable(ctx, e); err != nil {
		errs = append(errs, err)
	} else if changed {
		e.Logf("sshd: removed tsid's configuration and reloaded")
	}
	errs = append(errs, sshclient.DisableSystem(e))
	errs = append(errs, sshd.DisableSELinux(ctx, e))
	errs = append(errs, e.RemoveAll(config.SystemStateDir))
	if o.Purge {
		errs = append(errs, e.RemoveAll(filepath.Dir(config.SystemConfigPath)))
	}
	if e.OS() == "linux" || e.OS() == "freebsd" {
		if _, err := e.Query(ctx, "id", "tsid"); err == nil {
			if e.OS() == "freebsd" {
				_, err = e.Exec(ctx, "pw", "userdel", "tsid")
			} else if e.Have("userdel") {
				_, err = e.Exec(ctx, "userdel", "tsid")
			} else {
				_, err = e.Exec(ctx, "deluser", "tsid")
			}
			// Something may still be running as tsid, such as a login in
			// flight. Everything else is gone by now and the account cannot
			// log in, so this is not a failed uninstall.
			if err != nil {
				e.Logf("warning: could not remove the tsid user (%v); remove it once nothing runs as it", err)
			}
		}
	}
	return errors.Join(errs...)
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

// ensureBinary makes sure the binary sshd runs is at config.BinaryPath and
// root-owned. A binary from `go install` lives in ~/go/bin, which sshd
// won't accept, so it is copied.
func ensureBinary(e *sys.Env, self string) (string, error) {
	dst := config.BinaryPath
	if self == "" {
		return dst, nil
	}
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	if self == e.P(dst) {
		return dst, nil
	}
	if rd, err := filepath.EvalSymlinks(e.P(dst)); err == nil && rd == self {
		return dst, nil
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	if err := e.WriteFile(dst, data, 0o755); err != nil {
		return "", fmt.Errorf("copying tsid to %s: %w", dst, err)
	}
	e.Logf("binary: copied %s to %s", self, dst)
	return dst, nil
}

func ensureUser(ctx context.Context, e *sys.Env) error {
	if _, err := e.Query(ctx, "id", "tsid"); err == nil {
		return nil
	}
	nologin := "/usr/sbin/nologin"
	if e.OS() == "freebsd" {
		_, err := e.Exec(ctx, "pw", "useradd", "tsid", "-d", config.SystemStateDir, "-s", nologin, "-w", "no", "-c", "tsid agent")
		if err == nil {
			e.Logf("user: created system user tsid")
		}
		return err
	}
	if !e.Exists(nologin) && e.Exists("/sbin/nologin") {
		nologin = "/sbin/nologin"
	}
	if e.Have("useradd") {
		_, err := e.Exec(ctx, "useradd", "--system", "--user-group", "--no-create-home",
			"--home-dir", config.SystemStateDir, "--shell", nologin, "tsid")
		if err == nil {
			e.Logf("user: created system user tsid")
		}
		return err
	}
	if e.Have("adduser") { // busybox (Alpine)
		_, _ = e.Exec(ctx, "addgroup", "-S", "tsid")
		_, err := e.Exec(ctx, "adduser", "-S", "-D", "-H", "-h", config.SystemStateDir, "-s", nologin, "-G", "tsid", "tsid")
		if err == nil {
			e.Logf("user: created system user tsid")
		}
		return err
	}
	return errors.New("cannot create the tsid user: neither useradd nor adduser found")
}

// writeConfig creates the config if missing, otherwise updates the keys
// the install flags control while keeping the rest (and comments) intact.
func writeConfig(e *sys.Env, path, role, home string, o Options) error {
	cur, err := e.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c := config.Default(role, home)
		c.Shadow = o.Shadow
		c.LocalUser = o.LocalUser
		if o.Targets != nil {
			c.Targets = o.Targets
		}
		if o.Capability != "" {
			c.Capability = o.Capability
		}
		data, err := c.Encode()
		if err != nil {
			return err
		}
		if err := e.WriteFile(path, data, 0o644); err != nil {
			return err
		}
		e.Logf("config: wrote %s", path)
		return nil
	}
	if err != nil {
		return err
	}
	s := string(cur)
	if role == config.RoleServer {
		s = SetTOMLKey(s, "shadow", fmt.Sprint(o.Shadow))
		if o.LocalUser != "" {
			s = SetTOMLKey(s, "local_user", fmt.Sprintf("%q", o.LocalUser))
		}
	} else {
		existing, err := config.Load(e.P(path), role, home)
		if err != nil {
			return err
		}
		if slices.Equal(existing.LoginKeys, []string{filepath.Join(home, ".ssh", "id_ed25519.pub"), filepath.Join(home, ".ssh", "id_ecdsa.pub")}) {
			s = SetTOMLKey(s, "login_keys", fmt.Sprintf("[%q]", identity.PublicPath(home)))
			s = SetTOMLKey(s, "prove_keys", "true")
		}
	}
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
	if s != string(cur) {
		if err := e.WriteFile(path, []byte(s), 0o644); err != nil {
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
	return fmt.Errorf("the agent did not write its first heartbeat to %s within %v; check its logs (journalctl -u tsid, or /var/log/tsid.log)", path, timeout)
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
