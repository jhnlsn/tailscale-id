// Package install implements `tsid install` and `tsid uninstall`. Each step
// can be repeated safely, so re-running the installer upgrades in place.
package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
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

// Peer installs a single service with the login's UID for both directions.
func Peer(ctx context.Context, e *sys.Env, o Options) (started bool, err error) {
	if !e.IsRoot() {
		return false, errors.New("run sudo tsid install from your login account")
	}
	if !policy.ValidUser(o.LocalUser) || o.LocalUser == "root" || o.LocalUser == "tsid" || !filepath.IsAbs(o.Home) {
		return false, errors.New("a non-root login with a home directory is required")
	}
	if err := checkTailscale(ctx, o.TN); err != nil {
		return false, err
	}
	if e.Exists(config.SystemConfigPath) {
		prior, err := config.Load(e.P(config.SystemConfigPath), config.Peer, o.Home)
		if err != nil {
			return false, err
		}
		if prior.LocalUser != "" && prior.LocalUser != o.LocalUser {
			return false, fmt.Errorf("already configured for %s; uninstall with --purge before changing accounts", prior.LocalUser)
		}
		if prior.StateDir != config.SystemStateDir {
			return false, errors.New("custom state_dir requires manual migration")
		}
		if (prior.Role == config.RoleServer && prior.LocalUser == "") || prior.PolicyOnly {
			o.PolicyOnly = true
		}
		if prior.Role == config.RoleClient {
			return false, errors.New("unexpected legacy client in system configuration")
		}
		if prior.Role == config.RoleServer {
			// Keep the original audit trail but never adopt an old UID's
			// grants, host cache, or writable files.
			if err := archiveLegacyState(ctx, e); err != nil {
				return false, err
			}
		}
	}
	_, sshdErr := sshd.Binary(e)
	haveSSHD := sshdErr == nil && e.Exists(sshd.MainConfig)
	if haveSSHD && !e.DryRun && e.Root == "" {
		// Fresh installations may not have generated sshd host keys yet.
		if keys, _ := filepath.Glob(e.P("/etc/ssh/ssh_host_*_key.pub")); len(keys) == 0 {
			haveSSHD = false
		}
	}
	if out, err := e.Query(ctx, "ssh", "-V"); err == nil {
		e.Logf("ssh: %s", strings.TrimSpace(string(out)))
	}

	// The binary sshd runs must be root-owned in a root-owned directory.
	bin, err := ensureBinary(e, o.Self)
	if err != nil {
		return false, err
	}

	// sshd reads grants as a separate, unprivileged helper account.
	owner, mode := o.LocalUser, os.FileMode(0755)
	if e.OS() != "darwin" {
		if err := ensureUser(ctx, e); err != nil {
			return false, err
		}
		owner += ":tsid"
		mode = 0750
	}
	if err := writeConfig(e, o); err != nil {
		return false, err
	}
	if err := e.MkdirAll(config.SystemStateDir, mode); err != nil {
		return false, err
	}
	if _, err := e.Exec(ctx, "chown", owner, e.P(config.SystemStateDir)); err != nil {
		return false, err
	}
	if err := userFiles(ctx, e, o.LocalUser, o.Home, "setup"); err != nil {
		return false, err
	}
	if err := sshclient.DisableSystem(e); err != nil {
		return false, err
	}
	if err := sshd.EnableSELinux(ctx, e); err != nil {
		return false, err
	}

	// Configure existing OpenSSH without starting or enabling it.
	if !haveSSHD {
		e.Logf("sshd: OpenSSH or its host keys are missing. Outgoing SSH still works. Re-run sudo tsid install after setting up OpenSSH.")
	} else if o.Shadow {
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

	start := time.Now()
	kind, err := service.InstallSystem(ctx, e, bin, config.SystemConfigPath, o.LocalUser, o.Home)
	if errors.Is(err, service.ErrNoManager) {
		e.Logf("warning: %v. Run %s agent --config %s as %s under your own supervisor", err, bin, config.SystemConfigPath, o.LocalUser, o.Home)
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

func archiveLegacyState(ctx context.Context, e *sys.Env) error {
	src := config.SystemStateDir
	dst := src + "-v0.1"
	if e.Exists(src) && e.Exists(dst) {
		return fmt.Errorf("refusing to overwrite existing archive %s", dst)
	}
	if err := service.RemoveSystem(ctx, e); err != nil {
		return err
	}
	if !e.Exists(src) {
		return nil
	}
	e.Logf("migration: moving old state and audit log to %s", dst)
	if e.DryRun {
		return nil
	}
	return os.Rename(e.P(src), e.P(dst))
}

// Run home-directory operations with the login's credentials. Root never
// writes through symlinks in a user's home or creates a root-owned key.
func userFiles(ctx context.Context, e *sys.Env, login, home, action string) error {
	if e.Root != "" || e.DryRun {
		return HomeFiles(ctx, e, home, action)
	}
	u, err := user.Lookup(login)
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil || uid == 0 {
		return errors.New("expected a non-root account")
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, config.BinaryPath, "user-files", action)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + u.HomeDir, "USER=" + u.Username, "XDG_RUNTIME_DIR=/run/user/" + u.Uid}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	cmd.Stdout, cmd.Stderr = e.Out, e.Out
	return cmd.Run()
}

// HomeFiles runs in the unprivileged helper process.
func HomeFiles(ctx context.Context, e *sys.Env, home, action string) error {
	if err := service.RemoveUser(ctx, e, home); err != nil {
		return err
	}
	if action != "setup" {
		if err := sshclient.DisableUser(e, home); err != nil {
			return err
		}
		if err := e.RemoveAll(config.UserStateDir(home)); err != nil {
			return err
		}
		if action == "purge" {
			return e.RemoveAll(filepath.Dir(config.UserConfigPath(home)))
		}
		return nil
	}
	if e.DryRun {
		e.Logf("[dry-run] ensure dedicated Ed25519 identity in ~/.ssh/tsid")
	} else {
		fp, err := identity.Ensure(e.P(home), false)
		if err != nil {
			return err
		}
		e.Logf("tsid identity: %s", fp)
	}
	return sshclient.EnableUser(ctx, e, config.BinaryPath, home, config.SystemStateDir)
}

// UninstallOptions configure `tsid uninstall`.
type UninstallOptions struct {
	Purge     bool
	LocalUser string
	Home      string
}

// Uninstall removes services, configuration drop-ins and state. Static
// authorized_keys files are never touched.
func Uninstall(ctx context.Context, e *sys.Env, o UninstallOptions) error {
	var errs []error
	if o.Home != "" {
		action := "remove"
		if o.Purge {
			action = "purge"
		}
		if e.IsRoot() {
			errs = append(errs, userFiles(ctx, e, o.LocalUser, o.Home, action))
		} else {
			errs = append(errs, HomeFiles(ctx, e, o.Home, action))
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
func writeConfig(e *sys.Env, o Options) error {
	path := config.SystemConfigPath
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
		// v0.1 system configuration has no personal identity or targets.
		if old, err := config.Load(e.P(path), config.Peer, o.Home); err != nil {
			return err
		} else if old.Role == config.RoleServer {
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
