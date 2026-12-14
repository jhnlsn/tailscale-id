package sshd

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/jhnlsn/tailscale-id/internal/sys"
)

// Paths. sshd keeps the first value it reads for a keyword and reads drop-ins
// in name order, so tsid's must sort before systemd's 20-systemd-userdb.conf.
const (
	MainConfig   = "/etc/ssh/sshd_config"
	DropInDir    = "/etc/ssh/sshd_config.d"
	DropInPath   = DropInDir + "/10-tsid.conf"
	userdbDropIn = DropInDir + "/20-systemd-userdb.conf"
)

// CommandUser is the account sshd runs `tsid authorized-keys` as.
func CommandUser(goos string) string {
	if goos == "darwin" {
		return "nobody"
	}
	return "tsid"
}

// Directives returns the sshd configuration tsid needs.
func Directives(bin, goos string) string {
	return fmt.Sprintf("AuthorizedKeysCommand %s authorized-keys %%u\nAuthorizedKeysCommandUser %s\n", bin, CommandUser(goos))
}

// chainDirectives keeps systemd's lookup of keys in user records and runs
// tsid after it. userdbctl must run as root; `tsid authorized-keys` drops to
// its own account when started that way.
func chainDirectives(userdbctl, bin string) string {
	return fmt.Sprintf("AuthorizedKeysCommand %s ssh-authorized-keys %%u --chain %s authorized-keys %%u\nAuthorizedKeysCommandUser root\n", userdbctl, bin)
}

var userdbRE = regexp.MustCompile(`^(/\S*/userdbctl) ssh-authorized-keys %u$`)

// stockUserdb returns the path of userdbctl if value is the command systemd
// configures, with nothing added.
func stockUserdb(value string) string {
	if m := userdbRE.FindStringSubmatch(value); m != nil {
		return m[1]
	}
	return ""
}

// userdbToChain decides whether tsid must run behind userdbctl, given the
// output of `sshd -T` (empty if it could not be run). It returns userdbctl's
// path, or "" to configure tsid alone. Any other AuthorizedKeysCommand is an
// error: tsid does not replace one it cannot keep working.
func userdbToChain(ctx context.Context, e *sys.Env, dump, bin string) (string, error) {
	current := Effective(dump, "authorizedkeyscommand")
	var userdbctl string
	switch {
	case IsOurs(current, bin):
		if before, _, chained := strings.Cut(current, " --chain "); chained {
			return stockUserdb(before), nil
		}
		// userdb may have been set up since tsid was, hidden behind ours.
		userdbctl = configuredUserdb(e)
	case current == "" || current == "none":
		if dump == "" { // e.g. no host keys yet; go by the files
			userdbctl = configuredUserdb(e)
		}
	default:
		userdbctl = stockUserdb(current)
		if userdbctl == "" || Effective(dump, "authorizedkeyscommanduser") != "root" {
			return "", fmt.Errorf("sshd already has AuthorizedKeysCommand %q; tsid will not replace it. Remove it, or chain it from a wrapper script, then re-run", current)
		}
	}
	if userdbctl == "" {
		return "", nil
	}
	if out, err := e.Query(ctx, userdbctl, "--help"); err != nil || !strings.Contains(string(out), "--chain") {
		return "", fmt.Errorf("sshd uses %s for AuthorizedKeysCommand, and this version cannot chain another command (systemd 250 or later can); remove %s, then re-run", userdbctl, userdbDropIn)
	}
	return userdbctl, nil
}

// configuredUserdb returns userdbctl's path if systemd's drop-in sets it up.
func configuredUserdb(e *sys.Env) string {
	data, err := e.ReadFile(userdbDropIn)
	if err != nil {
		return ""
	}
	return stockUserdb(Effective(string(data), "authorizedkeyscommand"))
}

var includeRE = regexp.MustCompile(`(?mi)^\s*Include\s+\S*sshd_config\.d/`)

// HasInclude reports whether sshd_config includes the drop-in directory.
// The Include must come before any Match block to apply globally.
func HasInclude(mainConfig string) bool {
	loc := includeRE.FindStringIndex(mainConfig)
	if loc == nil {
		return false
	}
	match := regexp.MustCompile(`(?mi)^\s*Match\s`).FindStringIndex(mainConfig)
	return match == nil || loc[0] < match[0]
}

// Effective returns the value of a keyword from `sshd -T` output.
func Effective(sshdT, keyword string) string {
	keyword = strings.ToLower(keyword)
	for _, line := range strings.Split(sshdT, "\n") {
		f := strings.SplitN(strings.TrimSpace(line), " ", 2)
		if len(f) == 2 && strings.ToLower(f[0]) == keyword {
			return strings.TrimSpace(f[1])
		}
	}
	return ""
}

// IsOurs reports whether an AuthorizedKeysCommand value runs tsid, alone or
// chained behind userdbctl.
func IsOurs(value, bin string) bool {
	own := bin + " authorized-keys"
	if before, after, chained := strings.Cut(value, " --chain "); chained {
		return stockUserdb(before) != "" && strings.HasPrefix(after, own)
	}
	return strings.HasPrefix(value, own)
}

// Binary finds sshd.
func Binary(e *sys.Env) (string, error) {
	if p, err := e.Look("sshd"); err == nil {
		return p, nil
	}
	return "", errors.New("sshd not found; install OpenSSH server first")
}

// Test runs `sshd -t`.
func Test(ctx context.Context, e *sys.Env) error {
	bin, err := Binary(e)
	if err != nil {
		return err
	}
	_, err = e.Query(ctx, bin, "-t")
	return err
}

// Dump runs `sshd -T` and returns the effective configuration.
func Dump(ctx context.Context, e *sys.Env) (string, error) {
	bin, err := Binary(e)
	if err != nil {
		return "", err
	}
	out, err := e.Query(ctx, bin, "-T")
	return string(out), err
}

// Wiring reports how the sshd configuration was changed, so it can be undone.
type Wiring struct {
	DropIn bool // wrote DropInPath
	Block  bool // added a marked block to sshd_config
}

// Enable wires tsid into sshd: a drop-in if sshd_config includes the
// drop-in directory, otherwise a marked block at the top of sshd_config. If
// systemd already looks keys up in user records, tsid is chained after it.
// It validates with `sshd -t` and restores the previous files on failure,
// then reloads sshd so open sessions survive.
func Enable(ctx context.Context, e *sys.Env, bin string) error {
	dump, err := Dump(ctx, e)
	if err != nil {
		dump = ""
	}
	userdbctl, err := userdbToChain(ctx, e, dump, bin)
	if err != nil {
		return err
	}
	directives := Directives(bin, e.OS())
	if userdbctl != "" {
		directives = chainDirectives(userdbctl, bin)
		e.Logf("sshd: keeping systemd's %s lookup and chaining tsid after it", userdbctl)
	}
	main, err := e.ReadFile(MainConfig)
	if err != nil {
		return fmt.Errorf("reading %s: %w", MainConfig, err)
	}
	prevDropIn, dropInErr := e.ReadFile(DropInPath)

	restore := func() {
		errs := []error{e.WriteFile(MainConfig, main, 0o644)}
		if dropInErr == nil {
			errs = append(errs, e.WriteFile(DropInPath, prevDropIn, 0o644))
		} else {
			errs = append(errs, e.Remove(DropInPath))
		}
		if err := errors.Join(errs...); err != nil {
			e.Logf("warning: sshd: could not restore the previous configuration: %v; check `sshd -t` before closing this session", err)
		}
	}

	if HasInclude(string(main)) {
		header := "# Managed by tsid (github.com/jhnlsn/tailscale-id). Removed by `tsid uninstall`.\n"
		if err := e.WriteFile(DropInPath, []byte(header+directives), 0o644); err != nil {
			return err
		}
		// Clean up a block left by an earlier install without Include.
		if stripped, found := sys.RemoveBlock(string(main)); found {
			if err := e.WriteFile(MainConfig, []byte(stripped), 0o644); err != nil {
				restore()
				return err
			}
		}
		e.Logf("sshd: wrote %s", DropInPath)
	} else {
		block := "# Managed by tsid. Removed by `tsid uninstall`.\n" + directives
		if err := e.WriteFile(MainConfig, []byte(sys.SetBlock(string(main), block)), 0o644); err != nil {
			return err
		}
		e.Logf("sshd: %s has no Include for sshd_config.d; added a marked block to %s", MainConfig, MainConfig)
	}
	if e.DryRun {
		return nil
	}
	if err := Test(ctx, e); err != nil {
		restore()
		return fmt.Errorf("sshd -t failed after adding tsid's configuration, previous files restored: %w", err)
	}
	// The configuration is valid and in place; failing to reload (sshd not
	// running yet, as in an image build) is not a reason to fail the install.
	if err := Reload(ctx, e); err != nil {
		e.Logf("warning: %v", err)
	}
	return nil
}

// Disable removes tsid's sshd configuration, validates and reloads.
func Disable(ctx context.Context, e *sys.Env) (bool, error) {
	changed := false
	if e.Exists(DropInPath) {
		if err := e.Remove(DropInPath); err != nil {
			return false, err
		}
		changed = true
	}
	if main, err := e.ReadFile(MainConfig); err == nil {
		if stripped, found := sys.RemoveBlock(string(main)); found {
			if err := e.WriteFile(MainConfig, []byte(stripped), 0o644); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	if !changed || e.DryRun {
		return changed, nil
	}
	if err := Test(ctx, e); err != nil {
		return changed, fmt.Errorf("sshd -t fails after removing tsid's configuration: %w", err)
	}
	return changed, Reload(ctx, e)
}

// Reload asks sshd to re-read its configuration without dropping sessions.
func Reload(ctx context.Context, e *sys.Env) error {
	if e.OS() == "darwin" {
		// macOS starts sshd per connection from launchd, so new connections
		// read the new configuration with no reload.
		return nil
	}
	if e.OS() == "freebsd" {
		if _, err := e.Exec(ctx, "service", "sshd", "reload"); err == nil {
			e.Logf("sshd: reloaded")
			return nil
		}
	}
	if e.Have("systemctl") {
		for _, unit := range []string{"ssh", "sshd"} {
			if _, err := e.Exec(ctx, "systemctl", "reload", unit); err == nil {
				e.Logf("sshd: reloaded (%s)", unit)
				return nil
			}
		}
		// Debian with socket activation has no running ssh.service to reload;
		// sshd started per connection picks up the change on its own.
		if out, _ := e.Query(ctx, "systemctl", "is-active", "ssh.socket"); strings.TrimSpace(string(out)) == "active" {
			return nil
		}
	}
	if e.Have("rc-service") {
		if _, err := e.Exec(ctx, "rc-service", "sshd", "reload"); err == nil {
			e.Logf("sshd: reloaded (openrc)")
			return nil
		}
	}
	if data, err := e.ReadFile("/var/run/sshd.pid"); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			if _, err := e.Exec(ctx, "kill", "-HUP", strconv.Itoa(pid)); err == nil {
				e.Logf("sshd: sent SIGHUP to %d", pid)
				return nil
			}
		}
	}
	return errors.New("could not reload sshd; reload it yourself so the new configuration takes effect")
}

// ParseVersion extracts the OpenSSH major and minor version from `ssh -V`
// output such as "OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13".
func ParseVersion(s string) (major, minor int, ok bool) {
	m := regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)`).FindStringSubmatch(s)
	if m == nil {
		return 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return major, minor, true
}
