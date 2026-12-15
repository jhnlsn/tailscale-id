package sshclient

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/sys"
)

// Paths.
const (
	SystemConfig = "/etc/ssh/ssh_config"
	DropInPath   = "/etc/ssh/ssh_config.d/50-tsid.conf"
)

// SupportsKnownHostsCommand reports whether the local ssh has
// KnownHostsCommand (OpenSSH 8.5+).
func SupportsKnownHostsCommand(ctx context.Context, e *sys.Env) bool {
	out, _ := e.Query(ctx, "ssh", "-V")
	major, minor, ok := sshd.ParseVersion(string(out))
	if !ok {
		return true // assume modern
	}
	return major > 8 || (major == 8 && minor >= 5)
}

// Stanza returns the ssh_config lines. With KnownHostsCommand, ssh asks tsid
// for each host; tsid prints nothing for hosts it doesn't know, so ssh falls
// back to its normal known_hosts handling. Older ssh reads the managed file
// instead; knownHostsFiles lists the files to keep alongside it.
func Stanza(bin string, modern bool, managedFile string, knownHostsDirective string, knownHostsFiles []string) string {
	var b strings.Builder
	b.WriteString("Host *\n")
	if modern {
		fmt.Fprintf(&b, "  KnownHostsCommand %s known-hosts %%H\n", bin)
	} else {
		fmt.Fprintf(&b, "  %s %s %s\n", knownHostsDirective, strings.Join(knownHostsFiles, " "), managedFile)
	}
	return b.String()
}

// SystemStanza is the stanza for the system-wide drop-in.
func SystemStanza(bin string, modern bool, stateDir string) string {
	return Stanza(bin, modern, filepath.Join(stateDir, "known_hosts"), "GlobalKnownHostsFile",
		[]string{"/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"})
}

// UserStanza is the stanza for a marked block in ~/.ssh/config.
func UserStanza(bin string, modern bool, stateDir string) string {
	return Stanza(bin, modern, filepath.Join(stateDir, "known_hosts"), "UserKnownHostsFile",
		[]string{"~/.ssh/known_hosts", "~/.ssh/known_hosts2"})
}

// HasInclude reports whether ssh_config includes ssh_config.d.
func HasInclude(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.EqualFold(f[0], "Include") && strings.Contains(f[1], "ssh_config.d/") {
			return true
		}
	}
	return false
}

// EnableSystem writes the system-wide client configuration: a drop-in when
// ssh_config includes ssh_config.d, otherwise a marked block.
func EnableSystem(ctx context.Context, e *sys.Env, bin, stateDir string) error {
	modern := SupportsKnownHostsCommand(ctx, e)
	stanza := SystemStanza(bin, modern, stateDir)
	main, _ := e.ReadFile(SystemConfig)
	if HasInclude(string(main)) {
		if err := e.WriteFile(DropInPath, []byte("# Managed by tsid. Removed by `tsid uninstall`.\n"+stanza), 0o644); err != nil {
			return err
		}
		e.Logf("ssh: wrote %s", DropInPath)
		return nil
	}
	if err := e.WriteFile(SystemConfig, []byte(sys.SetBlock(string(main), stanza)), 0o644); err != nil {
		return err
	}
	e.Logf("ssh: added a marked block to %s", SystemConfig)
	return nil
}

// DisableSystem removes the system-wide client configuration.
func DisableSystem(e *sys.Env) error {
	if err := e.Remove(DropInPath); err != nil {
		return err
	}
	if main, err := e.ReadFile(SystemConfig); err == nil {
		if stripped, found := sys.RemoveBlock(string(main)); found {
			return e.WriteFile(SystemConfig, []byte(stripped), 0o644)
		}
	}
	return nil
}

// EnableUser adds a marked block at the top of ~/.ssh/config. home is a
// real path (not mapped through Env.Root by the caller).
func EnableUser(ctx context.Context, e *sys.Env, bin, home, stateDir string, managed bool) error {
	p := filepath.Join(home, ".ssh", "config")
	cur, _ := e.ReadFile(p)
	stanza := UserStanza(bin, SupportsKnownHostsCommand(ctx, e), stateDir)
	if managed {
		stanza = "Include ~/.ssh/tsid/hosts.conf\n" + stanza
	}
	if err := e.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		return err
	}
	if err := e.WriteFile(p, []byte(sys.SetBlock(string(cur), stanza)), 0o600); err != nil {
		return err
	}
	e.Logf("ssh: added a marked block to %s", p)
	return nil
}

// DisableUser removes the marked block from ~/.ssh/config.
func DisableUser(e *sys.Env, home string) error {
	p := filepath.Join(home, ".ssh", "config")
	cur, err := e.ReadFile(p)
	if err != nil {
		return nil
	}
	if stripped, found := sys.RemoveBlock(string(cur)); found {
		return e.WriteFile(p, []byte(stripped), 0o600)
	}
	return nil
}
