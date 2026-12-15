package sshclient

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/sys"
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
		if strings.ContainsAny(bin, " \t") {
			bin = fmt.Sprintf("%q", bin)
		}
		fmt.Fprintf(&b, "  KnownHostsCommand %s known-hosts %%H\n", bin)
	} else {
		if strings.ContainsAny(managedFile, " \t") {
			managedFile = fmt.Sprintf("%q", managedFile)
		}
		fmt.Fprintf(&b, "  %s %s %s\n", knownHostsDirective, strings.Join(knownHostsFiles, " "), managedFile)
	}
	return b.String()
}

// UserStanza is the stanza for a marked block in ~/.ssh/config.
func UserStanza(bin string, modern bool, stateDir string) string {
	return Stanza(bin, modern, filepath.Join(stateDir, "known_hosts"), "UserKnownHostsFile",
		[]string{"~/.ssh/known_hosts", "~/.ssh/known_hosts2"})
}

// EnableUser adds a marked block at the top of ~/.ssh/config. home is a
// real path (not mapped through Env.Root by the caller).
func EnableUser(ctx context.Context, e *sys.Env, bin, home, stateDir string) error {
	p := filepath.Join(home, ".ssh", "config")
	stanza := UserStanza(bin, SupportsKnownHostsCommand(ctx, e), stateDir)
	stanza = "Include ~/.ssh/tsid/hosts.conf\n" + stanza
	if e.DryRun {
		e.Logf("[dry-run] configure %s", p)
		return nil
	}
	return sshd.UpdateFile(e.P(home), "config", stanza)
}
