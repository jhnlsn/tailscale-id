// Command tsid distributes SSH keys between nodes on a tailnet so plain
// OpenSSH works without Tailscale SSH or a central key server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/version"
)

type command struct {
	name    string
	summary string
	run     func(ctx context.Context, args []string) error
	hidden  bool
}

var commands []command

func init() {
	commands = []command{
		{name: "user-files", hidden: true, run: cmdUserFiles},
		{name: "agent", summary: "Run the agent (started by the service manager)", run: cmdAgent},
		{name: "rotate", summary: "Replace the dedicated SSH key pair", run: cmdRotate},
		{name: "status", summary: "Show local login, heartbeat, peers and receipts", run: cmdStatus},
		{name: "list", summary: "List incoming grants and trusted host keys", run: cmdList},
		{name: "why", summary: "Explain why a key or user has access: why <SHA256:fingerprint|user>", run: cmdWhy},
		{name: "doctor", summary: "Check the installation", run: cmdDoctor},
		{name: "authorized-keys", summary: "Print authorized_keys lines for a user (called by sshd)", run: cmdAuthorizedKeys},
		{name: "known-hosts", summary: "Print known_hosts lines for a host (called by ssh)", run: cmdKnownHosts},
		{name: "install", summary: "Install one peer for the invoking account", run: cmdInstall},
		{name: "uninstall", summary: "Remove tsid's services, configuration drop-ins and state", run: cmdUninstall},
		{name: "upgrade", summary: "Re-run the installer for the latest (or --version) release", run: cmdUpgrade},
		{name: "version", summary: "Print the version", run: func(context.Context, []string) error { fmt.Println(version.String()); return nil }},
		{name: "debug", summary: "Low-level LocalAPI probes: debug status|whois <addr>|watch", run: cmdDebug, hidden: true},
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "tsid distributes SSH keys across a tailnet, using same-owner trust or explicit policy grants.\n\nUsage: tsid <command> [flags]\n\nCommands:\n")
	for _, c := range commands {
		if !c.hidden {
			fmt.Fprintf(w, "  %-16s %s\n", c.name, c.summary)
		}
	}
	fmt.Fprintf(w, "\nRun `tsid <command> -h` for a command's flags. Docs: https://github.com/jhnlsn/tailscale-id\n")
}

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	name, args := os.Args[1], os.Args[2:]
	switch name {
	case "-h", "--help", "help":
		usage(os.Stdout)
		return
	case "-v", "--version":
		name = "version"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, c := range commands {
		if c.name == name {
			if err := c.run(ctx, args); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					os.Exit(0)
				}
				var ee exitError
				if errors.As(err, &ee) {
					os.Exit(int(ee))
				}
				fmt.Fprintf(os.Stderr, "tsid %s: %v\n", name, err)
				os.Exit(1)
			}
			return
		}
	}
	fmt.Fprintf(os.Stderr, "tsid: unknown command %q\n\n", name)
	usage(os.Stderr)
	os.Exit(2)
}

// exitError ends the process with a status but no message.
type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func newFlags(name, usageLine string) *flag.FlagSet {
	fs := flag.NewFlagSet("tsid "+name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: tsid %s %s\n", name, usageLine)
		fs.PrintDefaults()
	}
	return fs
}

// Prefer the installed peer over any leftover v0.1 user configuration.
func resolveConfig(explicit string) (*config.Config, string, error) {
	home, _ := os.UserHomeDir()
	if explicit != "" {
		c, err := config.Load(explicit, config.Peer, home)
		return c, explicit, err
	}
	userPath := config.UserConfigPath(home)
	_, userErr := os.Stat(userPath)
	_, sysErr := os.Stat(config.SystemConfigPath)
	if sysErr == nil {
		c, err := config.Load(config.SystemConfigPath, config.Peer, home)
		if err != nil || c.Role == config.Peer || os.Geteuid() == 0 || userErr != nil {
			return c, config.SystemConfigPath, err
		}
	}
	c, err := config.Load(userPath, config.RoleClient, home)
	return c, userPath, err
}
