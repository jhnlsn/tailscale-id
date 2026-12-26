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
		{name: "agent", summary: "Run the agent (started by the service manager)", run: cmdAgent},
		{name: "present", summary: "Manage incoming SSH keys for another Tailscale device (add, list, remove)", run: cmdPresent},
		{name: "rotate", summary: "Replace the dedicated SSH key pair", run: cmdRotate},
		{name: "status", summary: "Show local login, heartbeat, peers and receipts", run: cmdStatus},
		{name: "list", summary: "List incoming grants and trusted host keys", run: cmdList},
		{name: "why", summary: "Explain why a key or user has access: why <SHA256:fingerprint|user>", run: cmdWhy},
		{name: "doctor", summary: "Check the installation", run: cmdDoctor},
		{name: "authorized-keys", summary: "Preview authorized_keys entries for the login", run: cmdAuthorizedKeys},
		{name: "known-hosts", summary: "Print known_hosts lines for a host (called by ssh)", run: cmdKnownHosts},
		{name: "install", summary: "Install one peer for the invoking account", run: cmdInstall},
		{name: "uninstall", summary: "Remove the user service, managed SSH entries and local state", run: cmdUninstall},
		{name: "upgrade", summary: "Upgrade within this major version or choose an explicit --version", run: cmdUpgrade},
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
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(argv []string) int {
	if len(argv) == 0 {
		usage(os.Stderr)
		return 2
	}
	name, args := argv[0], argv[1:]
	switch name {
	case "-h", "--help", "help":
		usage(os.Stdout)
		return 0
	case "-v", "--version":
		name = "version"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, c := range commands {
		if c.name == name {
			if err := c.run(ctx, args); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return 0
				}
				var ee exitError
				if errors.As(err, &ee) {
					return int(ee)
				}
				fmt.Fprintf(os.Stderr, "tsid %s: %v\n", name, err)
				return 1
			}
			return 0
		}
	}
	fmt.Fprintf(os.Stderr, "tsid: unknown command %q\n\n", name)
	usage(os.Stderr)
	return 2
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

// All commands use the invoking user's configuration. An explicit path
// is useful for supervised agents and isolated tests.
func resolveConfig(explicit string) (*config.Config, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", err
	}
	path := explicit
	if path == "" {
		path = config.UserConfigPath(home)
	}
	c, err := config.Load(path, config.Peer, home)
	return c, path, err
}
