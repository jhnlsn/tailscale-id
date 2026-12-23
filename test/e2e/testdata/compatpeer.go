// This file is compiled inside a released source tree, never into tsid.
// The real CLI deliberately resolves the OS login's home even with HOME
// overridden. Use the release's agent library with an isolated home and
// independent ports for the two userspace tailscaled instances instead.
package main

import (
	"context"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/agent"
	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/identity"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

func main() {
	home := os.Getenv("HOME")
	dir, err := os.Stat(home)
	cwd, cwdErr := os.Stat(".")
	if err != nil || cwdErr != nil || !os.SameFile(dir, cwd) {
		log.Fatal("expected an isolated test home")
	}
	cfg := config.Default("", home)
	// In v0.1 a server with targets also publishes its own keys.
	if cfg.Role == config.RoleClient {
		cfg.Role = config.RoleServer
	}
	cfg.LocalUser = os.Args[1]
	cfg.Port, err = strconv.Atoi(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	remotePort, err := strconv.Atoi(os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	cfg.SOCKS5 = os.Args[4]
	cfg.StateDir = filepath.Join(home, "state")
	cfg.HostKeys = []string{filepath.Join(home, "host_key.pub")}
	cfg.ExtraSourceAddrs = []string{"127.0.0.1", "::1"}
	cfg.Socket = filepath.Join(home, "ts.sock")
	data, err := cfg.Encode()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("config.toml", data, 0600); err != nil {
		log.Fatal(err)
	}
	if _, err := identity.Ensure(home, false); err != nil {
		log.Fatal(err)
	}
	a := agent.New(cfg, tailnet.NewLocal(cfg.Socket), slog.Default())
	a.Client.Port = remotePort
	a.SyncTick = time.Second
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()
	if err := a.Run(ctx); err != nil {
		log.Fatal(err)
	}
}
