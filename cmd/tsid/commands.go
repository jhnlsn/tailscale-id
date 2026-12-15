package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/agent"
	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/doctor"
	"github.com/jhnlsn/tailscale-id/internal/identity"
	"github.com/jhnlsn/tailscale-id/internal/install"
	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/sshclient"
	"github.com/jhnlsn/tailscale-id/internal/sshd"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/sys"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
	"github.com/jhnlsn/tailscale-id/internal/version"
)

func cmdAgent(ctx context.Context, args []string) error {
	fs := newFlags("agent", "[--config path] [--debug]")
	cfgPath := fs.String("config", "", "config file (default: installed peer configuration)")
	debug := fs.Bool("debug", false, "debug logging")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, path, err := resolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("peer configuration missing: %w; run sudo tsid install", err)
	}
	if cfg.Role == config.Peer {
		u, err := user.Current()
		if err != nil || os.Geteuid() == 0 || u.Username != cfg.LocalUser {
			return fmt.Errorf("run the agent as %s", cfg.LocalUser)
		}
		// Service managers need not set HOME (notably rc.d and launchd).
		if path == config.SystemConfigPath {
			if err := os.Setenv("HOME", u.HomeDir); err != nil {
				return err
			}
		}
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	log.Info("starting", "version", version.String(), "config", path)
	return agent.New(cfg, tailnet.NewLocal(cfg.Socket), log).Run(ctx)
}

func cmdAuthorizedKeys(ctx context.Context, args []string) error {
	fs := newFlags("authorized-keys", "[--config path] <user>")
	cfgPath := fs.String("config", config.SystemConfigPath, "config file")
	stateDir := fs.String("state-dir", "", "override the state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return exitError(2)
	}
	user := fs.Arg(0)
	if !policy.ValidUser(user) {
		return nil // sshd passes whatever was typed; unknown names get nothing
	}
	if err := dropRoot(); err != nil {
		fmt.Fprintf(os.Stderr, "tsid: %v; authorizing no keys\n", err)
		return nil
	}
	// This check must be independent of the user-writable grant cache.
	if _, err := os.Stat(*cfgPath); err != nil {
		return nil
	}
	cfg, err := config.Load(*cfgPath, config.Peer, "")
	if err != nil || cfg.Role == config.RoleClient || (cfg.LocalUser != "" && cfg.LocalUser != user) {
		return nil
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	g, err := store.LoadGrants(filepath.Join(cfg.StateDir, store.GrantsFile))
	if err != nil {
		fmt.Fprintf(os.Stderr, "tsid: %v; authorizing no keys\n", err)
		return nil
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	if _, err := sshd.AuthorizedKeys(w, g, user, time.Now(), cfg.HeartbeatMaxAge.Duration, cfg.ExtraSourceAddrs...); err != nil {
		fmt.Fprintf(os.Stderr, "tsid: %v\n", err)
	}
	return nil
}

// A peer's host cache is trusted only by the account that maintains it.
func clientStateDirs(cfgPath string) ([]string, time.Duration) {
	cfg, _, err := resolveConfig(cfgPath)
	if err != nil {
		return nil, 0
	}
	if cfg.Role == config.Peer {
		u, err := user.Current()
		if err != nil || u.Username != cfg.LocalUser {
			return nil, 0
		}
	}
	return []string{cfg.StateDir}, cfg.GrantTTL.Duration
}

func cmdKnownHosts(ctx context.Context, args []string) error {
	fs := newFlags("known-hosts", "<host>")
	cfgPath := fs.String("config", "", "client config file")
	var dirs stringList
	fs.Var(&dirs, "state-dir", "read this state directory instead of the defaults (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return exitError(2)
	}
	stateDirs, maxAge := clientStateDirs(*cfgPath)
	if len(dirs) > 0 {
		stateDirs = dirs
	}
	var sources []*store.Hosts
	for _, d := range stateDirs {
		h, err := store.LoadHosts(filepath.Join(d, store.HostsFile))
		if err != nil {
			continue
		}
		// Host keys from an agent that stopped long ago may be outdated;
		// let ssh fall back to its own known_hosts instead.
		if !store.Fresh(h.Heartbeat, time.Now(), maxAge) {
			continue
		}
		sources = append(sources, h)
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	sshclient.KnownHosts(w, sources, fs.Arg(0))
	return nil
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func cmdStatus(ctx context.Context, args []string) error {
	fs := newFlags("status", "[--json]")
	cfgPath := fs.String("config", "", "config file")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, path, err := resolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	var grants *store.Grants
	if cfg.Role != config.RoleClient {
		grants, _ = store.LoadGrants(filepath.Join(cfg.StateDir, store.GrantsFile))
	}
	hosts, err := store.LoadHosts(filepath.Join(cfg.StateDir, store.HostsFile))
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"version": version.Version, "local_user": cfg.LocalUser, "policy_only": cfg.PolicyOnly, "config": path, "shadow": cfg.Shadow,
			"state_dir": cfg.StateDir, "grants": grants, "hosts": hosts,
		})
	}
	now := time.Now()
	fmt.Printf("%s\nlogin:      %s%s\nconfig:     %s\nstate:      %s\ncapability: %s\ntargets:    %s\n",
		version.String(), orDash(cfg.LocalUser), map[bool]string{true: " (shadow mode)"}[cfg.Shadow], path, cfg.StateDir,
		cfg.Capability, strings.Join(cfg.Targets, ", "))
	if st, err := tailnet.NewLocal(cfg.Socket).Status(ctx); err == nil {
		fmt.Printf("tailscale:  %s as %s\n", st.BackendState, st.Self.ShortName)
	} else {
		fmt.Printf("tailscale:  unreachable (%v)\n", err)
	}
	if grants != nil {
		fmt.Printf("\ngrant heartbeat:  %s%s\ngrants held:      %d account grant(s)\n", ago(grants.Heartbeat, now),
			staleNote(grants.Heartbeat, now, cfg.HeartbeatMaxAge.Duration), len(grants.Nodes))
	}
	fmt.Printf("\nhost heartbeat:   %s\nhost keys held:   %d peer(s)\n", ago(hosts.Heartbeat, now), len(hosts.Hosts))
	if len(hosts.Agents) > 0 {
		fmt.Println("\nDiscovered agents (cached):")
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  PEER\tVERSION\tSTATUS\tLAST SEEN\tLAST EXCHANGE")
		ids := make([]string, 0, len(hosts.Agents))
		for id := range hosts.Agents {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return hosts.Agents[ids[i]].Name < hosts.Agents[ids[j]].Name })
		for _, id := range ids {
			a := hosts.Agents[id]
			var last time.Time
			if r := hosts.Receipts[id]; r != nil {
				if r.Error == "" {
					last = r.Time
				} else if r.LastSuccess != nil {
					last = r.LastSuccess.Time
				}
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", a.Name, a.Version, a.Status, ago(a.LastSeen, now), ago(last, now))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if len(hosts.Receipts) == 0 {
		fmt.Println("\nNo exchanges yet. Looking for online peers matching", strings.Join(cfg.Targets, ", "))
		return nil
	}
	fmt.Println("\nReceipts (last exchange with each peer):")
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  PEER\tWHEN\tUSERS\tKEYS\tNOTES")
	for _, r := range sortedReceipts(hosts) {
		notes := r.Error
		if prev := r.LastSuccess; prev != nil {
			notes += fmt.Sprintf("; last success %s (users %s, %d keys)", ago(prev.Time, now), strings.Join(prev.AcceptedUsers, ","), len(prev.AcceptedKeys))
		}
		for _, rej := range r.Rejected {
			if notes != "" {
				notes += "; "
			}
			notes += rej.Reason
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t%s\n", r.PeerName, ago(r.Time, now), strings.Join(r.AcceptedUsers, ","), len(r.AcceptedKeys), notes)
	}
	return tw.Flush()
}

func sortedReceipts(h *store.Hosts) []*store.Receipt {
	var out []*store.Receipt
	for _, r := range h.Receipts {
		out = append(out, r)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].PeerName < out[j-1].PeerName; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func cmdList(ctx context.Context, args []string) error {
	fs := newFlags("list", "[--json]")
	cfgPath := fs.String("config", "", "config file")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := resolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	now := time.Now()
	var grants *store.Grants
	if cfg.Role != config.RoleClient {
		if grants, err = store.LoadGrants(filepath.Join(cfg.StateDir, store.GrantsFile)); err != nil {
			return err
		}
	}
	hosts, err := store.LoadHosts(filepath.Join(cfg.StateDir, store.HostsFile))
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"grants": grants, "hosts": hosts})
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if grants != nil {
		fmt.Fprintln(tw, "GRANTS (who may log in here)")
		fmt.Fprintln(tw, "NODE\tUSER\tOPTIONS\tKEY\tEXPIRES")
		for _, n := range grants.SortedNodes() {
			for _, u := range n.Users.Users() {
				for _, k := range n.Keys {
					opts := strings.Join(n.Users[u], ",")
					if opts == "" {
						opts = "-"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\tin %s\n", n.Name, u, opts, k.Fingerprint(), n.Expires.Sub(now).Round(time.Minute))
				}
			}
		}
		fmt.Fprintln(tw)
	}
	fmt.Fprintln(tw, "HOST KEYS (peers this node trusts)")
	fmt.Fprintln(tw, "PEER\tNAMES\tKEY")
	for _, e := range hosts.SortedHosts() {
		for _, k := range e.HostKeys {
			first := e.StableID
			if len(e.Names) > 0 {
				first = e.Names[0]
			}
			fmt.Fprintf(tw, "%s\t%s\t%s %s\n", first, strings.Join(e.Names, ","), k.Type, k.Fingerprint())
		}
	}
	return tw.Flush()
}

func cmdWhy(ctx context.Context, args []string) error {
	fs := newFlags("why", "<SHA256:fingerprint | user>")
	cfgPath := fs.String("config", "", "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return exitError(2)
	}
	q := fs.Arg(0)
	cfg, _, err := resolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	g, err := store.LoadGrants(filepath.Join(cfg.StateDir, store.GrantsFile))
	if err != nil {
		return err
	}
	now := time.Now()
	found := 0
	for _, n := range g.SortedNodes() {
		for _, k := range n.Keys {
			fp := k.Fingerprint()
			_, userMatch := n.Users[q]
			if fp != q && !userMatch {
				continue
			}
			found++
			fmt.Printf("%s (%s)\n", fp, k.Type)
			fmt.Printf("  from node:   %s (%s), owner %s\n", n.Name, n.StableID, orDash(n.UserLogin))
			fmt.Printf("  from IPs:    %s\n", joinAddrs(n))
			for _, u := range n.Users.Users() {
				if userMatch && u != q {
					continue
				}
				opts := strings.Join(n.Users[u], ",")
				if opts == "" {
					opts = "no options"
				}
				fmt.Printf("  may log in:  %s (%s)\n", u, opts)
			}
			if n.OwnerID != 0 {
				fmt.Println("  because:     both devices have the same Tailscale owner")
			} else {
				fmt.Printf("  because:     the node holds capability %s in the tailnet policy file\n", cfg.Capability)
			}
			fmt.Printf("  first seen:  %s\n  refreshed:   %s by the node's own exchange\n  re-checked:  %s against tailscaled\n  expires:     %s (in %s) unless refreshed\n",
				n.FirstSeen.Local().Format(time.RFC3339), ago(n.Refreshed, now), ago(n.Rechecked, now),
				n.Expires.Local().Format(time.RFC3339), n.Expires.Sub(now).Round(time.Minute))
			for _, p := range n.Problems {
				fmt.Printf("  note:        %s\n", p)
			}
			if !store.Fresh(g.Heartbeat, now, cfg.HeartbeatMaxAge.Duration) {
				fmt.Printf("  WARNING:     state is stale (heartbeat %s); sshd currently gets no keys from tsid\n", ago(g.Heartbeat, now))
			}
			if g.Shadow {
				fmt.Printf("  NOTE:        shadow mode; sshd does not use these grants yet\n")
			}
			fmt.Println()
		}
	}
	if found == 0 {
		fmt.Printf("No tsid grant matches %q. Access, if any, comes from static authorized_keys files.\n", q)
		return exitError(1)
	}
	return nil
}

func cmdDoctor(ctx context.Context, args []string) error {
	fs := newFlags("doctor", "[--json]")
	cfgPath := fs.String("config", "", "config file")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := resolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	return runDoctor(ctx, cfg, *asJSON, os.Stdout)
}

func runDoctor(ctx context.Context, cfg *config.Config, asJSON bool, w io.Writer) error {
	checks := doctor.Run(ctx, doctor.Options{Cfg: cfg, TN: tailnet.NewLocal(cfg.Socket), Env: sys.Real(false, nil), Binary: config.BinaryPath})
	if asJSON {
		return json.NewEncoder(w).Encode(checks)
	}
	if doctor.Print(w, checks) {
		return exitError(1)
	}
	return nil
}

func cmdRotate(_ context.Context, args []string) error {
	fs := newFlags("rotate", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("rotate takes no arguments")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg, _, err := resolveConfig("")
	if err != nil {
		return err
	}
	if cfg.Role == config.Peer {
		u, err := user.Current()
		if err != nil || u.Username != cfg.LocalUser {
			return fmt.Errorf("run rotate as %s", cfg.LocalUser)
		}
	}
	if cfg.Role == config.RoleServer || !slices.Equal(cfg.LoginKeys, []string{identity.PublicPath(home)}) {
		return errors.New("rotation only applies to the managed identity")
	}
	fp, err := identity.Ensure(home, true)
	if err != nil {
		return err
	}
	fmt.Printf("New tsid identity %s\nThe running agent publishes it on the next sync. Check tsid status before closing existing sessions.\n", fp)
	return nil
}

func cmdUserFiles(ctx context.Context, args []string) error {
	if os.Geteuid() == 0 || len(args) != 1 || !slices.Contains([]string{"setup", "remove", "purge"}, args[0]) {
		return errors.New("expected unprivileged user-file helper")
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	return install.HomeFiles(ctx, sys.Real(false, os.Stdout), u.HomeDir, args[0])
}

func installLogin(name string) (*user.User, error) {
	if name == "" {
		name = os.Getenv("SUDO_USER")
	}
	if policy.ValidUser(name) && name != "tsid" && name != "root" {
		if u, err := user.Lookup(name); err == nil && u.Uid != "0" && u.Username == name {
			return u, nil
		}
	}
	return nil, errors.New("run sudo tsid install from your login account or specify --local-user with an existing non-root login")
}

func cmdInstall(ctx context.Context, args []string) error {
	fs := newFlags("install", "[flags]")
	localUser := fs.String("local-user", "", "login for this peer (defaults to the user invoking sudo)")
	policyOnly := fs.Bool("policy", false, "require explicit Tailscale app grants for incoming keys")
	shadow := fs.Bool("shadow", envBool("TSID_SHADOW"), "collect grants without wiring sshd")
	targets := fs.String("targets", os.Getenv("TSID_TARGETS"), "comma-separated autogroup:self and/or explicit server tags")
	capability := fs.String("capability", os.Getenv("TSID_CAPABILITY"), "capability name in the tailnet policy file")
	dryRun := fs.Bool("dry-run", envBool("TSID_DRY_RUN"), "print every action without doing it")
	noWait := fs.Bool("no-wait", false, "don't wait for the agent's first heartbeat")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("install takes only flags")
	}
	e := sys.Real(*dryRun, os.Stdout)
	if !e.IsRoot() {
		return errors.New("run sudo tsid install from your login account")
	}
	u, err := installLogin(*localUser)
	if err != nil {
		return err
	}
	o := install.Options{LocalUser: u.Username, Home: u.HomeDir, PolicyOnly: *policyOnly, Shadow: *shadow, Capability: *capability, Self: install.SelfPath(),
		TN: tailnet.NewLocal(""), WaitHeartbeat: 15 * time.Second}
	if *noWait {
		o.WaitHeartbeat = 0
	}
	if *targets != "" {
		for _, t := range strings.Split(*targets, ",") {
			if t = strings.TrimSpace(t); t != "" {
				o.Targets = append(o.Targets, t)
			}
		}
	}
	started, err := install.Peer(ctx, e, o)
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Println("\nDry run complete; nothing was changed.")
		return nil
	}
	fmt.Println()
	cfg, err := config.Load(config.SystemConfigPath, config.Peer, u.HomeDir)
	if err != nil {
		return err
	}
	if !started || *noWait {
		// The agent may not have run yet, so there is nothing to check.
		fmt.Println("Installed. Run `tsid doctor` once the agent is running.")
		return nil
	}
	// Give the agent a moment to finish its first round of exchanges.
	time.Sleep(2 * time.Second)
	derr := runDoctor(ctx, cfg, false, os.Stdout)
	fmt.Println()
	if cfg.Shadow {
		fmt.Println("Shadow mode: use tsid list to preview grants, then re-run without --shadow.")
	} else {
		fmt.Println("Done. Check tsid status and test a new login before closing existing sessions.")
	}
	return derr
}

func cmdUninstall(ctx context.Context, args []string) error {
	fs := newFlags("uninstall", "[--purge] [--dry-run]")
	purge := fs.Bool("purge", false, "also remove configuration")
	dryRun := fs.Bool("dry-run", false, "print every action without doing it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	e := sys.Real(*dryRun, os.Stdout)
	o := install.UninstallOptions{Purge: *purge}
	if e.IsRoot() {
		login := os.Getenv("SUDO_USER")
		if cfg, err := config.Load(config.SystemConfigPath, config.Peer, ""); err == nil && cfg.LocalUser != "" {
			login = cfg.LocalUser
		}
		if u, err := installLogin(login); err == nil {
			o.LocalUser, o.Home = u.Username, u.HomeDir
		}
	} else {
		if cfg, _, err := resolveConfig(""); err == nil && cfg.Role == config.Peer {
			return errors.New("run sudo tsid uninstall")
		}
		o.Home, _ = os.UserHomeDir()
	}
	if err := install.Uninstall(ctx, e, o); err != nil {
		return err
	}
	fmt.Println("tsid uninstalled. Static authorized_keys files were not touched.")
	if !*dryRun {
		fmt.Printf("The binary remains at %s; remove it with `sudo rm %s` if you no longer need it.\n", config.BinaryPath, config.BinaryPath)
	}
	return nil
}

func cmdUpgrade(ctx context.Context, args []string) error {
	fs := newFlags("upgrade", "[--version vX.Y.Z]")
	ver := fs.String("version", "", "release to install (default: latest)")
	cfgPath := fs.String("config", "", "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := resolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	base := os.Getenv("TSID_BASE_URL")
	url := "https://github.com/jhnlsn/tailscale-id/releases/latest/download/install.sh"
	switch {
	case base != "":
		url = strings.TrimRight(base, "/") + "/install.sh"
	case *ver != "":
		url = "https://github.com/jhnlsn/tailscale-id/releases/download/" + *ver + "/install.sh"
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s: %s", url, res.Status)
	}
	f, err := os.CreateTemp("", "tsid-install-*.sh")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := io.Copy(f, io.LimitReader(res.Body, 1<<20)); err != nil {
		return err
	}
	f.Close()
	argv := []string{f.Name()}
	if cfg.LocalUser != "" {
		argv = append(argv, "--local-user", cfg.LocalUser)
	}
	if cfg.Shadow {
		argv = append(argv, "--shadow")
	}
	cmd := exec.CommandContext(ctx, "sh", argv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	if *ver != "" {
		cmd.Env = append(cmd.Env, "TSID_VERSION="+*ver)
	}
	return cmd.Run()
}

func cmdDebug(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: tsid debug status | whois <addr> [capability] | watch")
	}
	tn := tailnet.NewLocal(os.Getenv("TSID_SOCKET"))
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	switch args[0] {
	case "status":
		st, err := tn.Status(ctx)
		if err != nil {
			return err
		}
		info, _ := tn.Info(ctx)
		return enc.Encode(map[string]any{"status": st, "info": info, "goos": runtime.GOOS, "euid": os.Geteuid()})
	case "whois":
		if len(args) < 2 {
			return errors.New("usage: tsid debug whois <addr> [capability]")
		}
		capName := policy.DefaultCapability
		if len(args) > 2 {
			capName = args[2]
		}
		w, err := tn.WhoIs(ctx, args[1], capName)
		if err != nil {
			return err
		}
		g, problems := policy.Evaluate(w.Caps)
		caps := []string{}
		for _, c := range w.Caps {
			caps = append(caps, string(c))
		}
		return enc.Encode(map[string]any{"node": w.Node, "cap_values": caps, "effective_grant": g, "problems": problems})
	case "watch":
		ch, err := tn.Watch(ctx)
		if err != nil {
			return err
		}
		fmt.Println("watching the IPN bus; Ctrl-C to stop")
		for range ch {
			st, err := tn.Status(ctx)
			if err != nil {
				fmt.Println(time.Now().Format(time.TimeOnly), "change; status error:", err)
				continue
			}
			fmt.Printf("%s change: state=%s peers=%d\n", time.Now().Format(time.TimeOnly), st.BackendState, len(st.Peers))
		}
		return nil
	}
	return fmt.Errorf("unknown debug command %q", args[0])
}

func envBool(name string) bool {
	v := strings.ToLower(os.Getenv(name))
	return v == "1" || v == "true" || v == "yes"
}

func ago(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return now.Sub(t).Round(time.Second).String() + " ago"
}

func staleNote(t, now time.Time, max time.Duration) string {
	if !store.Fresh(t, now, max) {
		return " (STALE: authorized-keys is failing closed)"
	}
	return ""
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func joinAddrs(n *store.NodeGrant) string {
	var s []string
	for _, ip := range n.IPs {
		s = append(s, ip.String())
	}
	return strings.Join(s, ", ")
}
