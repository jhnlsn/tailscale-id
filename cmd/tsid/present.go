package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

const presentUsage = `add --from <device> [--dry-run] [--fingerprint SHA256:...] <file.pub | - | --key 'ssh-...' | --github USER>
       tsid present list
       tsid present remove [--from <device>] SHA256:...

Import public keys for incoming SSH from one of your Tailscale devices.
The running agent refreshes the local login and publishes to its targets.
GitHub imports are snapshots. Review fingerprints with --dry-run first.`

func cmdPresent(ctx context.Context, args []string) error {
	fs := newFlags("present", presentUsage)
	cfgPath := fs.String("config", "", "config file")
	if len(args) == 0 {
		fs.Usage()
		return exitError(2)
	}
	var from, github, key, fingerprint string
	var dryRun bool
	action := args[0]
	switch action {
	case "add":
		fs.StringVar(&github, "github", "", "import public SSH keys from a GitHub username")
		fs.StringVar(&key, "key", "", "one OpenSSH public key")
		fs.StringVar(&fingerprint, "fingerprint", "", "import only this SHA256 fingerprint")
		fs.BoolVar(&dryRun, "dry-run", false, "show selected keys without saving")
		fs.StringVar(&from, "from", "", "source device name, tailnet IP or stable ID (required)")
	case "remove":
		fs.StringVar(&from, "from", "", "limit removal to the device name or ID shown by tsid present list")
	case "list":
	case "-h", "--help":
		fs.Usage()
		return nil
	default:
		fs.Usage()
		return exitError(2)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cfg, _, err := resolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.Role != config.Peer {
		return errors.New("present requires a peer installation")
	}
	switch action {
	case "list":
		if fs.NArg() != 0 {
			return errors.New("list takes no arguments")
		}
		keys, err := store.LoadPresented(cfg.StateDir)
		if err != nil {
			return err
		}
		return printPresented(os.Stdout, keys)
	case "remove":
		if fs.NArg() != 1 {
			return errors.New("provide the full SHA256 fingerprint from tsid present list")
		}
		if err := removePresented(cfg.StateDir, from, fs.Arg(0)); err != nil {
			return err
		}
		fmt.Println("Removed. The running agent will withdraw the key on its next sync. Unreachable peers may retain it until expiry.")
		return nil
	}

	inputs := fs.NArg()
	if github != "" {
		inputs++
	}
	if key != "" {
		inputs++
	}
	if from == "" || inputs != 1 {
		return errors.New("add requires --from <device> and exactly one of --github USER, --key 'ssh-...', a public key file, or - for stdin")
	}
	st, err := tailnet.NewLocal(cfg.Socket).Status(ctx)
	if err != nil {
		return err
	}
	device, err := sourceDevice(st, from)
	if err != nil {
		return err
	}
	lines, err := publicKeyLines(ctx, github, key, fs.Arg(0))
	if err != nil {
		return err
	}
	keys, err := selectPresented(device, lines, fingerprint)
	if err != nil {
		return err
	}
	if !dryRun {
		if err := addPresented(cfg.StateDir, keys); err != nil {
			return err
		}
		fmt.Println("Saved. Check tsid status after the next agent sync.")
		switch {
		case cfg.RequireProof:
			fmt.Println("This machine rejects incoming presented keys because require_proof is enabled.")
		case st.Userspace:
			fmt.Println("This machine cannot accept presented keys in userspace networking mode.")
		case cfg.Shadow:
			fmt.Println("This machine is in shadow mode and will only preview incoming grants.")
		}
	}
	return printPresented(os.Stdout, keys)
}

func publicKeyLines(ctx context.Context, github, key, path string) ([]string, error) {
	if github != "" {
		client := &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		return githubKeys(ctx, client, github)
	}
	if key != "" {
		return []string{key}, nil
	}
	input := os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		input = f
	}
	data, err := readPublicInput(input)
	if err != nil {
		return nil, err
	}
	return strings.Split(string(data), "\n"), nil
}

func sourceDevice(st *tailnet.Status, name string) (tailnet.Node, error) {
	var found tailnet.Node
	if !st.Running() {
		return found, errors.New("tailscale is not running")
	}
	for _, peer := range st.Peers {
		if peer.StableID != name && !slices.ContainsFunc(peer.Names(), func(n string) bool { return strings.EqualFold(n, name) }) {
			continue
		}
		if found.StableID != "" {
			return found, fmt.Errorf("ambiguous device %q, use its stable ID", name)
		}
		found = peer
	}
	if !st.Self.SameOwner(found) || len(found.IPs) == 0 {
		return found, fmt.Errorf("%q must be a visible, unexpired, unshared and untagged device with the same Tailscale owner", name)
	}
	return found, nil
}

func selectPresented(device tailnet.Node, lines []string, fingerprint string) ([]store.PresentedKey, error) {
	var keys []store.PresentedKey
	seen := map[string]bool{}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := sshkeys.Parse(line, "")
		if err != nil {
			return nil, fmt.Errorf("public key on line %d: %w", i+1, err)
		}
		if seen[k.String()] || fingerprint != "" && k.Fingerprint() != fingerprint {
			continue
		}
		seen[k.String()] = true
		keys = append(keys, store.PresentedKey{SourceID: device.StableID, Name: device.ShortName, Key: k})
	}
	if len(keys) == 0 {
		return nil, errors.New("no matching public keys")
	}
	return keys, nil
}

func addPresented(dir string, keys []store.PresentedKey) error {
	return store.UpdatePresented(dir, func(current []store.PresentedKey) ([]store.PresentedKey, error) {
		for _, k := range keys {
			if !slices.ContainsFunc(current, func(p store.PresentedKey) bool {
				return p.SourceID == k.SourceID && p.Key.String() == k.Key.String()
			}) {
				current = append(current, k)
			}
		}
		return current, nil
	})
}

func removePresented(dir, from, fp string) error {
	return store.UpdatePresented(dir, func(current []store.PresentedKey) ([]store.PresentedKey, error) {
		// Two saved devices can have the same name after a replacement.
		// Removal must work offline, using only the names and IDs in the list.
		var id string
		if from != "" {
			for _, p := range current {
				if p.Key.Fingerprint() != fp || (p.SourceID != from && !strings.EqualFold(p.Name, from)) {
					continue
				}
				if id != "" && id != p.SourceID {
					return nil, fmt.Errorf("ambiguous device %q, use its stable ID", from)
				}
				id = p.SourceID
			}
		}
		next := slices.DeleteFunc(current, func(p store.PresentedKey) bool {
			return p.Key.Fingerprint() == fp && (from == "" || p.SourceID == id)
		})
		if len(next) == len(current) {
			return nil, errors.New("no matching presented key")
		}
		return next, nil
	})
}

func printPresented(w io.Writer, keys []store.PresentedKey) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FROM\tDEVICE ID\tKEY\tFINGERPRINT\tCOMMENT")
	for _, p := range keys {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.SourceID, p.Key.Type, p.Key.Fingerprint(), p.Key.Comment)
	}
	return tw.Flush()
}

func readPublicInput(r io.Reader) ([]byte, error) {
	const limit = 256 << 10
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if len(b) > limit {
		return nil, errors.New("public key input exceeds 256 KiB")
	}
	return b, err
}

var githubUser = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}$`)

func githubKeys(ctx context.Context, client *http.Client, username string) ([]string, error) {
	if !githubUser.MatchString(username) {
		return nil, errors.New("invalid GitHub username")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/users/"+username+"/keys?per_page=100", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub public keys: %s", resp.Status)
	}
	if strings.Contains(resp.Header.Get("Link"), `rel="next"`) {
		return nil, errors.New("too many GitHub keys, import a specific public key file instead")
	}
	data, err := readPublicInput(resp.Body)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	var lines []string
	for _, row := range rows {
		if row.Key == "" {
			return nil, errors.New("missing GitHub public key")
		}
		lines = append(lines, row.Key)
	}
	return lines, nil
}
