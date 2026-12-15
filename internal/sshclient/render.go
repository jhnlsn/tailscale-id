// Package sshclient renders known_hosts output for ssh's KnownHostsCommand
// and manages the ssh client configuration drop-in.
package sshclient

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"github.com/jhnlsn/tailscale-id/internal/store"
)

// NormalizeHost turns the %H token ssh passes ("host", "[host]:port",
// "host.") into a bare lower-case name or address.
func NormalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i > 0 {
			h = h[1:i]
		}
	}
	h = strings.TrimSuffix(h, ".")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(h)
}

// KnownHosts writes known_hosts lines for every host entry that answers to
// host. With host == "" it writes every entry (used for the managed
// known_hosts file). It returns the number of lines written.
//
// When host is given, each line's host pattern is the query itself, so a
// "[host]:port" query (ssh's form for non-22 ports) gets a "[host]:port"
// pattern that ssh will match.
func KnownHosts(w io.Writer, sources []*store.Hosts, host string) int {
	queryPattern := patternFor(host)
	host = NormalizeHost(host)
	n := 0
	seen := map[string]bool{}
	for _, src := range sources {
		if src == nil {
			continue
		}
		for _, e := range src.SortedHosts() {
			names := lowerAll(e.Names)
			if host != "" && !slices.Contains(names, host) {
				continue
			}
			pattern := strings.Join(names, ",")
			if host != "" {
				pattern = queryPattern
			}
			if pattern == "" {
				continue
			}
			for _, k := range e.HostKeys {
				line := pattern + " " + k.String()
				if seen[line] {
					continue
				}
				seen[line] = true
				fmt.Fprintln(w, line)
				n++
			}
		}
	}
	return n
}

func lowerAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = NormalizeHost(s)
		if s != "" && validName(s) {
			out = append(out, s)
		}
	}
	return out
}

// validName keeps names that are safe in a known_hosts pattern list.
func validName(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == ':', r == '_':
		default:
			return false
		}
	}
	return true
}

// patternFor turns ssh's %H token into a known_hosts host pattern:
// "[host]:port" is kept with the port (lower-cased host), anything else is
// normalised. Unsafe input yields "".
func patternFor(h string) string {
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "[") {
		i := strings.Index(h, "]:")
		if i < 0 {
			return ""
		}
		host, port := NormalizeHost(h[1:i]), h[i+2:]
		if host == "" || !validName(host) || port == "" || strings.Trim(port, "0123456789") != "" {
			return ""
		}
		if port == "22" {
			return host
		}
		return "[" + host + "]:" + port
	}
	n := NormalizeHost(h)
	if !validName(n) {
		return ""
	}
	return n
}

// IdentityHosts limits the dedicated key to verified server names and IPs.
// Only literal patterns from our local network map may enter ssh_config.
func IdentityHosts(w io.Writer, h *store.Hosts) {
	fmt.Fprintln(w, "# Managed by tsid.")
	for _, e := range h.SortedHosts() {
		names := lowerAll(e.Names)
		if len(names) == 0 || len(e.HostKeys) == 0 {
			continue
		}
		fmt.Fprintf(w, "Host %s\n  IdentityFile ~/.ssh/tsid/id_ed25519\n  IdentitiesOnly yes\n", strings.Join(names, " "))
	}
}
