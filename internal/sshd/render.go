// Package sshd maintains the login's managed authorized_keys entries.
package sshd

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/store"
)

// AuthorizedKeys writes one authorized_keys line per key granted to user.
// It returns the number of lines written. If the state's heartbeat is older
// than maxAge it writes nothing and returns an error describing why, so
// sshd falls back to static keys only (fail closed). A grant whose node was
// last verified longer than maxAge ago is left out for the same reason.
//
// extraSources apply only to the publishing node's own keys.
func AuthorizedKeys(w io.Writer, g *store.Grants, user string, now time.Time, maxAge time.Duration, extraSources ...string) (int, error) {
	return render(w, g, user, now, maxAge, false, extraSources...)
}

func render(w io.Writer, g *store.Grants, user string, now time.Time, maxAge time.Duration, expire bool, extraSources ...string) (int, error) {
	if !store.Fresh(g.Heartbeat, now, maxAge) {
		return 0, fmt.Errorf("tsid state is stale (heartbeat %s); refusing to authorize any key", describeAge(g.Heartbeat, now))
	}
	n := 0
	for _, ng := range g.SortedNodes() {
		_, ok := ng.Users[user]
		if !ok || ng.Account == "" || ng.Account != user || len(ng.IPs) == 0 {
			continue
		}
		if !ng.Expires.IsZero() && now.After(ng.Expires) {
			continue
		}
		// A heartbeat only shows that the agent is alive. Count from the last
		// time this node was verified, so a grant that can't be checked lapses.
		until := g.Heartbeat
		if ng.Rechecked.Before(until) {
			until = ng.Rechecked
		}
		until = until.Add(maxAge)
		if !ng.Expires.IsZero() && ng.Expires.Before(until) {
			until = ng.Expires
		}
		if !until.After(now) {
			continue
		}
		var expiry string
		if expire {
			// Older OpenSSH releases only understand system-local timestamps.
			expiry = fmt.Sprintf(",expiry-time=\"%s\"", until.In(systemZone()).Format("20060102150405"))
		}
		for login := range ng.Logins() {
			if len(login.IPs) == 0 {
				continue
			}
			extra, comment := extraSources, Comment(ng)
			if login.SourceID != ng.StableID {
				// Loopback and other configured exceptions cannot identify
				// the specific device selected by the presenter.
				extra = nil
				comment += ":for:" + sanitize(login.Name) + ":" + sanitize(login.SourceID)
			}
			fmt.Fprintf(w, "%s%s %s %s\n", Options(login.IPs, login.Options, extra...), expiry, login.Key.String(), comment)
			n++
		}
	}
	return n, nil
}

// Options builds the authorized_keys option string: from= limited to the
// node's tailnet IPs (plus extraSources), followed by the granted options.
func Options(ips []netip.Addr, opts []string, extraSources ...string) string {
	var addrs []string
	for _, ip := range ips {
		addrs = append(addrs, ip.String())
	}
	addrs = append(addrs, extraSources...)
	parts := []string{`from="` + strings.Join(addrs, ",") + `"`}
	parts = append(parts, opts...)
	return strings.Join(parts, ",")
}

// Comment is the trailing comment identifying the node a key came from.
func Comment(ng *store.NodeGrant) string {
	name := ng.Name
	if name == "" {
		name = "unknown"
	}
	return "tsid:" + sanitize(name) + ":" + sanitize(ng.StableID)
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
			return r
		}
		return '_'
	}, s)
}

func describeAge(hb, now time.Time) string {
	if hb.IsZero() {
		return "missing"
	}
	return now.Sub(hb).Round(time.Second).String() + " old"
}
