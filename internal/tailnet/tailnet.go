// Package tailnet is tsid's view of the local tailscaled. Everything tsid
// knows about who is on the tailnet and what they may do comes through the
// Client interface, which has a LocalAPI implementation and a fake for tests.
package tailnet

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ErrNotFound is returned by WhoIs when the address does not belong to any
// node in the current netmap.
var ErrNotFound = errors.New("tailnet: peer not found")

// Node is a tailnet node as seen by the local tailscaled.
type Node struct {
	UserID    int64        `json:"user_id,omitempty"`
	Shared    bool         `json:"shared,omitempty"`
	StableID  string       `json:"stable_id"`
	NodeKey   string       `json:"node_key,omitempty"`
	ShortName string       `json:"short_name,omitempty"` // MagicDNS base name
	DNSName   string       `json:"dns_name,omitempty"`   // FQDN without trailing dot
	IPs       []netip.Addr `json:"ips"`
	Tags      []string     `json:"tags,omitempty"`
	UserLogin string       `json:"user_login,omitempty"`
	Online    bool         `json:"online"`
	Expired   bool         `json:"expired"`
	KeyExpiry time.Time    `json:"key_expiry,omitzero"`
}

// SameOwner relies only on identities reported by local tailscaled. Tagged
// nodes can share a synthetic user ID and never qualify for personal trust.
func (n Node) SameOwner(p Node) bool {
	return n.StableID != "" && p.StableID != "" && n.StableID != p.StableID &&
		n.UserID > 0 && n.UserID == p.UserID && !n.Expired && !p.Expired &&
		!n.Shared && !p.Shared && len(n.Tags) == 0 && len(p.Tags) == 0
}

// Names returns every name and address the node can be reached by: short
// name, FQDN and tailnet IPs, without duplicates.
func (n Node) Names() []string {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(n.ShortName)
	add(n.DNSName)
	for _, ip := range n.IPs {
		add(ip.String())
	}
	return out
}

// HasAnyTag reports whether the node carries at least one of tags.
func (n Node) HasAnyTag(tags []string) bool {
	for _, t := range tags {
		if slices.Contains(n.Tags, t) {
			return true
		}
	}
	return false
}

// PreferredIP returns the address to dial: IPv4 if there is one.
func (n Node) PreferredIP() (netip.Addr, bool) {
	for _, ip := range n.IPs {
		if ip.Is4() {
			return ip, true
		}
	}
	if len(n.IPs) > 0 {
		return n.IPs[0], true
	}
	return netip.Addr{}, false
}

// Fingerprint is a compact summary of the parts of a peer that should trigger
// a new exchange when they change.
func (n Node) Fingerprint() string {
	var b strings.Builder
	b.WriteString(n.StableID)
	b.WriteByte('|')
	b.WriteString(n.NodeKey)
	b.WriteByte('|')
	for _, ip := range n.IPs {
		b.WriteString(ip.String())
		b.WriteByte(',')
	}
	if n.Online {
		b.WriteString("|on")
	}
	return b.String()
}

// Status is a snapshot of the local node and its peers.
type Status struct {
	BackendState   string `json:"backend_state"`
	Self           Node   `json:"self"`
	Peers          []Node `json:"peers"`
	MagicDNSSuffix string `json:"magic_dns_suffix,omitempty"`
	// Userspace is true when tailscaled has no network interface
	// (--tun=userspace-networking) and delivers inbound connections from
	// loopback.
	Userspace bool `json:"userspace,omitempty"`
}

// Running reports whether tailscaled is connected and usable.
func (s *Status) Running() bool { return s.BackendState == "Running" }

// PeerByIP finds the peer that owns ip.
func (s *Status) PeerByIP(ip netip.Addr) (Node, bool) {
	for _, p := range s.Peers {
		if slices.Contains(p.IPs, ip) {
			return p, true
		}
	}
	return Node{}, false
}

// PeerByID finds the peer with the given stable node ID.
func (s *Status) PeerByID(id string) (Node, bool) {
	for _, p := range s.Peers {
		if p.StableID == id {
			return p, true
		}
	}
	return Node{}, false
}

// WhoIs describes the node behind an address, and the values of the
// requested peer capability that node holds toward the local node.
type WhoIs struct {
	Node Node
	// Caps holds the raw JSON values of the tsid capability, one per
	// matching grant. Empty means the node has no tsid capability.
	Caps []json.RawMessage
}

// Client is the subset of the LocalAPI tsid uses.
type Client interface {
	// Status returns the local node and all peers.
	Status(ctx context.Context) (*Status, error)
	// WhoIs identifies the node owning addr (an IP or IP:port) and returns
	// the values of capability cap that the node has toward us.
	WhoIs(ctx context.Context, addr string, cap string) (*WhoIs, error)
	// Watch delivers a value on the returned channel whenever the netmap
	// may have changed. The channel is closed when ctx ends or the watch
	// fails; callers re-establish it.
	Watch(ctx context.Context) (<-chan struct{}, error)
	// Info returns extra facts used by `tsid doctor`. Fields that cannot be
	// determined are left zero.
	Info(ctx context.Context) (Info, error)
}

// Info is diagnostic information about the local tailscaled.
type Info struct {
	Version          string
	TailscaleSSH     *bool // nil when prefs are not readable
	TailnetLock      *bool // nil when unknown
	ControlReachable bool
}
