package exchange

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"tailscale.com/net/tsaddr"

	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

// Recheck the original device bindings without reusing cached addresses.
func presentations(keys []store.PresentedKey) []sshkeys.DeviceKey {
	var out []sshkeys.DeviceKey
	for _, k := range keys {
		out = append(out, sshkeys.DeviceKey{SourceID: k.SourceID, Key: k.Key.String()})
	}
	return out
}

// Resolve every source independently of the presenter. Never trust a peer
// to supply an address, a name, or SSH options for another device.
func (s *Server) resolvePresented(ctx context.Context, st *tailnet.Status, publisher tailnet.Node, account string, opts []string, keys []sshkeys.DeviceKey) ([]store.PresentedKey, []Rejection) {
	var accepted []store.PresentedKey
	var rejected []Rejection
	seen := make(map[sshkeys.DeviceKey]bool)
	// Several keys from one import share a single source lookup.
	type lookup struct {
		source store.PresentedKey
		err    error
	}
	sources := make(map[string]lookup)
	for _, p := range keys {
		k, err := sshkeys.Parse(p.Key, "")
		if err != nil {
			rejected = append(rejected, Rejection{Reason: "invalid presented key: " + err.Error()})
			continue
		}
		p.Key = k.String()
		if seen[p] {
			continue
		}
		seen[p] = true
		result, ok := sources[p.SourceID]
		if !ok {
			result.source, result.err = s.presentationSource(ctx, st, publisher, account, opts, p.SourceID)
			sources[p.SourceID] = result
		}
		if result.err != nil {
			rejected = append(rejected, Rejection{Key: k.Fingerprint(), Reason: result.err.Error()})
			continue
		}
		result.source.Key = k
		accepted = append(accepted, result.source)
	}
	return accepted, rejected
}

func (s *Server) presentationSource(ctx context.Context, st *tailnet.Status, publisher tailnet.Node, account string, opts []string, id string) (store.PresentedKey, error) {
	var out store.PresentedKey
	if s.RequireProof {
		return out, errors.New("require_proof disallows presented keys")
	}
	if st.Userspace {
		return out, errors.New("presented keys require sshd to see the source tailnet address")
	}
	device, ok := st.PeerByID(id)
	if !ok || !publisher.SameOwner(device) || len(device.IPs) == 0 || id == st.Self.StableID || st.Self.Expired {
		return out, errors.New("presented key requires a same-owner source device")
	}
	who, err := s.TN.WhoIs(ctx, device.IPs[0].String(), s.Capability)
	if err != nil || who.Node.StableID != id || !publisher.SameOwner(who.Node) {
		return out, errors.New("cannot verify presented key source")
	}
	for _, ip := range who.Node.IPs {
		if tsaddr.IsTailscaleIP(ip) && ip.Zone() == "" && slices.Contains(device.IPs, ip) {
			out.IPs = append(out.IPs, ip)
		}
	}
	if len(out.IPs) == 0 {
		return out, errors.New("presented key source has no verified tailnet address")
	}
	out.SourceID, out.Name = id, who.Node.ShortName
	if s.LocalUser == "" {
		// Both devices must be granted the login. Keep the restrictions of
		// both, rejecting conflicting forced commands.
		g, _ := policy.Evaluate(who.Caps)
		sourceOpts, ok := g[account]
		if !ok {
			return out, errors.New("presented key source lacks a grant for this account")
		}
		out.Options = slices.Clone(opts)
		for _, opt := range sourceOpts {
			if slices.Contains(out.Options, opt) {
				continue
			}
			if isCommand(opt) && slices.ContainsFunc(out.Options, isCommand) {
				return out, errors.New("conflicting forced commands for presented key")
			}
			out.Options = append(out.Options, opt)
		}
	}
	return out, nil
}

func isCommand(opt string) bool { return strings.HasPrefix(opt, "command=") }

func equalPresented(a, b []store.PresentedKey) bool {
	return slices.EqualFunc(a, b, func(a, b store.PresentedKey) bool {
		return a.SourceID == b.SourceID && a.Name == b.Name && a.Key == b.Key &&
			slices.Equal(a.IPs, b.IPs) && slices.Equal(a.Options, b.Options)
	})
}

func grantFingerprints(n *store.NodeGrant) []string {
	out := fps(n.Keys)
	for _, k := range n.Presented {
		out = append(out, k.Key.Fingerprint())
	}
	return out
}

// The importing machine is also a destination. Rebuild its local grant from
// the same file and checks as peer exchanges, without dialing ourselves.
func (s *Server) localGrant(ctx context.Context, st *tailnet.Status, now time.Time) *store.NodeGrant {
	if s.LocalPresented == nil || st == nil || !st.Running() || len(st.Self.IPs) == 0 {
		return nil
	}
	account := s.LocalUser
	var owner int64
	if account == "" {
		account = s.PolicyAccount
	} else {
		owner = st.Self.UserID
	}
	keys, _ := s.resolvePresented(ctx, st, st.Self, account, nil, s.LocalPresented(st))
	if len(keys) == 0 {
		return nil
	}
	return &store.NodeGrant{
		StableID: st.Self.StableID, Name: st.Self.ShortName, UserLogin: st.Self.UserLogin,
		IPs: slices.Clone(st.Self.IPs), OwnerID: owner, Account: account, Users: policy.Grant{account: nil},
		Presented: keys, FirstSeen: now, Refreshed: now, Rechecked: now, Expires: now.Add(s.GrantTTL),
	}
}

func (s *Server) updateLocalLocked(next *store.NodeGrant) (GrantEvent, bool) {
	prev := s.grants.Local
	if prev == nil && next == nil {
		return GrantEvent{}, false
	}
	s.grants.Local = next
	if next == nil {
		return GrantEvent{Event: store.EventGrantDropped, Node: prev.StableID, Name: prev.Name, Keys: grantFingerprints(prev), Reason: "local presentations removed"}, true
	}
	kind := store.EventGrantAdded
	if prev != nil && prev.StableID == next.StableID {
		next.FirstSeen = prev.FirstSeen
		if equalPresented(prev.Presented, next.Presented) && prev.OwnerID == next.OwnerID && prev.Account == next.Account {
			// Refresh an expired managed entry promptly after waking from sleep.
			return GrantEvent{}, next.Rechecked.Sub(prev.Rechecked) > time.Minute
		}
		kind = store.EventGrantChanged
	}
	return GrantEvent{Event: kind, Node: next.StableID, Name: next.Name, Keys: grantFingerprints(next), Users: next.Users, Reason: "locally presented keys"}, true
}
