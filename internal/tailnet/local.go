package tailnet

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg/peercap"
)

// Local talks to the system tailscaled through the LocalAPI.
type Local struct {
	lc local.Client
}

// NewLocal returns a client for the system tailscaled. socket overrides the
// LocalAPI socket path; empty uses the platform default.
func NewLocal(socket string) *Local {
	l := &Local{}
	if socket != "" {
		l.lc.Socket = socket
		l.lc.UseSocketOnly = true
	}
	return l
}

func (l *Local) Status(ctx context.Context) (*Status, error) {
	st, err := l.lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	return convertStatus(st), nil
}

func convertStatus(st *ipnstate.Status) *Status {
	out := &Status{BackendState: st.BackendState, Userspace: !st.TUN}
	if st.CurrentTailnet != nil {
		out.MagicDNSSuffix = st.CurrentTailnet.MagicDNSSuffix
	}
	if st.Self != nil {
		out.Self = fromPeerStatus(st.Self, st)
		if len(out.Self.IPs) == 0 {
			out.Self.IPs = st.TailscaleIPs
		}
	}
	for _, ps := range st.Peer {
		out.Peers = append(out.Peers, fromPeerStatus(ps, st))
	}
	return out
}

func fromPeerStatus(ps *ipnstate.PeerStatus, st *ipnstate.Status) Node {
	n := Node{
		StableID: string(ps.ID),
		UserID:   int64(ps.UserID),
		Shared:   ps.AltSharerUserID != 0 || ps.ShareeNode,
		NodeKey:  ps.PublicKey.String(),
		DNSName:  strings.TrimSuffix(ps.DNSName, "."),
		IPs:      append([]netip.Addr(nil), ps.TailscaleIPs...),
		Online:   ps.Online,
		Expired:  ps.Expired,
	}
	if ps.KeyExpiry != nil {
		n.KeyExpiry = *ps.KeyExpiry
		n.Expired = n.Expired || (!n.KeyExpiry.IsZero() && time.Now().After(n.KeyExpiry))
	}
	n.ShortName = shortName(n.DNSName, ps.HostName)
	if ps.Tags != nil {
		n.Tags = ps.Tags.AsSlice()
	}
	if u, ok := st.User[ps.UserID]; ok {
		n.UserLogin = u.LoginName
	}
	return n
}

func shortName(fqdn, hostname string) string {
	if fqdn != "" {
		if i := strings.IndexByte(fqdn, '.'); i > 0 {
			return fqdn[:i]
		}
		return fqdn
	}
	return hostname
}

func (l *Local) WhoIs(ctx context.Context, addr, capName string) (*WhoIs, error) {
	res, err := l.lc.WhoIs(ctx, addr)
	if err != nil {
		if errors.Is(err, local.ErrPeerNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if res.Node == nil {
		return nil, ErrNotFound
	}
	n := res.Node
	out := &WhoIs{Node: Node{
		StableID: string(n.StableID),
		UserID:   int64(n.User),
		Shared:   n.Sharer != 0 || (n.Hostinfo.Valid() && n.Hostinfo.ShareeNode()),
		NodeKey:  n.Key.String(),
		DNSName:  strings.TrimSuffix(n.Name, "."),
		Tags:     append([]string(nil), n.Tags...),
		// A key past its expiry is expired even if the flag isn't set yet.
		Expired:   n.Expired || (!n.KeyExpiry.IsZero() && time.Now().After(n.KeyExpiry)),
		KeyExpiry: n.KeyExpiry,
	}}
	out.Node.ShortName = shortName(out.Node.DNSName, n.ComputedName)
	if n.Online != nil {
		out.Node.Online = *n.Online
	}
	for _, p := range n.Addresses {
		if p.IsSingleIP() {
			out.Node.IPs = append(out.Node.IPs, p.Addr())
		}
	}
	if res.UserProfile != nil {
		out.Node.UserLogin = res.UserProfile.LoginName
	}
	for _, raw := range res.CapMap[peercap.Cap(capName)] {
		out.Caps = append(out.Caps, json.RawMessage(raw))
	}
	return out, nil
}

func (l *Local) Watch(ctx context.Context) (<-chan struct{}, error) {
	w, err := l.lc.WatchIPNBus(ctx, ipn.NotifyInitialState|ipn.NotifyPeerChanges)
	if err != nil {
		return nil, err
	}
	ch := make(chan struct{}, 1)
	go func() {
		defer close(ch)
		defer w.Close()
		for {
			n, err := w.Next()
			if err != nil {
				return
			}
			if n.State != nil || n.SelfChange != nil || len(n.PeersChanged) > 0 ||
				len(n.PeersRemoved) > 0 || len(n.PeerChangedPatch) > 0 || n.InitialStatus != nil {
				select {
				case ch <- struct{}{}:
				default: // a signal is already pending
				}
			}
		}
	}()
	return ch, nil
}

func (l *Local) Info(ctx context.Context) (Info, error) {
	var info Info
	st, err := l.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return info, err
	}
	info.Version = st.Version
	info.ControlReachable = st.Self != nil && st.Self.Online
	if p, err := l.lc.GetPrefs(ctx); err == nil {
		v := p.RunSSH
		info.TailscaleSSH = &v
	}
	if tl, err := l.lc.TailnetLockStatus(ctx); err == nil {
		v := tl.Enabled
		info.TailnetLock = &v
	}
	return info, nil
}
