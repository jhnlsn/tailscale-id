package tailnet

import (
	"context"
	"encoding/json"
	"net/netip"
	"sync"
)

// Fake is an in-memory Client for tests. It models one node's view of the
// tailnet: Self, the peers, and the capabilities each peer holds toward Self.
type Fake struct {
	mu       sync.Mutex
	status   Status
	caps     map[string][]json.RawMessage // stable ID -> cap values toward Self
	aliases  map[netip.Addr]string        // extra addresses (e.g. 127.0.0.1) -> stable ID
	watchers []chan struct{}
	info     Info
}

// NewFake returns a running fake whose local node is self.
func NewFake(self Node) *Fake {
	return &Fake{
		status:  Status{BackendState: "Running", Self: self, MagicDNSSuffix: "example.ts.net"},
		caps:    map[string][]json.RawMessage{},
		aliases: map[netip.Addr]string{},
	}
}

// SetSelf replaces the local node and notifies watchers.
func (f *Fake) SetSelf(n Node) {
	f.mu.Lock()
	f.status.Self = n
	f.mu.Unlock()
	f.notify()
}

// SetPeer adds or replaces a peer and notifies watchers.
func (f *Fake) SetPeer(n Node) {
	f.mu.Lock()
	replaced := false
	for i, p := range f.status.Peers {
		if p.StableID == n.StableID {
			f.status.Peers[i] = n
			replaced = true
		}
	}
	if !replaced {
		f.status.Peers = append(f.status.Peers, n)
	}
	f.mu.Unlock()
	f.notify()
}

// RemovePeer removes a peer and notifies watchers.
func (f *Fake) RemovePeer(id string) {
	f.mu.Lock()
	out := f.status.Peers[:0]
	for _, p := range f.status.Peers {
		if p.StableID != id {
			out = append(out, p)
		}
	}
	f.status.Peers = out
	f.mu.Unlock()
	f.notify()
}

// SetCaps sets the capability values that peer id holds toward Self. Each
// value is JSON. Passing none removes the capability.
func (f *Fake) SetCaps(id string, values ...string) {
	f.mu.Lock()
	var raw []json.RawMessage
	for _, v := range values {
		raw = append(raw, json.RawMessage(v))
	}
	f.caps[id] = raw
	f.mu.Unlock()
	f.notify()
}

// Alias makes WhoIs(addr) resolve to peer id, for tests that connect over
// loopback.
func (f *Fake) Alias(addr netip.Addr, id string) {
	f.mu.Lock()
	f.aliases[addr] = id
	f.mu.Unlock()
}

// SetUserspace makes the fake report userspace networking mode.
func (f *Fake) SetUserspace(v bool) {
	f.mu.Lock()
	f.status.Userspace = v
	f.mu.Unlock()
	f.notify()
}

// SetBackendState changes the reported backend state.
func (f *Fake) SetBackendState(s string) {
	f.mu.Lock()
	f.status.BackendState = s
	f.mu.Unlock()
	f.notify()
}

// SetInfo sets what Info returns.
func (f *Fake) SetInfo(i Info) {
	f.mu.Lock()
	f.info = i
	f.mu.Unlock()
}

func (f *Fake) notify() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, w := range f.watchers {
		select {
		case w <- struct{}{}:
		default:
		}
	}
}

func (f *Fake) Status(ctx context.Context) (*Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.status
	st.Peers = append([]Node(nil), f.status.Peers...)
	return &st, nil
}

func (f *Fake) WhoIs(ctx context.Context, addr, capName string) (*WhoIs, error) {
	ip, err := parseAddr(addr)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	id, aliased := f.aliases[ip]
	for _, p := range f.status.Peers {
		if (aliased && p.StableID == id) || (!aliased && containsIP(p.IPs, ip)) {
			return &WhoIs{Node: p, Caps: append([]json.RawMessage(nil), f.caps[p.StableID]...)}, nil
		}
	}
	return nil, ErrNotFound
}

func (f *Fake) Watch(ctx context.Context) (<-chan struct{}, error) {
	ch := make(chan struct{}, 1)
	f.mu.Lock()
	f.watchers = append(f.watchers, ch)
	f.mu.Unlock()
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)
		out <- struct{}{} // initial state
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out, nil
}

func (f *Fake) Info(ctx context.Context) (Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.info, nil
}

func containsIP(ips []netip.Addr, ip netip.Addr) bool {
	for _, x := range ips {
		if x == ip {
			return true
		}
	}
	return false
}

func parseAddr(s string) (netip.Addr, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), nil
	}
	ip, err := netip.ParseAddr(s)
	return ip.Unmap(), err
}
