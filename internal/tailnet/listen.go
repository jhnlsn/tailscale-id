package tailnet

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"

	"tailscale.com/net/tsaddr"
)

// ListenAddrs returns active local binds. Configuration can narrow the set
// but never add addresses or change the service port.
func (st *Status) ListenAddrs(port int, requested []string) ([]string, error) {
	if !st.Running() || st.Self.Expired || st.Self.StableID == "" {
		return nil, nil
	}
	var allowed []netip.Addr
	for _, ip := range st.Self.IPs {
		if tsaddr.IsTailscaleIP(ip) && ip.Zone() == "" {
			allowed = append(allowed, ip.Unmap())
		}
	}
	if len(allowed) == 0 {
		return nil, nil
	}
	if st.Userspace {
		// Only tailscaled's local forwarding path is available. The handler
		// must still resolve the original peer through WhoIs.
		allowed = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	}
	var out []string
	if len(requested) > 0 {
		for _, raw := range requested {
			ip, err := netip.ParseAddr(raw)
			if err != nil {
				ap, err := netip.ParseAddrPort(raw)
				if err != nil || int(ap.Port()) != port {
					return nil, fmt.Errorf("listen %q must be a local Tailscale IP with optional port %d", raw, port)
				}
				ip = ap.Addr()
			}
			if !slices.Contains(allowed, ip) {
				return nil, fmt.Errorf("listen %q is not an active local tailnet address", raw)
			}
			out = append(out, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		}
	} else {
		for _, ip := range allowed {
			out = append(out, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		}
	}
	sort.Strings(out)
	return out, nil
}
