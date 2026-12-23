package exchange

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/proof"
	"github.com/jhnlsn/tailscale-id/internal/sshclient"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

// Client pushes login keys to servers and collects their host keys.
type Client struct {
	IdentityHosts string // Optional OpenSSH Include for the dedicated client identity.
	TN            tailnet.Client
	Port          int
	Targets       []string
	// LoginKeys returns the keys to publish.
	LoginKeys func() []sshkeys.Key
	// Presented returns the local public keys imported for other devices.
	Presented func(*tailnet.Status) []sshkeys.DeviceKey
	// Signer, if set, proves possession of each published key.
	Signer proof.Signer
	// StateDir holds hosts.json and the managed known_hosts file.
	StateDir string
	// Refresh is how often every target is exchanged with even if nothing
	// changed.
	Refresh time.Duration
	Audit   *store.Audit
	Log     *slog.Logger
	// Dial overrides how peers are dialled (tests).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	Now  func() time.Time
	// OnHostsChanged, if set, is called after host keys change.
	OnHostsChanged func()

	mu       sync.Mutex
	hosts    *store.Hosts
	peers    map[string]*peerState
	keysHash string
	selfID   string // local node identity at the last sync
	http     *http.Client

	Stats ClientStats
}

// ClientStats are counters exported as metrics.
type ClientStats struct {
	mu        sync.Mutex
	Exchanges int64
	Failures  int64
}

// Snapshot returns the counters.
func (s *ClientStats) Snapshot() (int64, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Exchanges, s.Failures
}

type peerState struct {
	fingerprint string
	lastOK      time.Time
	failures    int
	nextTry     time.Time
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// HostsPath is the client state file.
func (c *Client) HostsPath() string { return c.StateDir + "/" + store.HostsFile }

// Load reads existing client state from disk.
func (c *Client) Load() error {
	h, err := store.LoadHosts(c.HostsPath())
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.hosts = h
	c.mu.Unlock()
	return nil
}

func (c *Client) ensure() {
	if c.hosts == nil {
		c.hosts = &store.Hosts{Schema: store.SchemaVersion, Hosts: map[string]*store.HostEntry{}, Receipts: map[string]*store.Receipt{}}
	}
	if c.peers == nil {
		c.peers = map[string]*peerState{}
	}
	if c.http == nil {
		tr := &http.Transport{
			DialContext:           c.Dial,
			ResponseHeaderTimeout: 10 * time.Second,
			DisableKeepAlives:     true,
			Proxy:                 nil, // never send tailnet traffic through a proxy
		}
		if tr.DialContext == nil {
			d := &net.Dialer{Timeout: 5 * time.Second}
			tr.DialContext = d.DialContext
		}
		c.http = &http.Client{Transport: tr, Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
}

// Hosts returns a copy of the client state.
func (c *Client) Hosts() *store.Hosts {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensure()
	data, _ := json.Marshal(c.hosts)
	var cp store.Hosts
	_ = json.Unmarshal(data, &cp)
	return &cp
}

// audit records a change; a failure is logged.
func (c *Client) audit(r store.AuditRecord) {
	if err := c.Audit.Write(r); err != nil {
		c.log().Warn("audit write failed", "err", err)
	}
}

// persistLocked writes hosts.json and the managed known_hosts file.
func (c *Client) persistLocked() error {
	c.ensure()
	c.hosts.Schema = store.SchemaVersion
	c.hosts.Heartbeat = c.now().UTC()
	if err := store.WriteJSON(c.HostsPath(), c.hosts, 0o600); err != nil {
		return err
	}
	if c.IdentityHosts != "" {
		var hosts bytes.Buffer
		sshclient.IdentityHosts(&hosts, c.hosts)
		if err := store.WriteFileAtomic(c.IdentityHosts, hosts.Bytes(), 0600); err != nil {
			return err
		}
	}
	var b bytes.Buffer
	b.WriteString("# Managed by tsid. Do not edit.\n")
	sshclient.KnownHosts(&b, []*store.Hosts{c.hosts}, "")
	return store.WriteFileAtomic(c.StateDir+"/"+store.KnownHostsFile, b.Bytes(), 0o600)
}

// Heartbeat rewrites the client state with a fresh heartbeat.
func (c *Client) Heartbeat() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.persistLocked()
}

type publication struct {
	login     []sshkeys.Key
	presented []sshkeys.DeviceKey
}

func (p publication) fingerprint() string {
	data, _ := json.Marshal([]any{p.login, p.presented})
	return string(data)
}

// Sync exchanges with every target peer that needs it: new peers, peers
// whose key or addresses changed, peers due for a refresh, and all peers
// when the login keys changed or force is set. Peers that keep failing are
// backed off exponentially.
func (c *Client) Sync(ctx context.Context, force bool) error {
	st, err := c.TN.Status(ctx)
	if err != nil {
		return fmt.Errorf("tailscale status: %w", err)
	}
	if !st.Running() {
		c.mu.Lock()
		c.selfID = ""
		c.mu.Unlock()
		return fmt.Errorf("tailscale is not running (state %s)", st.BackendState)
	}
	var keys publication
	if c.LoginKeys != nil {
		keys.login = c.LoginKeys()
	}
	if c.Presented != nil {
		keys.presented = c.Presented(st)
	}
	now := c.now()

	c.mu.Lock()
	c.ensure()
	if h := keys.fingerprint(); h != c.keysHash {
		// Offline and backed-off peers must also get the replacement set
		// on their next attempt, even if the refresh interval hasn't elapsed.
		for _, ps := range c.peers {
			ps.lastOK = time.Time{}
		}
		force = true
		c.keysHash = h
	}
	// A new login, new node key or new address makes earlier failures and
	// server-side grants stale: exchange with everyone again, now.
	if self := st.Self.Fingerprint(); self != c.selfID {
		force = true
		c.selfID = self
		for _, ps := range c.peers {
			ps.failures, ps.nextTry = 0, time.Time{}
		}
	}
	// An explicitly selected incoming-only source (e.g. an iPad) does
	// not need to serve tsid or receive this node's login keys.
	sources := make(map[string]bool)
	for _, k := range keys.presented {
		sources[k.SourceID] = true
	}
	var due []tailnet.Node
	present := map[string]bool{}
	for _, p := range st.Peers {
		if sources[p.StableID] {
			continue
		}
		personal := st.Self.SameOwner(p) && slices.Contains(c.Targets, "autogroup:self")
		present[p.StableID] = !p.Expired && (personal || p.HasAnyTag(c.Targets))
		if !present[p.StableID] || !p.Online || len(p.IPs) == 0 {
			continue
		}
		ps := c.peers[p.StableID]
		if ps == nil {
			ps = &peerState{}
			c.peers[p.StableID] = ps
		}
		fp := p.Fingerprint()
		changed := fp != ps.fingerprint
		ps.fingerprint = fp
		if changed {
			ps.failures, ps.nextTry = 0, time.Time{}
		}
		if now.Before(ps.nextTry) && !changed {
			continue
		}
		if force || changed || ps.lastOK.IsZero() || now.Sub(ps.lastOK) >= c.Refresh {
			due = append(due, p)
		}
	}
	// Keep offline targets, but forget removed, expired or untagged servers.
	pruned := false
	for id, e := range c.hosts.Hosts {
		if !present[id] {
			delete(c.hosts.Hosts, id)
			delete(c.hosts.Receipts, id)
			c.audit(store.AuditRecord{Event: store.EventHostDropped, Node: id, Reason: "node no longer eligible"})
			c.log().Info("host dropped", "node", id, "names", e.Names)
			pruned = true
		}
	}
	for id := range c.hosts.Receipts {
		if !present[id] {
			delete(c.hosts.Receipts, id)
			pruned = true
		}
	}
	for id := range c.peers {
		if !present[id] {
			delete(c.peers, id)
		}
	}
	if pruned {
		if err := c.persistLocked(); err != nil {
			c.log().Error("writing client state failed", "err", err)
		}
	}
	c.mu.Unlock()

	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	changed := pruned
	var chMu sync.Mutex
	for _, p := range due {
		wg.Add(1)
		sem <- struct{}{}
		go func(p tailnet.Node) {
			defer wg.Done()
			defer func() { <-sem }()
			ch, err := c.exchangeWith(ctx, st, p, keys)
			c.mu.Lock()
			ps := c.peers[p.StableID]
			if ps != nil {
				if err != nil {
					ps.failures++
					ps.nextTry = c.now().Add(backoff(ps.failures))
				} else {
					ps.failures = 0
					ps.lastOK = c.now()
					ps.nextTry = time.Time{}
				}
			}
			c.mu.Unlock()
			if err != nil {
				c.log().Debug("exchange failed", "peer", p.ShortName, "err", err)
			}
			if ch {
				chMu.Lock()
				changed = true
				chMu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	if changed && c.OnHostsChanged != nil {
		c.OnHostsChanged()
	}
	return nil
}

// maxBackoff is short so that installing tsid on an existing server takes
// effect within a few minutes without touching the clients.
const maxBackoff = 5 * time.Minute

func backoff(failures int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < failures && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

// exchangeWith runs one exchange and records the result. It reports whether
// the stored host keys changed.
func (c *Client) exchangeWith(ctx context.Context, st *tailnet.Status, peer tailnet.Node, keys publication) (bool, error) {
	ip, _ := peer.PreferredIP()
	rcpt := &store.Receipt{Peer: peer.StableID, PeerName: peer.ShortName, Time: c.now().UTC()}
	hostsChanged, err := c.doExchange(ctx, st, peer, ip, keys, rcpt)
	c.Stats.mu.Lock()
	if err != nil {
		c.Stats.Failures++
	} else {
		c.Stats.Exchanges++
	}
	c.Stats.mu.Unlock()
	if err != nil {
		rcpt.Error = err.Error()
	}
	c.mu.Lock()
	c.ensure()
	if prev := c.hosts.Receipts[peer.StableID]; err != nil && prev != nil {
		if prev.Error == "" {
			rcpt.LastSuccess = prev
		} else {
			rcpt.LastSuccess = prev.LastSuccess
		}
	}
	c.hosts.Receipts[peer.StableID] = rcpt
	if perr := c.persistLocked(); perr != nil {
		c.log().Error("writing client state failed", "err", perr)
	}
	c.mu.Unlock()
	return hostsChanged, err
}

// processAccount never trusts USER, HOME, sudo variables or a configured target.
func processAccount() (string, error) {
	name, err := accountForUID(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return "", fmt.Errorf("resolve process owner: %w", err)
	}
	if !policy.ValidUser(name) {
		return "", fmt.Errorf("unsupported process account %q", name)
	}
	return name, nil
}

func (c *Client) doExchange(ctx context.Context, st *tailnet.Status, peer tailnet.Node, ip netip.Addr, keys publication, rcpt *store.Receipt) (bool, error) {
	var owner string
	personal := st.Self.SameOwner(peer)
	if personal || len(keys.presented) > 0 {
		info, ok := c.probe(ctx, peer)
		compatible := ok && ProtoSupported(info.Protocol)
		if personal && (!compatible || !info.Personal) {
			return false, fmt.Errorf("no compatible personal tsid server at %s", peer.ShortName)
		}
		// Only share other devices' IDs and public keys with a verified
		// receiver that explicitly supports them. Keep the v2 login intact.
		if len(keys.presented) > 0 && (!compatible || !info.Presentations) {
			rcpt.Rejected = append(rcpt.Rejected, store.Rejected{Reason: "peer did not advertise support for presented keys"})
			keys.presented = nil
		}
	}
	if personal {
		who, err := c.TN.WhoIs(ctx, ip.String(), "")
		if err != nil || who.Node.StableID != peer.StableID || !st.Self.SameOwner(who.Node) {
			return false, fmt.Errorf("cannot verify same-owner peer %s", peer.ShortName)
		}
	} else {
		var err error
		owner, err = processAccount()
		if err != nil {
			return false, err
		}
	}
	req := Request{Proto: Proto, NodeID: st.Self.StableID, Account: owner}
	for _, k := range keys.login {
		lk := LoginKey{Key: k.String(), Comment: k.Comment}
		if c.Signer != nil {
			p, err := proof.Sign(c.Signer, st.Self.StableID, peer.StableID, owner, k, c.now())
			if err != nil {
				c.log().Warn("cannot prove possession of key", "key", k.Fingerprint(), "err", err)
			}
			lk.Proof = p
			if p != nil && len(keys.presented) > 0 && req.Presentation == nil {
				req.Presentation, err = proof.SignPresentation(c.Signer, req.NodeID, peer.StableID, owner, k, keys.presented, c.now())
				if err != nil {
					c.log().Warn("cannot sign presentation", "err", err)
				}
			}
		}
		req.LoginKeys = append(req.LoginKeys, lk)
	}
	body, _ := json.Marshal(req)
	if len(body) > MaxRequestBytes && req.Presentation != nil {
		// Large imports must not prevent renewal of ordinary login keys.
		req.Presentation = nil
		body, _ = json.Marshal(req)
		rcpt.Rejected = append(rcpt.Rejected, store.Rejected{Reason: "presented keys exceed exchange size limit"})
	} else if len(keys.presented) > 0 && req.Presentation == nil {
		rcpt.Rejected = append(rcpt.Rejected, store.Rejected{Reason: "cannot present keys without a signed login key"})
	}
	url := "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(c.Port)) + Path
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("User-Agent", "tsid")
	res, err := c.http.Do(hreq)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if d, err := http.ParseTime(res.Header.Get("Date")); err == nil {
		rcpt.ClockSkew = c.now().Sub(d).Round(time.Second).Seconds()
	}
	if res.StatusCode != http.StatusOK {
		var er ErrorResponse
		_ = json.NewDecoder(http.MaxBytesReader(nil, res.Body, 4096)).Decode(&er)
		if er.Error == "" {
			er.Error = res.Status
		}
		return false, fmt.Errorf("server refused: %s", er.Error)
	}
	resp, err := DecodeResponse(res.Body)
	if err != nil {
		return false, fmt.Errorf("bad response: %w", err)
	}
	if !ProtoSupported(resp.Proto) {
		return false, fmt.Errorf("server speaks unsupported protocol %d", resp.Proto)
	}
	if resp.NodeID != peer.StableID {
		return false, fmt.Errorf("server claims node %q, netmap says %q", resp.NodeID, peer.StableID)
	}
	// Confirm with our own tailscaled that the address we reached belongs to
	// the node we meant to reach.
	who, err := c.TN.WhoIs(ctx, ip.String(), "")
	if err != nil {
		return false, fmt.Errorf("whois %s: %w", ip, err)
	}
	if who.Node.Expired {
		return false, fmt.Errorf("peer %s expired during exchange", peer.ShortName)
	}
	if personal && !st.Self.SameOwner(who.Node) {
		return false, fmt.Errorf("peer ownership changed")
	}
	if who.Node.StableID != peer.StableID {
		return false, fmt.Errorf("address %s belongs to %q, expected %q", ip, who.Node.StableID, peer.StableID)
	}

	if req.Presentation != nil && !resp.Receipt.PresentationHandled {
		rcpt.Rejected = append(rcpt.Rejected, store.Rejected{Reason: "peer did not acknowledge presented keys"})
	}
	rcpt.AcceptedUsers = resp.Receipt.AcceptedUsers
	rcpt.AcceptedKeys = resp.Receipt.AcceptedKeys
	for _, r := range resp.Receipt.Rejected {
		rcpt.Rejected = append(rcpt.Rejected, store.Rejected{Key: sshkeys.SanitizeComment(r.Key), Reason: truncate(r.Reason, 200)})
	}

	var hostKeys []sshkeys.Key
	for i, hk := range resp.HostKeys {
		if i >= sshkeys.MaxKeys {
			break
		}
		k, err := sshkeys.Parse(hk, "")
		if err != nil {
			c.log().Warn("ignoring bad host key", "peer", peer.ShortName, "err", err)
			continue
		}
		k.Comment = ""
		hostKeys = append(hostKeys, k)
	}
	// Names come from our own view of the peer, never from the server.
	names := peer.Names()
	for _, n := range resp.Names {
		if !slices.Contains(names, sshclient.NormalizeHost(n)) && !slices.Contains(names, n) {
			c.log().Debug("server claimed a name the netmap doesn't show", "peer", peer.ShortName, "name", n)
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensure()
	prev := c.hosts.Hosts[peer.StableID]
	if len(hostKeys) == 0 {
		if prev != nil {
			delete(c.hosts.Hosts, peer.StableID)
			return true, nil
		}
		return false, nil
	}
	entry := &store.HostEntry{StableID: peer.StableID, Names: names, HostKeys: hostKeys, Updated: c.now().UTC()}
	c.hosts.Hosts[peer.StableID] = entry
	if prev == nil || !slices.Equal(fps(prev.HostKeys), fps(hostKeys)) || !slices.Equal(prev.Names, names) {
		c.audit(store.AuditRecord{Event: store.EventHostKeys, Node: peer.StableID, Name: peer.ShortName, Keys: fps(hostKeys)})
		c.log().Info("host keys updated", "peer", peer.ShortName, "keys", len(hostKeys))
		return true, nil
	}
	return false, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
