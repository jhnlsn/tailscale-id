package exchange

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
	"github.com/jhnlsn/tailscale-id/internal/version"
)

const infoPath = "/v1/info"

type agentInfo struct {
	Presentations bool   `json:"presentations,omitempty"`
	Personal      bool   `json:"personal,omitempty"`
	Service       string `json:"service"`
	NodeID        string `json:"node_id"`
	Version       string `json:"version"`
	Protocol      int    `json:"protocol"`
}

func (s *Server) serveInfo(w http.ResponseWriter, r *http.Request, who *tailnet.WhoIs) {
	if who.Node.Expired || who.Node.StableID == "" {
		writeJSON(w, http.StatusForbidden, ErrorResponse{Error: "inactive node"})
		return
	}
	st, err := s.TN.Status(r.Context())
	if err != nil || !st.Running() || st.Self.StableID == "" || st.Self.Expired {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{Error: "identity unavailable"})
		return
	}
	if s.LocalUser != "" && !st.Self.SameOwner(who.Node) {
		writeJSON(w, http.StatusForbidden, ErrorResponse{Error: "same owner required"})
		return
	}
	writeJSON(w, http.StatusOK, agentInfo{
		Service: "tsid", NodeID: st.Self.StableID, Version: version.Version, Protocol: Proto,
		Personal: s.LocalUser != "", Presentations: !s.RequireProof && !st.Userspace,
	})
}

func (c *Client) probe(ctx context.Context, p tailnet.Node) (agentInfo, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ip, _ := p.PreferredIP()
	url := "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(c.Port)) + infoPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return agentInfo{}, false
	}
	res, err := c.http.Do(req)
	if err != nil {
		return agentInfo{}, false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return agentInfo{}, false
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	var info agentInfo
	if err != nil || len(body) > 4096 || json.Unmarshal(body, &info) != nil ||
		info.Service != "tsid" || info.NodeID != p.StableID || info.Protocol < 1 ||
		len(info.Version) == 0 || len(info.Version) > 128 ||
		strings.IndexFunc(info.Version, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return agentInfo{}, false
	}
	who, err := c.TN.WhoIs(ctx, ip.String(), "")
	return info, err == nil && !who.Node.Expired && who.Node.StableID == p.StableID
}

// RunDiscovery owns its retry schedule. Sync and discovery share neither
// failures nor eligibility: discovery never sends login keys.
func (c *Client) RunDiscovery(ctx context.Context, wake <-chan struct{}) {
	retries := map[string]*peerState{}
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-wake:
			if !ok {
				return
			}
			c.discover(ctx, retries)
		}
	}
}

func (c *Client) discover(ctx context.Context, retries map[string]*peerState) {
	st, err := c.TN.Status(ctx)
	if err != nil || !st.Running() || st.Self.Expired {
		return
	}
	c.mu.Lock()
	c.ensure()
	agents := maps.Clone(c.hosts.Agents)
	c.mu.Unlock()
	if agents == nil {
		agents = map[string]store.Agent{}
	}
	var due []tailnet.Node
	visible := map[string]bool{}
	now := c.now().UTC()
	for _, p := range st.Peers {
		id := p.StableID
		if id == "" || id == st.Self.StableID || p.Expired {
			continue
		}
		visible[id] = true
		if !p.Online || len(p.IPs) == 0 {
			delete(retries, id)
			if a, ok := agents[id]; ok {
				a.Status = "offline"
				agents[id] = a
			}
			continue
		}
		fp := p.Fingerprint()
		if r := retries[id]; r == nil || r.fingerprint != fp {
			retries[id] = &peerState{fingerprint: fp}
		}
		if !now.Before(retries[id].nextTry) {
			due = append(due, p)
		}
	}
	for id := range agents {
		if !visible[id] {
			delete(agents, id)
		}
	}
	for id := range retries {
		if !visible[id] {
			delete(retries, id)
		}
	}

	// Limit work per tick and give new or overdue peers priority.
	sort.Slice(due, func(i, j int) bool { return retries[due[i].StableID].nextTry.Before(retries[due[j].StableID].nextTry) })
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, p := range due[:min(len(due), 8)] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, ok := c.probe(ctx, p)
			mu.Lock()
			defer mu.Unlock()
			id := p.StableID
			r := retries[id]
			if ok {
				agents[id] = store.Agent{Name: p.ShortName, Version: info.Version, Protocol: info.Protocol, Status: "online", LastSeen: now}
				r.failures = 0
				r.nextTry = now.Add(15 * time.Minute)
			} else {
				r.failures++
				r.nextTry = now.Add(backoff(r.failures))
				if a, found := agents[id]; found {
					a.Status = "unreachable"
					agents[id] = a
				}
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if maps.Equal(c.hosts.Agents, agents) {
		return
	}
	// Discovery must not refresh the SSH heartbeat or managed known_hosts.
	updated := *c.hosts
	updated.Agents = agents
	if err := store.WriteJSON(c.HostsPath(), &updated, 0o600); err != nil {
		c.log().Error("writing discovery cache", "err", err)
		return
	}
	c.hosts.Agents = agents
}
