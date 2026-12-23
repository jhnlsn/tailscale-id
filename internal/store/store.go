// Package store holds tsid's on-disk state: grants held by a server, host
// keys collected by a client, the heartbeat that lets readers fail closed,
// and the append-only audit log.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
)

// File names inside the state directory.
const (
	GrantsFile = "state.json"
	HostsFile  = "hosts.json"
	AuditFile  = "audit.jsonl"
	// AgentLogFile receives the agent's output where launchd runs it.
	AgentLogFile = "agent.log"
	// KnownHostsFile is a rendered known_hosts file for OpenSSH older than
	// 8.5, which lacks KnownHostsCommand.
	KnownHostsFile = "known_hosts"
)

// SchemaVersion describes client host state.
const SchemaVersion = 1

// GrantSchemaVersion 2 keys server records by node ID and publishing account.
const GrantSchemaVersion = 2

// NodeGrant holds one publishing account on one client node.
type NodeGrant struct {
	Presented []PresentedKey `json:"presented,omitempty"`
	OwnerID   int64          `json:"owner_id,omitempty"`
	Account   string         `json:"account"`
	StableID  string         `json:"stable_id"`
	Name      string         `json:"name"`
	UserLogin string         `json:"user_login,omitempty"`
	IPs       []netip.Addr   `json:"ips"`
	Users     policy.Grant   `json:"users"`
	Keys      []sshkeys.Key  `json:"keys"`
	FirstSeen time.Time      `json:"first_seen"`
	Refreshed time.Time      `json:"refreshed"` // last exchange from the node
	Rechecked time.Time      `json:"rechecked"` // last WhoIs re-check
	Expires   time.Time      `json:"expires"`
	Problems  []string       `json:"problems,omitempty"`
}

// Grants is the server state file.
type Grants struct {
	// Local holds this agent's own imports for incoming SSH on this machine.
	Local     *NodeGrant            `json:"local,omitempty"`
	Schema    int                   `json:"schema"`
	Heartbeat time.Time             `json:"heartbeat"`
	Shadow    bool                  `json:"shadow,omitempty"`
	Nodes     map[string]*NodeGrant `json:"nodes"`
	// Pending holds nodes that presented keys but have no grant. Their keys
	// authorize nothing; they are kept so that a policy change adding the
	// grant takes effect at once instead of at the client's next refresh.
	Pending map[string]*NodeGrant `json:"pending,omitempty"`
}

// HostEntry is what a client holds for one server node.
type HostEntry struct {
	StableID string        `json:"stable_id"`
	Names    []string      `json:"names"`
	HostKeys []sshkeys.Key `json:"host_keys"`
	Updated  time.Time     `json:"updated"`
}

// Receipt is the server's answer to the last exchange, kept for `tsid status`.
type Receipt struct {
	// LastSuccess is populated only on failure, never nested beyond one level.
	LastSuccess   *Receipt   `json:"last_success,omitempty"`
	Peer          string     `json:"peer"`
	PeerName      string     `json:"peer_name"`
	Time          time.Time  `json:"time"`
	AcceptedUsers []string   `json:"accepted_users,omitempty"`
	AcceptedKeys  []string   `json:"accepted_keys,omitempty"`
	Rejected      []Rejected `json:"rejected,omitempty"`
	Error         string     `json:"error,omitempty"`
	// ClockSkew is local time minus the server's Date header, in seconds.
	ClockSkew float64 `json:"clock_skew_seconds,omitempty"`
}

// Rejected is one rejection in a receipt.
type Rejected struct {
	Key    string `json:"key,omitempty"`
	Reason string `json:"reason"`
}

// Agent is observational only. It never supplies keys or grants.
type Agent struct {
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Protocol int       `json:"protocol"`
	Status   string    `json:"status"`
	LastSeen time.Time `json:"last_seen"`
}

// Hosts is the client state file.
type Hosts struct {
	Agents    map[string]Agent      `json:"agents,omitempty"`
	Schema    int                   `json:"schema"`
	Heartbeat time.Time             `json:"heartbeat"`
	Hosts     map[string]*HostEntry `json:"hosts"`
	Receipts  map[string]*Receipt   `json:"receipts"`
}

// LoadGrants reads the grants file. A missing file yields empty state.
func LoadGrants(path string) (*Grants, error) {
	g := &Grants{Schema: GrantSchemaVersion, Nodes: map[string]*NodeGrant{}, Pending: map[string]*NodeGrant{}}
	if err := readJSON(path, g, GrantSchemaVersion); err != nil {
		return nil, err
	}
	if g.Nodes == nil {
		g.Nodes = map[string]*NodeGrant{}
	}
	if g.Pending == nil {
		g.Pending = map[string]*NodeGrant{}
	}
	return g, nil
}

// LoadHosts reads the hosts file. A missing file yields empty state.
func LoadHosts(path string) (*Hosts, error) {
	h := &Hosts{Schema: SchemaVersion, Hosts: map[string]*HostEntry{}, Receipts: map[string]*Receipt{}}
	if err := readJSON(path, h, SchemaVersion); err != nil {
		return nil, err
	}
	if h.Hosts == nil {
		h.Hosts = map[string]*HostEntry{}
	}
	if h.Receipts == nil {
		h.Receipts = map[string]*Receipt{}
	}
	return h, nil
}

func readJSON(path string, v any, maxSchema int) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// A newer writer may have changed field types. Check the schema before
	// interpreting the rest of the file or replacing it on a heartbeat.
	var header struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if header.Schema > maxSchema {
		return fmt.Errorf("upgrade tsid to read %s (schema %d is newer than supported version %d)", path, header.Schema, maxSchema)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Count includes the local account grant for imported keys.
func (g *Grants) Count() int {
	n := len(g.Nodes)
	if g.Local != nil {
		n++
	}
	return n
}

// SortedNodes returns grants ordered by name.
func (g *Grants) SortedNodes() []*NodeGrant {
	out := make([]*NodeGrant, 0, g.Count())
	if g.Local != nil {
		out = append(out, g.Local)
	}
	for _, n := range g.Nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].StableID == out[j].StableID {
			return out[i].Account < out[j].Account
		}
		return out[i].StableID < out[j].StableID
	})
	return out
}

// SortedHosts returns host entries ordered by first name.
func (h *Hosts) SortedHosts() []*HostEntry {
	out := make([]*HostEntry, 0, len(h.Hosts))
	for _, e := range h.Hosts {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := "", ""
		if len(out[i].Names) > 0 {
			a = out[i].Names[0]
		}
		if len(out[j].Names) > 0 {
			b = out[j].Names[0]
		}
		return a < b
	})
	return out
}

// WriteJSON atomically writes v to path: temp file in the same directory,
// fsync, chmod, rename, then fsync of the directory.
func WriteJSON(path string, v any, mode os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(data, '\n'), mode)
}

// WriteFileAtomic replaces path with data so readers see either the old or
// the new content, never a partial file.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() { os.Remove(tmp) }
	if _, err := f.Write(data); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Fresh reports whether a heartbeat is recent enough for readers to trust
// the state.
func Fresh(heartbeat, now time.Time, maxAge time.Duration) bool {
	if heartbeat.IsZero() {
		return false
	}
	age := now.Sub(heartbeat)
	// Allow a little clock skew into the future, but not much.
	return age <= maxAge && age >= -time.Minute
}
