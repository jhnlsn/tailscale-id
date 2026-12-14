package store

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Audit event kinds.
const (
	EventGrantAdded     = "grant_added"
	EventGrantRefreshed = "grant_refreshed"
	EventGrantChanged   = "grant_changed"
	EventGrantDropped   = "grant_dropped"
	EventRejected       = "rejected"
	EventHostKeys       = "host_keys_updated"
	EventHostDropped    = "host_dropped"
)

// AuditRecord is one line of audit.jsonl.
type AuditRecord struct {
	Time     time.Time           `json:"time"`
	Event    string              `json:"event"`
	Node     string              `json:"node,omitempty"`
	Name     string              `json:"name,omitempty"`
	Users    map[string][]string `json:"users,omitempty"`
	Keys     []string            `json:"keys,omitempty"` // fingerprints
	Reason   string              `json:"reason,omitempty"`
	Evidence *Evidence           `json:"evidence,omitempty"`
}

// Evidence is the WhoIs answer a decision was based on.
type Evidence struct {
	RemoteAddr string   `json:"remote_addr,omitempty"`
	StableID   string   `json:"stable_id,omitempty"`
	NodeKey    string   `json:"node_key,omitempty"`
	UserLogin  string   `json:"user_login,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Expired    bool     `json:"expired,omitempty"`
	CapValues  []string `json:"cap_values,omitempty"`
}

// Audit appends records to a JSON-lines file. A nil *Audit discards.
type Audit struct {
	mu   sync.Mutex
	path string
}

// NewAudit returns an audit log writing to path.
func NewAudit(path string) *Audit { return &Audit{path: path} }

// Write appends one record. Errors are returned but callers typically only
// log them: auditing must not block access decisions.
func (a *Audit) Write(r AuditRecord) error {
	if a == nil {
		return nil
	}
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// Path returns the audit file location.
func (a *Audit) Path() string {
	if a == nil {
		return ""
	}
	return a.path
}
