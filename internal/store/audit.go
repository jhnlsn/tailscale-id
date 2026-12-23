package store

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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

// MaxLogBytes is the size at which a log is moved to a single ".1" file, so
// each log takes at most about twice this much space.
const MaxLogBytes = 10 << 20

// Audit appends records to a JSON-lines file. A nil *Audit discards.
type Audit struct {
	mu   sync.Mutex
	path string
	max  int64
}

// NewAudit returns an audit log writing to path.
func NewAudit(path string) *Audit { return &Audit{path: path, max: MaxLogBytes} }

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
	if fi, err := os.Stat(a.path); err == nil && fi.Size()+int64(len(line)) >= a.max {
		if err := os.Rename(a.path, a.path+".1"); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// TrimLog empties f, which must be open for appending at path, once it reaches
// max bytes, keeping its contents in path+".1". It is for a file that another
// process opened for us, as launchd does, where renaming would not help. It
// does nothing if f is some other file.
func TrimLog(f *os.File, path string, max int64) error {
	open, err := f.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(path)
	if err != nil || !named.Mode().IsRegular() || !os.SameFile(open, named) || open.Size() < max {
		return nil
	}
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tsid-log-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, src)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path+".1"); err != nil {
		return err
	}
	return f.Truncate(0)
}

// Path returns the audit file location.
func (a *Audit) Path() string {
	if a == nil {
		return ""
	}
	return a.path
}
