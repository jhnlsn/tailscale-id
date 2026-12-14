package store

import (
	"bufio"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/policy"
)

func TestGrantsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, GrantsFile)
	g, err := LoadGrants(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes) != 0 {
		t.Fatal("expected empty state")
	}
	now := time.Now().UTC().Truncate(time.Second)
	g.Heartbeat = now
	g.Nodes["n1"] = &NodeGrant{
		StableID: "n1", Name: "laptop",
		IPs:   []netip.Addr{netip.MustParseAddr("100.64.0.1")},
		Users: policy.Grant{"ops": {"no-pty"}},
	}
	if err := WriteJSON(p, g, 0o640); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
	g2, err := LoadGrants(p)
	if err != nil {
		t.Fatal(err)
	}
	if !g2.Heartbeat.Equal(now) || g2.Nodes["n1"].Users["ops"][0] != "no-pty" {
		t.Fatalf("round trip mismatch: %+v", g2)
	}
	// No temp files left behind.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
}

func TestCorruptStateIsAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), GrantsFile)
	os.WriteFile(p, []byte(`{"nodes":`), 0o600)
	if _, err := LoadGrants(p); err == nil {
		t.Fatal("corrupt state accepted")
	}
}

// A crash between writing the temp file and renaming it must leave the old
// state intact and readable.
func TestAtomicWriteCrashLeavesOldState(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, GrantsFile)
	old := &Grants{Schema: 1, Heartbeat: time.Unix(100, 0).UTC(), Nodes: map[string]*NodeGrant{}}
	if err := WriteJSON(p, old, 0o640); err != nil {
		t.Fatal(err)
	}
	// Simulate the crash: a half-written temp file exists next to the state.
	os.WriteFile(filepath.Join(dir, ".state.json.tmp-123"), []byte(`{"heart`), 0o640)
	g, err := LoadGrants(p)
	if err != nil {
		t.Fatal(err)
	}
	if !g.Heartbeat.Equal(old.Heartbeat) {
		t.Fatal("old state not intact")
	}
	// Writing into a read-only directory fails without touching the file.
	if os.Getuid() != 0 {
		os.Chmod(dir, 0o500)
		defer os.Chmod(dir, 0o700)
		if err := WriteJSON(p, &Grants{}, 0o640); err == nil {
			t.Fatal("write into read-only dir succeeded")
		}
		g, err = LoadGrants(p)
		if err != nil || !g.Heartbeat.Equal(old.Heartbeat) {
			t.Fatal("state damaged by failed write")
		}
	}
}

func TestFresh(t *testing.T) {
	now := time.Now()
	cases := []struct {
		hb   time.Time
		want bool
	}{
		{time.Time{}, false},
		{now, true},
		{now.Add(-9 * time.Minute), true},
		{now.Add(-11 * time.Minute), false},
		{now.Add(30 * time.Second), true},
		{now.Add(5 * time.Minute), false},
	}
	for _, c := range cases {
		if got := Fresh(c.hb, now, 10*time.Minute); got != c.want {
			t.Errorf("Fresh(%v) = %v", now.Sub(c.hb), got)
		}
	}
}

func TestAudit(t *testing.T) {
	p := filepath.Join(t.TempDir(), AuditFile)
	a := NewAudit(p)
	a.Write(AuditRecord{Event: EventGrantAdded, Node: "n1"})
	a.Write(AuditRecord{Event: EventGrantDropped, Node: "n1", Reason: "left tailnet"})
	f, _ := os.Open(p)
	defer f.Close()
	var events []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		var r AuditRecord
		if err := json.Unmarshal(s.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		events = append(events, r.Event)
	}
	if strings.Join(events, ",") != "grant_added,grant_dropped" {
		t.Fatalf("events %v", events)
	}
	var nilAudit *Audit
	if err := nilAudit.Write(AuditRecord{}); err != nil {
		t.Fatal(err)
	}
}
