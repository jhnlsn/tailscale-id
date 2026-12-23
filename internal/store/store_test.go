package store

import (
	"bufio"
	"encoding/json"
	"fmt"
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

func TestStateSchemaCompatibility(t *testing.T) {
	for _, tc := range []struct {
		file string
		load func(string) error
		max  int
	}{
		{GrantsFile, func(p string) error { _, err := LoadGrants(p); return err }, GrantSchemaVersion},
		{HostsFile, func(p string) error { _, err := LoadHosts(p); return err }, SchemaVersion},
	} {
		t.Run(tc.file, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.file)
			for _, obj := range []map[string]any{{}, {"schema": 1}, {"schema": tc.max, "extra": true}} {
				if err := WriteJSON(path, obj, 0600); err != nil {
					t.Fatal(err)
				}
				if err := tc.load(path); err != nil {
					t.Fatalf("supported state %v: %v", obj, err)
				}
			}
			// Even if the format changed, tell the user which file needs a newer reader.
			next := map[string]any{"schema": tc.max + 1, "heartbeat": false}
			if err := WriteJSON(path, next, 0600); err != nil {
				t.Fatal(err)
			}
			if err := tc.load(path); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "upgrade tsid") {
				t.Fatalf("expected a schema upgrade error for %s, got %v", path, err)
			}
		})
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

func TestAuditSizeIsBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), AuditFile)
	a := NewAudit(p)
	a.max = 2000
	for i := range 200 {
		if err := a.Write(AuditRecord{Event: EventRejected, Node: fmt.Sprintf("n%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	var last string
	for _, name := range []string{p + ".1", p} {
		data, err := os.ReadFile(name)
		if err != nil || len(data) == 0 || len(data) > 2000 {
			t.Fatalf("%s: %d bytes, %v", name, len(data), err)
		}
		for line := range strings.Lines(string(data)) {
			var r AuditRecord
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("torn record %q: %v", line, err)
			}
			last = r.Node
		}
	}
	if last != "n199" {
		t.Fatalf("newest record is %s", last)
	}
	if files, _ := os.ReadDir(filepath.Dir(p)); len(files) != 2 {
		t.Fatalf("%d files, want 2", len(files))
	}
}

func TestTrimLog(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, AgentLogFile)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }

	f.WriteString("small\n")
	if err := TrimLog(f, p, 100); err != nil || read(p) != "small\n" {
		t.Fatalf("trimmed early: %q %v", read(p), err)
	}
	long := strings.Repeat("x", 200) + "\n"
	f.WriteString(long)
	// Output sent anywhere else is not ours to touch.
	if err := TrimLog(f, filepath.Join(dir, "other.log"), 100); err != nil || read(p) != "small\n"+long {
		t.Fatalf("trimmed a file that isn't the agent log: %v", err)
	}
	if err := TrimLog(f, p, 100); err != nil {
		t.Fatal(err)
	}
	f.WriteString("after\n")
	if read(p) != "after\n" || read(p+".1") != "small\n"+long {
		t.Fatalf("log %q, previous %q", read(p), read(p+".1"))
	}
}

func TestStateOrdering(t *testing.T) {
	ng := &Grants{Nodes: map[string]*NodeGrant{
		"a:ops": {Name: "web", StableID: "a", Account: "ops"},
		"a:dev": {Name: "web", StableID: "a", Account: "dev"},
		"b:dev": {Name: "web", StableID: "b", Account: "dev"},
		"c:ops": {Name: "db", StableID: "c", Account: "ops"},
	}}
	var got []string
	for _, n := range ng.SortedNodes() {
		got = append(got, n.StableID+":"+n.Account)
	}
	if strings.Join(got, ",") != "c:ops,a:dev,a:ops,b:dev" {
		t.Errorf("grant order: %v", got)
	}
	h := &Hosts{Hosts: map[string]*HostEntry{
		"a": {StableID: "a", Names: []string{"web"}},
		"b": {StableID: "b"},
		"c": {StableID: "c", Names: []string{"db"}},
	}}
	got = nil
	for _, e := range h.SortedHosts() {
		got = append(got, e.StableID)
	}
	if strings.Join(got, ",") != "b,c,a" {
		t.Errorf("host order: %v", got)
	}
}

func TestStateWriteFailures(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "existing")
	if err := os.Mkdir(dest, 0700); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(dest, &Hosts{}, 0600); err == nil {
		t.Fatal("replaced a directory")
	}
	if err := WriteJSON(filepath.Join(dir, "bad"), make(chan int), 0600); err == nil {
		t.Fatal("wrote invalid JSON")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || !files[0].IsDir() {
		t.Fatalf("failed writes left files: %v, %v", files, err)
	}
}

func TestAuditRotationFailure(t *testing.T) {
	a := NewAudit(filepath.Join(t.TempDir(), AuditFile))
	a.max = 1
	if err := a.Write(AuditRecord{Event: EventGrantAdded}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(a.Path()+".1", 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.Write(AuditRecord{Event: EventGrantDropped}); err == nil {
		t.Fatal("rotation failure ignored")
	}
	data, err := os.ReadFile(a.Path())
	var r AuditRecord
	if err != nil || json.Unmarshal(data, &r) != nil || r.Event != EventGrantAdded {
		t.Fatalf("lost previous record: %s, %v", data, err)
	}
}
