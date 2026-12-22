package sshd

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/sys"
)

func TestManagedKeys(t *testing.T) {
	now := time.Now()
	home := t.TempDir()
	if err := Prepare(home); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".ssh", "authorized_keys")
	const manual = "# personal key\r\nssh-ed25519 manual\n\n# no trailing newline"
	if err := os.WriteFile(path, []byte(manual), 0600); err != nil {
		t.Fatal(err)
	}
	g := grants(now)
	syncKeys := func(login string) string {
		t.Helper()
		if err := Sync(home, login, g, 10*time.Minute); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, ttl := range []time.Duration{time.Hour, 2 * time.Minute} {
		g.Nodes["nB"].Expires = now.Add(ttl)
		got := syncKeys("deploy")
		until := now.Add(min(ttl, 10*time.Minute)).In(systemZone()).Format("20060102150405")
		if !strings.Contains(got, "expiry-time=\""+until+"\"") || !strings.Contains(got, "from=\"100.64.0.2,fd7a:115c:a1e0::2\",no-agent-forwarding,no-pty,") || strings.Count(got, k1) != 1 || !strings.HasSuffix(got, manual) || got != syncKeys("deploy") {
			t.Fatal(got)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
			t.Fatal(fi, err)
		}
	}
	for _, which := range []string{"other login", "shadow", "expired", "stale", "unverified", "revoked", "uninstall"} {
		g = grants(now)
		syncKeys("deploy")
		login := "deploy"
		switch which {
		case "other login":
			login = "ops"
		case "shadow":
			g.Shadow = true
		case "expired":
			g.Nodes["nB"].Expires = now.Add(-time.Second)
		case "stale":
			g.Heartbeat = now.Add(-time.Hour)
		case "unverified":
			g.Nodes["nB"].Rechecked = now.Add(-11 * time.Minute)
		case "revoked":
			delete(g.Nodes, "nB")
		case "uninstall":
			g = nil
		}
		if got := syncKeys(login); got != manual {
			t.Fatalf("%s: %q", which, got)
		}
	}
}

// writeZone stores a time zone with a fixed UTC offset, in TZif format.
func writeZone(t *testing.T, path string, offset time.Duration) {
	t.Helper()
	b := append([]byte("TZif"), make([]byte, 16)...)
	for _, n := range []uint32{0, 0, 0, 0, 1, 4} { // one zone, a 4-byte name
		b = binary.BigEndian.AppendUint32(b, n)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(int32(offset/time.Second)))
	b = append(b, 0, 0, 'T', 'S', 'T', 0)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// sshd reads expiry-time in the machine's current zone. A laptop can change
// zone while the agent runs, so each write must use the zone of that moment.
func TestExpiryFollowsTimeZoneChange(t *testing.T) {
	old := localtimePath
	t.Cleanup(func() { localtimePath = old })
	localtimePath = filepath.Join(t.TempDir(), "localtime")

	home, now := t.TempDir(), time.Now()
	for _, hours := range []int{-6, -4, 9} {
		offset := time.Duration(hours) * time.Hour
		writeZone(t, localtimePath, offset)
		if err := Sync(home, "deploy", grants(now), 10*time.Minute); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
		if err != nil {
			t.Fatal(err)
		}
		want := now.UTC().Add(10*time.Minute + offset).Format("20060102150405")
		if !strings.Contains(string(got), `expiry-time="`+want+`"`) {
			t.Fatalf("UTC%+d: want expiry %s in\n%s", hours, want, got)
		}
	}
}

func TestUnsafeSSHFile(t *testing.T) {
	for _, which := range []string{"symlink", "hardlink", "writable", "duplicate", "unmatched", "incomplete"} {
		t.Run(which, func(t *testing.T) {
			home := t.TempDir()
			if err := Prepare(home); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(home, ".ssh", "authorized_keys")
			original := "test"
			switch which {
			case "duplicate":
				original = strings.Repeat(sys.BeginMarker+"\n"+sys.EndMarker+"\n", 2)
			case "unmatched":
				original = sys.EndMarker
			case "incomplete":
				original = sys.BeginMarker
			}
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch which {
			case "hardlink":
				err = os.Link(path, path+".other")
			case "symlink":
				if err = os.Rename(path, path+".other"); err == nil {
					err = os.Symlink(path+".other", path)
				}
			case "writable":
				err = os.Chmod(path, 0666)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := Sync(home, "deploy", grants(time.Now()), time.Minute); err == nil {
				t.Fatal("unsafe update")
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != original {
				t.Fatal(string(data), err)
			}
		})
	}
}
func TestOnlyOneWriter(t *testing.T) {
	home := t.TempDir()
	lock, err := LockAgent(home)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if another, err := LockAgent(home); err == nil {
		another.Close()
		t.Fatal("concurrent agent")
	}
}
