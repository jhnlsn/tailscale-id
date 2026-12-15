package sshclient

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
)

const k1 = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func hosts() *store.Hosts {
	return &store.Hosts{Hosts: map[string]*store.HostEntry{
		"s1": {StableID: "s1", Names: []string{"web", "web.example.ts.net", "100.64.0.9", "fd7a:115c:a1e0::9"},
			HostKeys: []sshkeys.Key{{Type: "ssh-ed25519", Data: k1}}},
		"s2": {StableID: "s2", Names: []string{"db", "evil name,*"},
			HostKeys: []sshkeys.Key{{Type: "ssh-ed25519", Data: k1}}},
	}}
}

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"Web.Example.TS.net.":    "web.example.ts.net",
		"[100.64.0.9]:2222":      "100.64.0.9",
		"[fd7a:115c:a1e0::9]:22": "fd7a:115c:a1e0::9",
		"web":                    "web",
	} {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKnownHosts(t *testing.T) {
	h := hosts()
	for q, pat := range map[string]string{
		"web":                    "web",
		"WEB.example.ts.net":     "web.example.ts.net",
		"100.64.0.9":             "100.64.0.9",
		"[100.64.0.9]:22":        "100.64.0.9",
		"[web]:2222":             "[web]:2222",
		"[fd7a:115c:a1e0::9]:22": "fd7a:115c:a1e0::9",
	} {
		var b bytes.Buffer
		if n := KnownHosts(&b, []*store.Hosts{h}, q); n != 1 {
			t.Fatalf("%s: n=%d", q, n)
		}
		want := pat + " ssh-ed25519 " + k1 + "\n"
		if b.String() != want {
			t.Fatalf("%s: got %q want %q", q, b.String(), want)
		}
	}
	for _, bad := range []string{"[web]:22x", "[web", "[a,b]:22"} {
		var b bytes.Buffer
		if n := KnownHosts(&b, []*store.Hosts{h}, bad); n != 0 {
			t.Fatalf("%s rendered %q", bad, b.String())
		}
	}
	// The managed file (no query) lists every name.
	var all bytes.Buffer
	KnownHosts(&all, []*store.Hosts{h}, "")
	if !strings.Contains(all.String(), "web,web.example.ts.net,100.64.0.9,fd7a:115c:a1e0::9 ssh-ed25519") {
		t.Fatalf("managed file %q", all.String())
	}
	var b bytes.Buffer
	if n := KnownHosts(&b, []*store.Hosts{h}, "unknown"); n != 0 {
		t.Fatal("unknown host matched")
	}
	b.Reset()
	KnownHosts(&b, []*store.Hosts{h, h, nil}, "")
	if strings.Contains(b.String(), "evil") || strings.Contains(b.String(), "*") {
		t.Fatalf("unsafe name rendered: %q", b.String())
	}
	if strings.Count(b.String(), "\n") != 2 {
		t.Fatalf("duplicates not removed: %q", b.String())
	}
}

func TestIdentitySelection(t *testing.T) {
	var b bytes.Buffer
	IdentityHosts(&b, hosts())
	if strings.Contains(b.String(), "evil") || strings.Contains(b.String(), "*") {
		t.Fatal(b.String())
	}
	config := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(config, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"web", "100.64.0.9", "unrelated.invalid"} {
		out, err := exec.Command("ssh", "-G", "-F", config, host).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		managed := strings.Contains(string(out), "/tsid/id_ed25519")
		if managed != (host != "unrelated.invalid") || (managed && (strings.Contains(string(out), ".ssh/id_ed25519") || !strings.Contains(string(out), "identitiesonly yes"))) {
			t.Fatalf("unexpected identity selection: %s", out)
		}
	}
}
