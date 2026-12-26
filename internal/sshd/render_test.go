package sshd

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
)

const k1 = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func grants(now time.Time) *store.Grants {
	return &store.Grants{
		Heartbeat: now,
		Nodes: map[string]*store.NodeGrant{
			"nB": {StableID: "nB", Account: "deploy", Name: "laptop",
				IPs:       []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd7a:115c:a1e0::2")},
				Users:     policy.Grant{"ops": {}, "deploy": {"no-agent-forwarding", "no-pty"}},
				Keys:      []sshkeys.Key{{Type: "ssh-ed25519", Data: k1, Comment: "me"}},
				Rechecked: now, Expires: now.Add(time.Hour)},
			"nA": {StableID: "nA", Name: "ci runner",
				IPs:       []netip.Addr{netip.MustParseAddr("100.64.0.3")},
				Users:     policy.Grant{"deploy": {}},
				Keys:      []sshkeys.Key{{Type: "ssh-ed25519", Data: k1}},
				Rechecked: now, Expires: now.Add(-time.Second)}, // expired
		},
	}
}

func TestAuthorizedKeys(t *testing.T) {
	now := time.Now()
	g := grants(now)
	var b bytes.Buffer
	n, err := AuthorizedKeys(&b, g, "deploy", now, 10*time.Minute)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	want := `from="100.64.0.2,fd7a:115c:a1e0::2",no-agent-forwarding,no-pty ssh-ed25519 ` + k1 + " tsid:laptop:nB\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}

	b.Reset()
	AuthorizedKeys(&b, g, "ops", now, 10*time.Minute)
	if b.Len() != 0 {
		t.Fatal("another account received deploy's key")
	}
	g.Nodes["nB"].Account = ""
	if n, _ := AuthorizedKeys(&b, g, "deploy", now, 10*time.Minute); n != 0 {
		t.Fatal("unscoped legacy key accepted")
	}

	b.Reset()
	if n, _ := AuthorizedKeys(&b, g, "root", now, 10*time.Minute); n != 0 {
		t.Fatal("root got keys")
	}
}

func TestAuthorizedKeysFailsClosed(t *testing.T) {
	now := time.Now()
	g := grants(now.Add(-11 * time.Minute))
	var b bytes.Buffer
	n, err := AuthorizedKeys(&b, g, "ops", now, 10*time.Minute)
	if err == nil || n != 0 || b.Len() != 0 {
		t.Fatalf("stale state produced output: n=%d err=%v out=%q", n, err, b.String())
	}
	g.Heartbeat = time.Time{}
	if n, err := AuthorizedKeys(&b, g, "ops", now, 10*time.Minute); err == nil || n != 0 {
		t.Fatal("missing heartbeat produced output")
	}
}

func TestCommentSanitized(t *testing.T) {
	c := Comment(&store.NodeGrant{StableID: "n\"1", Name: "a b\nc"})
	if strings.ContainsAny(c, " \"\n") {
		t.Fatalf("comment %q", c)
	}
}

func TestAuthorizedKeysExtraSources(t *testing.T) {
	now := time.Now()
	var b bytes.Buffer
	if _, err := AuthorizedKeys(&b, grants(now), "deploy", now, time.Hour, "127.0.0.1", "::1"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), `from="100.64.0.2,fd7a:115c:a1e0::2,127.0.0.1,::1",`) {
		t.Fatalf("%q", b.String())
	}
}

func TestParseVersion(t *testing.T) {
	for _, tc := range []struct {
		banner       string
		major, minor int
		ok           bool
	}{
		{"OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13", 9, 6, true},
		{"OpenSSH_for_Windows_8.10", 8, 10, true},
		{"OpenSSL 3.0.13", 0, 0, false},
		{"OpenSSH_9", 0, 0, false},
	} {
		if major, minor, ok := ParseVersion(tc.banner); major != tc.major || minor != tc.minor || ok != tc.ok {
			t.Errorf("%q: got %d.%d, ok=%v", tc.banner, major, minor, ok)
		}
	}
}
