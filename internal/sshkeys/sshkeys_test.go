package sshkeys

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// NewTestKey returns a fresh ed25519 public key line.
func newTestKey(t testing.TB, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " " + comment
}

func TestParse(t *testing.T) {
	line := newTestKey(t, "me@laptop")
	k, err := Parse(line, "")
	if err != nil {
		t.Fatal(err)
	}
	if k.Type != "ssh-ed25519" || k.Comment != "me@laptop" {
		t.Fatalf("got %+v", k)
	}
	if !strings.HasPrefix(k.Fingerprint(), "SHA256:") {
		t.Fatalf("fingerprint %q", k.Fingerprint())
	}

	bad := []string{
		"",
		`no-pty ` + line,
		line + "\n" + line,
		"ssh-ed25519 AAAA",
		"ssh-dss AAAAB3NzaC1kc3MAAACBAP",
	}
	for _, b := range bad {
		if _, err := Parse(b, ""); err == nil {
			t.Errorf("Parse(%q) accepted", b)
		}
	}
}

func TestParseRejectsShortRSA(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := ssh.NewPublicKey(&priv.PublicKey)
	if _, err := Parse(string(ssh.MarshalAuthorizedKey(pk)), ""); err == nil {
		t.Fatal("1024-bit RSA accepted")
	}
}

func TestSanitizeComment(t *testing.T) {
	if got := SanitizeComment("a b,\"c\"\n" + strings.Repeat("x", 200)); strings.ContainsAny(got, " ,\"\n") || len(got) > 64 {
		t.Fatalf("SanitizeComment = %q", got)
	}
}

func TestReadFiles(t *testing.T) {
	dir := t.TempDir()
	l1, l2 := newTestKey(t, "one"), newTestKey(t, "two")
	os.WriteFile(filepath.Join(dir, "a.pub"), []byte(l1+"\n# comment\n\n"+l2+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.pub"), []byte(l1+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "c.pub"), []byte("garbage\n"), 0o644)
	keys, errs := ReadFiles([]string{filepath.Join(dir, "*.pub"), filepath.Join(dir, "missing.pub")})
	if len(keys) != 2 {
		t.Fatalf("keys = %d, want 2", len(keys))
	}
	if len(errs) != 1 {
		t.Fatalf("errs = %v", errs)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(newTestKey(f, "x"))
	f.Add("ssh-rsa AAAA comment")
	f.Fuzz(func(t *testing.T, s string) {
		k, err := Parse(s, "")
		if err != nil {
			return
		}
		if strings.ContainsAny(k.String()+k.Comment, "\n\r\x00,\" ") && strings.ContainsAny(k.Comment, "\n\r\x00,\" ") {
			t.Fatalf("unsafe key %+v", k)
		}
		if strings.ContainsAny(k.Data, " \n") {
			t.Fatalf("unsafe data %q", k.Data)
		}
	})
}
