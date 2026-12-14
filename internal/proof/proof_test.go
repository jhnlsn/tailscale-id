package proof

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
)

func keypair(t *testing.T, priv any, dir, name string) sshkeys.Key {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(blk), 0o600)
	line := ssh.MarshalAuthorizedKey(signer.PublicKey())
	os.WriteFile(filepath.Join(dir, name+".pub"), line, 0o644)
	k, err := sshkeys.Parse(string(line), "")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignVerify(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now()
	for name, priv := range map[string]any{"ed": ed, "rsa": rk} {
		k := keypair(t, priv, dir, name)
		p, err := Sign(Local([]string{filepath.Join(dir, "*.pub")}), "nC", "nS", k, now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := Verify(p, "nC", "nS", k, now.Add(time.Minute)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for what, err := range map[string]error{
			"other client": Verify(p, "nX", "nS", k, now),
			"other server": Verify(p, "nC", "nX", k, now),
			"stale":        Verify(p, "nC", "nS", k, now.Add(time.Hour)),
			"future":       Verify(p, "nC", "nS", k, now.Add(-time.Hour)),
			"missing":      Verify(nil, "nC", "nS", k, now),
			"garbage":      Verify(&Proof{Time: now.Unix(), Signature: "AAAA"}, "nC", "nS", k, now),
		} {
			if err == nil {
				t.Errorf("%s: %s accepted", name, what)
			}
		}
	}
	// A proof made with one key doesn't verify for another.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	k1 := keypair(t, ed, dir, "a")
	k2 := keypair(t, other, t.TempDir(), "b")
	p, _ := Sign(Local([]string{filepath.Join(dir, "a.pub")}), "nC", "nS", k1, now)
	if Verify(p, "nC", "nS", k2, now) == nil {
		t.Fatal("proof accepted for a different key")
	}
	if _, err := Sign(Local(nil), "nC", "nS", k2, now); err == nil {
		t.Fatal("signed without a private key")
	}
}
