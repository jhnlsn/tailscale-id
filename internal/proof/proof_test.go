package proof

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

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
	now := time.Unix(1700000000, 0)
	for name, priv := range map[string]any{"ed": ed, "rsa": rk} {
		k := keypair(t, priv, dir, name)
		p, err := Sign(Local([]string{filepath.Join(dir, "*.pub")}), "nC", "nS", "john", k, now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, skew := range []time.Duration{-MaxSkew, 0, MaxSkew} {
			if err := Verify(p, "nC", "nS", "john", k, now.Add(skew)); err != nil {
				t.Fatalf("%s at skew %s: %v", name, skew, err)
			}
		}
		legacy := ssh.Signature{Format: ssh.KeyAlgoRSA}
		sha1 := &Proof{Time: now.Unix(), Signature: base64.StdEncoding.EncodeToString(ssh.Marshal(&legacy))}
		if err := Verify(sha1, "nC", "nS", "john", k, now); err == nil || !strings.Contains(err.Error(), "SHA-1") {
			t.Errorf("expected legacy algorithm rejection, got %v", err)
		}
		for what, err := range map[string]error{
			"other account":  Verify(p, "nC", "nS", "other", k, now),
			"other client":   Verify(p, "nX", "nS", "john", k, now),
			"other server":   Verify(p, "nC", "nX", "john", k, now),
			"stale":          Verify(p, "nC", "nS", "john", k, now.Add(MaxSkew+time.Second)),
			"future":         Verify(p, "nC", "nS", "john", k, now.Add(-MaxSkew-time.Second)),
			"missing":        Verify(nil, "nC", "nS", "john", k, now),
			"invalid base64": Verify(&Proof{Time: now.Unix(), Signature: "!"}, "nC", "nS", "john", k, now),
			"garbage":        Verify(&Proof{Time: now.Unix(), Signature: "AAAA"}, "nC", "nS", "john", k, now),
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
	p, _ := Sign(Local([]string{filepath.Join(dir, "a.pub")}), "nC", "nS", "john", k1, now)
	if Verify(p, "nC", "nS", "john", k2, now) == nil {
		t.Fatal("proof accepted for a different key")
	}
	if _, err := Sign(Local(nil), "nC", "nS", "john", k2, now); err == nil {
		t.Fatal("signed without a private key")
	}
}

func TestLocalAgentAndFileFallback(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir) // Use a short socket path even when TMPDIR is long.
	t.Setenv("SSH_AUTH_SOCK", "agent.sock")
	ln, err := net.Listen("unix", "agent.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	keys := agent.NewKeyring()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = agent.ServeAgent(keys, conn)
			conn.Close()
		}
	}()
	agentKey := keypair(t, priv, dir, "agent-only")
	if err := os.Remove("agent-only"); err != nil {
		t.Fatal(err)
	}
	_, filePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fileKey := keypair(t, filePriv, dir, "file")
	now := time.Now()
	find := Local([]string{"*.pub"})
	for _, k := range []sshkeys.Key{agentKey, fileKey} {
		p, err := Sign(find, "a", "b", "ops", k, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(p, "a", "b", "ops", k, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := keys.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(find, "a", "b", "ops", agentKey, now); err == nil {
		t.Fatal("signed with a mismatched private key")
	}
}
