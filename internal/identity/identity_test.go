package identity

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestLifecycle(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"id_ed25519", "id_ed25519.pub", "id_ecdsa.pub"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("untouched"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	first, err := Ensure(home, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, rotate := range []bool{false, true} {
		fp, err := Ensure(home, rotate)
		if err != nil || (fp != first) != rotate {
			t.Fatalf("rotate=%t fingerprint=%s error=%v", rotate, fp, err)
		}
		path := strings.TrimSuffix(PublicPath(home), ".pub")
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("private key permissions %v %v", fi, err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != fp {
			t.Fatal("bad private key")
		}
		pub, err := os.ReadFile(PublicPath(home))
		if err != nil || !bytes.Equal(pub, publicLine(signer.PublicKey())) {
			t.Fatal("bad public key")
		}
	}
	for _, name := range []string{"id_ed25519", "id_ed25519.pub", "id_ecdsa.pub"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(data) != "untouched" {
			t.Errorf("existing key %s changed", name)
		}
	}
}

func TestRefuseUnmanagedIdentity(t *testing.T) {
	home := t.TempDir()
	if _, err := Ensure(home, false); err != nil {
		t.Fatal(err)
	}
	pub := PublicPath(home)
	if err := os.WriteFile(pub, []byte("unrecognized"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, rotate := range []bool{false, true} {
		if _, err := Ensure(home, rotate); err == nil {
			t.Fatal("accepted mismatched keys")
		}
	}
	if raw, _ := os.ReadFile(pub); string(raw) != "unrecognized" {
		t.Fatal("overwrote existing file")
	}
}

func TestUnsafeIdentityIsPreserved(t *testing.T) {
	if _, err := Ensure(t.TempDir(), true); err == nil {
		t.Fatal("rotated a missing identity")
	}
	for _, tc := range []struct {
		name   string
		change func(pub, priv string) error
	}{
		{"public directory", func(pub, priv string) error { return os.Chmod(filepath.Dir(pub), 0755) }},
		{"public private key", func(pub, priv string) error { return os.Chmod(priv, 0644) }},
		{"unreadable key", func(pub, priv string) error { return os.WriteFile(priv, []byte("not a key"), 0600) }},
		{"missing private key", func(pub, priv string) error { return os.Remove(priv) }},
		{"missing public key", func(pub, priv string) error { return os.Remove(pub) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if _, err := Ensure(home, false); err != nil {
				t.Fatal(err)
			}
			pub := PublicPath(home)
			priv := strings.TrimSuffix(pub, ".pub")
			if err := tc.change(pub, priv); err != nil {
				t.Fatal(err)
			}
			read := func(path string) []byte {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				return b
			}
			originalPub, originalPriv := read(pub), read(priv)
			for _, rotate := range []bool{false, true} {
				if _, err := Ensure(home, rotate); err == nil {
					t.Fatalf("unsafe identity accepted, rotate=%v", rotate)
				}
				if !bytes.Equal(originalPub, read(pub)) || !bytes.Equal(originalPriv, read(priv)) {
					t.Fatal("refusal changed identity files")
				}
			}
		})
	}
}
