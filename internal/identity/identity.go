// Package identity owns the dedicated per-client OpenSSH identity.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/jhnlsn/tailscale-id/internal/store"
)

func PublicPath(home string) string { return filepath.Join(home, ".ssh", "tsid", "id_ed25519.pub") }

// Ensure never replaces an existing key on install. Rotation only operates
// on a matching, tsid-managed pair in a private, user-owned directory.
func Ensure(home string, rotate bool) (string, error) {
	pub := PublicPath(home)
	dir := filepath.Dir(pub)
	priv := filepath.Join(dir, "id_ed25519")
	if !rotate {
		if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
			return "", err
		}
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return "", fmt.Errorf("%s must be a private directory owned by this user", dir)
	}
	lock, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return "", err
	}
	var previous []byte
	fi, err := os.Lstat(priv)
	switch {
	case err == nil:
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
			return "", fmt.Errorf("unsafe private key %s", priv)
		}
		previous, err = os.ReadFile(priv)
		if err != nil {
			return "", err
		}
		signer, err := ssh.ParsePrivateKey(previous)
		if err != nil {
			return "", fmt.Errorf("cannot read existing tsid identity: %w", err)
		}
		pi, err := os.Lstat(pub)
		if err != nil || !pi.Mode().IsRegular() {
			return "", fmt.Errorf("missing or unsafe public key %s", pub)
		}
		stored, err := os.ReadFile(pub)
		if err != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 || !bytes.Equal(stored, publicLine(signer.PublicKey())) {
			return "", fmt.Errorf("refusing to replace an unrecognized or mismatched identity in %s", dir)
		}
		if !rotate {
			return ssh.FingerprintSHA256(signer.PublicKey()), nil
		}
	case !errors.Is(err, os.ErrNotExist) || rotate:
		return "", err
	default:
		if _, err := os.Lstat(pub); !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("refusing to overwrite %s", pub)
		}
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(key, "tsid")
	if err != nil {
		return "", err
	}
	pk, err := ssh.NewPublicKey(public)
	if err != nil {
		return "", err
	}
	if err = store.WriteFileAtomic(priv, pem.EncodeToMemory(block), 0600); err != nil {
		return "", err
	}
	if err = store.WriteFileAtomic(pub, publicLine(pk), 0600); err != nil {
		if previous == nil {
			return "", errors.Join(err, os.Remove(priv))
		}
		return "", errors.Join(err, store.WriteFileAtomic(priv, previous, 0600))
	}
	return ssh.FingerprintSHA256(pk), nil
}

func publicLine(pk ssh.PublicKey) []byte {
	return append(bytes.TrimSpace(ssh.MarshalAuthorizedKey(pk)), []byte(" tsid\n")...)
}
