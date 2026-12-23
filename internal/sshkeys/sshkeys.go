// Package sshkeys validates and normalises SSH public keys that cross the
// wire, so nothing a peer sends can smuggle options or extra lines into
// authorized_keys or known_hosts output.
package sshkeys

import (
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"
)

// MaxKeys is the most keys of one kind a node may present in an exchange.
const MaxKeys = 16

// Key is a validated public key in canonical form.
type Key struct {
	Type    string `json:"type"`
	Data    string `json:"data"` // base64 wire encoding
	Comment string `json:"comment,omitempty"`
}

// String returns "type data", without the comment.
func (k Key) String() string { return k.Type + " " + k.Data }

// Fingerprint returns the SHA256 fingerprint as printed by ssh-keygen -l.
func (k Key) Fingerprint() string {
	pk, err := k.Public()
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(pk)
}

// Public parses the key back into an ssh.PublicKey.
func (k Key) Public() (ssh.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(k.Data)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePublicKey(raw)
}

var allowedTypes = map[string]bool{
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoRSA:        true,
	ssh.KeyAlgoSKED25519:  true,
	ssh.KeyAlgoSKECDSA256: true,
}

// Parse validates a single public key in authorized_keys format
// ("type base64 [comment]"). Options, certificates, weak RSA keys and
// unknown algorithms are rejected. commentOverride, if non-empty, replaces
// the comment.
func Parse(line, commentOverride string) (Key, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return Key{}, errors.New("empty key")
	}
	if strings.ContainsAny(line, "\n\r\x00") {
		return Key{}, errors.New("key contains control characters")
	}
	pk, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return Key{}, fmt.Errorf("unparseable key: %v", err)
	}
	if len(options) > 0 {
		return Key{}, errors.New("key must not carry options")
	}
	if len(rest) > 0 {
		return Key{}, errors.New("only one key per entry")
	}
	if _, ok := pk.(*ssh.Certificate); ok {
		return Key{}, errors.New("certificates are not supported")
	}
	if !allowedTypes[pk.Type()] {
		return Key{}, fmt.Errorf("key type %q not allowed", pk.Type())
	}
	if pk.Type() == ssh.KeyAlgoRSA {
		if ck, ok := pk.(ssh.CryptoPublicKey); ok {
			if rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok && rk.N.BitLen() < 2048 {
				return Key{}, fmt.Errorf("RSA key too short (%d bits)", rk.N.BitLen())
			}
		}
	}
	if commentOverride != "" {
		comment = commentOverride
	}
	return Key{
		Type:    pk.Type(),
		Data:    base64.StdEncoding.EncodeToString(pk.Marshal()),
		Comment: SanitizeComment(comment),
	}, nil
}

// SanitizeComment keeps only characters that are safe in a key comment and
// truncates it.
func SanitizeComment(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '@', r == '.', r == '_', r == '-', r == ':', r == '+':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}

// ReadFiles reads public key files. Missing files are skipped, so default
// paths like ~/.ssh/id_ecdsa.pub can be listed unconditionally. Globs are
// expanded. Returned keys are de-duplicated and sorted.
func ReadFiles(paths []string) ([]Key, []error) {
	var keys []Key
	var errs []error
	seen := map[string]bool{}
	for _, p := range paths {
		matches, err := filepath.Glob(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", p, err))
			continue
		}
		for _, m := range matches {
			data, err := os.ReadFile(m)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %v", m, err))
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				k, err := Parse(line, "")
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %v", m, err))
					continue
				}
				if !seen[k.String()] {
					seen[k.String()] = true
					keys = append(keys, k)
				}
			}
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	return keys, errs
}

// DeviceKey is a public key and its intended SSH source. Neither an
// address nor a destination login can be supplied by the presenter.
type DeviceKey struct {
	SourceID string `json:"source_id"`
	Key      string `json:"key"`
}
