// Package proof lets a client show that it holds the private key for a login
// key it publishes, so a node can't register a public key it merely copied.
//
// The client signs a message bound to both node IDs, the account and the current time;
// the server checks the signature against the published key. Proofs are
// optional: the tailnet already authenticates which node is connecting.
package proof

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
)

// MaxSkew is how far a proof's timestamp may be from the verifier's clock.
const MaxSkew = 5 * time.Minute

// Proof is a signature over Message.
type Proof struct {
	Time      int64  `json:"time"`
	Signature string `json:"signature"` // base64 SSH wire-format signature
}

// Message is what gets signed. It names both nodes so a proof made for one
// server can't be replayed to another or by another client.
func Message(clientID, serverID, account string, key sshkeys.Key, unix int64) []byte {
	return []byte(fmt.Sprintf("tsid-proof-v2\n%s\n%s\n%s\n%d\n%s %s\n", clientID, serverID, account, unix, key.Type, key.Data))
}

// Signer returns a signer for the public key, or an error if none is
// available.
type Signer func(key sshkeys.Key) (ssh.Signer, func(), error)

// Sign produces a proof for key.
func Sign(find Signer, clientID, serverID, account string, key sshkeys.Key, now time.Time) (*Proof, error) {
	s, done, err := find(key)
	if err != nil {
		return nil, err
	}
	defer done()
	unix := now.Unix()
	msg := Message(clientID, serverID, account, key, unix)
	var sig *ssh.Signature
	// Never produce SHA-1 RSA signatures.
	if as, ok := s.(ssh.AlgorithmSigner); ok && key.Type == ssh.KeyAlgoRSA {
		sig, err = as.SignWithAlgorithm(nil, msg, ssh.KeyAlgoRSASHA256)
	} else {
		sig, err = s.Sign(nil, msg)
	}
	if err != nil {
		return nil, err
	}
	return &Proof{Time: unix, Signature: base64.StdEncoding.EncodeToString(ssh.Marshal(sig))}, nil
}

// Verify checks p against key.
func Verify(p *Proof, clientID, serverID, account string, key sshkeys.Key, now time.Time) error {
	if p == nil {
		return errors.New("no proof of possession")
	}
	if d := now.Sub(time.Unix(p.Time, 0)); d > MaxSkew || d < -MaxSkew {
		return fmt.Errorf("proof timestamp is %s off; check both clocks", d.Round(time.Second))
	}
	raw, err := base64.StdEncoding.DecodeString(p.Signature)
	if err != nil {
		return errors.New("proof signature is not base64")
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil {
		return errors.New("proof signature is malformed")
	}
	if sig.Format == ssh.KeyAlgoRSA {
		return errors.New("SHA-1 RSA signatures are not accepted")
	}
	pk, err := key.Public()
	if err != nil {
		return err
	}
	if err := pk.Verify(Message(clientID, serverID, account, key, p.Time), &sig); err != nil {
		return errors.New("proof signature does not verify")
	}
	return nil
}

// Local finds signers on this machine: first ssh-agent (SSH_AUTH_SOCK),
// then an unencrypted private key file next to one of the public key paths.
func Local(pubPaths []string) Signer {
	return func(key sshkeys.Key) (ssh.Signer, func(), error) {
		want, err := key.Public()
		if err != nil {
			return nil, nil, err
		}
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if conn, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
				signers, err := agent.NewClient(conn).Signers()
				if err == nil {
					for _, s := range signers {
						if bytes.Equal(s.PublicKey().Marshal(), want.Marshal()) {
							return s, func() { conn.Close() }, nil
						}
					}
				}
				conn.Close()
			}
		}
		for _, p := range pubPaths {
			matches, _ := filepath.Glob(p)
			for _, m := range matches {
				priv, ok := strings.CutSuffix(m, ".pub")
				if !ok {
					continue
				}
				data, err := os.ReadFile(priv)
				if err != nil {
					continue
				}
				s, err := ssh.ParsePrivateKey(data)
				if err != nil {
					continue // passphrase-protected: needs ssh-agent
				}
				if bytes.Equal(s.PublicKey().Marshal(), want.Marshal()) {
					return s, func() {}, nil
				}
			}
		}
		return nil, nil, errors.New("private key not available: add it to ssh-agent")
	}
}
