package store

import (
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
)

// PresentedFile contains only keys imported on this machine. Received keys
// live under the publisher's grant and are never published again.
const PresentedFile = "presented.json"

const presentedSchema = 1

type presentedFile struct {
	Schema int            `json:"schema"`
	Keys   []PresentedKey `json:"keys"`
}

// PresentedKey associates one public key with the device that can use it.
// IPs are populated exclusively by the receiving server, from its own netmap.
type PresentedKey struct {
	SourceID string       `json:"source_id"`
	Name     string       `json:"name"`
	Key      sshkeys.Key  `json:"key"`
	IPs      []netip.Addr `json:"ips,omitempty"`
	Options  []string     `json:"options,omitempty"`
}

func LoadPresented(dir string) ([]PresentedKey, error) {
	path := filepath.Join(dir, PresentedFile)
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || int(fi.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, fmt.Errorf("unsafe public key list %s", path)
	}
	var file presentedFile
	if err := readJSON(path, &file, presentedSchema); err != nil {
		return nil, err
	}
	if file.Schema != presentedSchema {
		return nil, fmt.Errorf("invalid presented key schema in %s", path)
	}
	keys := file.Keys
	if len(keys) > sshkeys.MaxKeys {
		return nil, fmt.Errorf("at most %d presented keys allowed", sshkeys.MaxKeys)
	}
	for i, p := range keys {
		k, err := sshkeys.Parse(p.Key.String(), p.Key.Comment)
		if err != nil || k.String() != p.Key.String() || p.SourceID == "" || len(p.SourceID) > 128 || len(p.IPs) != 0 || len(p.Options) != 0 {
			return nil, fmt.Errorf("invalid presented key %d in %s", i+1, path)
		}
		keys[i].Key = k
	}
	return keys, nil
}

// UpdatePresented serializes concurrent imports and removals. The agent
// reads the whole snapshot without taking the writers' lock.
func UpdatePresented(dir string, edit func([]PresentedKey) ([]PresentedKey, error)) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	keys, err := LoadPresented(dir)
	if err != nil {
		return err
	}
	keys, err = edit(keys)
	if err != nil {
		return err
	}
	if len(keys) > sshkeys.MaxKeys {
		return fmt.Errorf("at most %d presented keys allowed", sshkeys.MaxKeys)
	}
	return WriteJSON(filepath.Join(dir, PresentedFile), presentedFile{Schema: presentedSchema, Keys: keys}, 0600)
}

// Logins enumerates the effective SSH source and restrictions for each key.
// A presented key never inherits the publisher's addresses.
func (n *NodeGrant) Logins() iter.Seq[PresentedKey] {
	return func(yield func(PresentedKey) bool) {
		for _, k := range n.Keys {
			if !yield(PresentedKey{SourceID: n.StableID, Name: n.Name, IPs: n.IPs, Key: k, Options: n.Users[n.Account]}) {
				return
			}
		}
		for _, k := range n.Presented {
			if !yield(k) {
				return
			}
		}
	}
}
