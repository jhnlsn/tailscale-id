package sshd

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/sys"
)

// localtimePath holds the machine's time zone. Tests replace it.
var localtimePath = "/etc/localtime"

// systemZone reads the machine's time zone, ignoring a user's TZ override.
// Do not cache it: the zone can change while the agent runs, and sshd would
// then expire keys hours early or late.
func systemZone() *time.Location {
	data, err := os.ReadFile(localtimePath)
	if err == nil {
		if z, err := time.LoadLocationFromTZData("local", data); err == nil {
			return z
		}
	}
	return time.UTC
}

// Prepare validates each component before creating anything beneath it.
func Prepare(home string) error {
	if !filepath.IsAbs(home) {
		return errors.New("missing login home")
	}
	dir := home
	for _, part := range []string{".ssh", "tsid"} {
		dir = filepath.Join(dir, part)
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() || !safeOwner(info) || part == "tsid" && info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("unsafe SSH directory %s", dir)
		}
	}
	return nil
}

// LockAgent excludes another writer, including uninstall, for the login.
func LockAgent(home string) (*os.File, error) {
	if err := Prepare(home); err != nil {
		return nil, err
	}
	dir := filepath.Join(home, ".ssh", "tsid")
	f, err := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another tsid agent may be running: %w", err)
	}
	return f, nil
}

// Sync writes only active grants for this login. No write is performed for
// an empty set unless a previously managed section must be removed.
func Sync(home, login string, g *store.Grants, maxAge time.Duration, extra ...string) error {
	if !filepath.IsAbs(home) || !policy.ValidUser(login) || login == "root" || login == "tsid" {
		return errors.New("invalid local login")
	}
	var b bytes.Buffer
	now := time.Now()
	if g != nil && !g.Shadow && store.Fresh(g.Heartbeat, now, maxAge) {
		if _, err := render(&b, g, login, now, maxAge, true, extra...); err != nil {
			return err
		}
	}
	return UpdateFile(home, "authorized_keys", b.String())
}

// CheckFile verifies a destination without replacing a live managed block.
func CheckFile(home, name string) error {
	path := filepath.Join(home, ".ssh", name)
	data, _, err := readFile(path)
	if err != nil {
		return err
	}
	if _, err = managedBlock(string(data), ""); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// UpdateFile edits one marked block, keeping every other byte, including
// comments, blank lines and a missing final newline. Reject ambiguous input.
func UpdateFile(home, name, block string) error {
	if !filepath.IsAbs(home) || (name != "config" && name != "authorized_keys") {
		return errors.New("invalid SSH path")
	}
	dir := filepath.Join(home, ".ssh")
	if block != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) && block == "" {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || !safeOwner(info) {
		return fmt.Errorf("unsafe SSH directory %s", dir)
	}
	lock, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	old, fi, err := readFile(path)
	if err != nil {
		return err
	}
	next, err := managedBlock(string(old), block)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if next == string(old) {
		return nil
	}
	tmp, err := os.CreateTemp(dir, ".tsid-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(next)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	// An editor outside tsid may not take the directory lock.
	latest, current, err := readFile(path)
	if err != nil {
		return err
	}
	if (fi == nil) != (current == nil) || fi != nil && !os.SameFile(fi, current) || !bytes.Equal(old, latest) {
		return fmt.Errorf("%s changed during update", path)
	}
	return os.Rename(tmp.Name(), path)
}

func safeOwner(info os.FileInfo) bool {
	return info.Mode().Perm()&0022 == 0 && int(info.Sys().(*syscall.Stat_t).Uid) == os.Geteuid()
}

func readFile(path string) ([]byte, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || !safeOwner(info) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, nil, fmt.Errorf("unsafe SSH file %s", path)
	}
	data, err := os.ReadFile(path)
	return data, info, err
}

func managedBlock(old, body string) (string, error) {
	start, end := -1, -1
	pos := 0
	for line := range strings.SplitAfterSeq(old, "\n") {
		switch strings.TrimSpace(line) {
		case sys.BeginMarker:
			if start >= 0 {
				return "", errors.New("duplicate tsid block")
			}
			start = pos
		case sys.EndMarker:
			if start < 0 || end >= 0 {
				return "", errors.New("unmatched tsid end marker")
			}
			end = pos + len(line)
		}
		pos += len(line)
	}
	if start >= 0 && end < 0 {
		return "", errors.New("unterminated tsid block")
	}
	if body != "" {
		body = sys.BeginMarker + "\n" + strings.TrimRight(body, "\n") + "\n" + sys.EndMarker + "\n"
	}
	if start < 0 {
		return body + old, nil
	}
	return old[:start] + body + old[end:], nil
}
