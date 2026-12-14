// Package sys is the thin layer between tsid's setup code and the operating
// system. Every file write and command goes through Env, so install and
// uninstall can be tested against a temporary root with a fake runner, and
// --dry-run can print instead of act.
package sys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Runner runs a command and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Env describes where and how setup actions happen.
type Env struct {
	// Root prefixes every absolute path. Empty means the real root.
	Root string
	// GOOS is the target OS (defaults to runtime.GOOS).
	GOOS string
	// Run executes commands (defaults to os/exec).
	Run Runner
	// LookPath finds binaries (defaults to exec.LookPath, consulting Root).
	LookPath func(string) (string, error)
	// DryRun prints actions instead of performing them.
	DryRun bool
	// Out receives progress and dry-run output.
	Out io.Writer
	// Euid is the effective user ID (defaults to os.Geteuid()).
	Euid int
}

// Real returns an Env for the running system.
func Real(dryRun bool, out io.Writer) *Env {
	return &Env{DryRun: dryRun, Out: out}
}

func (e *Env) OS() string {
	if e.GOOS != "" {
		return e.GOOS
	}
	return runtime.GOOS
}

func (e *Env) IsRoot() bool {
	if e.Root != "" {
		return true // tests run against a fake root
	}
	if e.Euid != 0 {
		return false
	}
	return os.Geteuid() == 0
}

func (e *Env) out() io.Writer {
	if e.Out == nil {
		return io.Discard
	}
	return e.Out
}

// Logf prints a progress line.
func (e *Env) Logf(format string, args ...any) {
	fmt.Fprintf(e.out(), format+"\n", args...)
}

// P maps an absolute system path into the environment.
func (e *Env) P(p string) string {
	if e.Root == "" {
		return p
	}
	return filepath.Join(e.Root, p)
}

// ReadFile reads a system file.
func (e *Env) ReadFile(p string) ([]byte, error) { return os.ReadFile(e.P(p)) }

// Exists reports whether a system path exists.
func (e *Env) Exists(p string) bool {
	_, err := os.Stat(e.P(p))
	return err == nil
}

// WriteFile writes a system file atomically, creating parent directories.
func (e *Env) WriteFile(p string, data []byte, mode fs.FileMode) error {
	if e.DryRun {
		e.Logf("[dry-run] write %s (%d bytes, mode %o)", p, len(data), mode)
		return nil
	}
	full := e.P(p)
	// Write through a symlink (a dotfile manager's ~/.ssh/config, say)
	// rather than replacing the link with a regular file.
	if r, err := filepath.EvalSymlinks(full); err == nil {
		full = r
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	tmp := full + ".tsid-tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := keepOwner(tmp, full); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, full)
}

// MkdirAll creates a directory with mode.
func (e *Env) MkdirAll(p string, mode fs.FileMode) error {
	if e.DryRun {
		e.Logf("[dry-run] mkdir -p %s (mode %o)", p, mode)
		return nil
	}
	if err := os.MkdirAll(e.P(p), mode); err != nil {
		return err
	}
	return os.Chmod(e.P(p), mode)
}

// Remove deletes a file; a missing file is not an error.
func (e *Env) Remove(p string) error {
	if e.DryRun {
		if e.Exists(p) {
			e.Logf("[dry-run] remove %s", p)
		}
		return nil
	}
	err := os.Remove(e.P(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// RemoveAll deletes a tree.
func (e *Env) RemoveAll(p string) error {
	if e.DryRun {
		if e.Exists(p) {
			e.Logf("[dry-run] rm -rf %s", p)
		}
		return nil
	}
	return os.RemoveAll(e.P(p))
}

// Exec runs a command that changes the system. In dry-run mode it is printed.
func (e *Env) Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e.DryRun {
		e.Logf("[dry-run] %s %s", name, strings.Join(args, " "))
		return nil, nil
	}
	return e.Query(ctx, name, args...)
}

// Query runs a read-only command; it runs even in dry-run mode.
func (e *Env) Query(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e.Run != nil {
		return e.Run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	if err != nil {
		return b.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(b.String()))
	}
	return b.Bytes(), nil
}

// Have reports whether a binary is available.
func (e *Env) Have(name string) bool {
	_, err := e.Look(name)
	return err == nil
}

// Look finds a binary.
func (e *Env) Look(name string) (string, error) {
	if e.LookPath != nil {
		return e.LookPath(name)
	}
	if e.Root != "" {
		return "", exec.ErrNotFound
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	// sbin directories are often missing from a user's PATH.
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

// Marked-block helpers, used for files tsid shares with the user or the
// distribution (sshd_config, ~/.ssh/config).
const (
	BeginMarker = "# BEGIN tsid"
	EndMarker   = "# END tsid"
)

// SetBlock returns content with the tsid block replaced by block (inserted at
// the top if absent). An empty block removes it.
func SetBlock(content, block string) string {
	stripped, _ := RemoveBlock(content)
	if block == "" {
		return stripped
	}
	b := BeginMarker + "\n" + strings.TrimRight(block, "\n") + "\n" + EndMarker + "\n"
	return b + stripped
}

// RemoveBlock strips the tsid block, reporting whether one was found.
func RemoveBlock(content string) (string, bool) {
	lines := strings.SplitAfter(content, "\n")
	var out []string
	in, found := false, false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		switch {
		case t == BeginMarker:
			in, found = true, true
			continue
		case t == EndMarker && in:
			in = false
			continue
		}
		if !in {
			out = append(out, l)
		}
	}
	return strings.Join(out, ""), found
}
