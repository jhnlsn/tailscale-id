package sys

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFileKeepsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "dotfiles-config")
	link := filepath.Join(dir, "config")
	if err := os.WriteFile(target, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := Real(false, nil).WriteFile(link, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "new\n" {
		t.Fatalf("target = %q", b)
	}
}

func TestDryRunSkipsMutationsButQueries(t *testing.T) {
	var out strings.Builder
	e := &Env{Root: t.TempDir(), Out: &out, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "fake" || len(args) != 1 || args[0] != "status" {
			t.Fatalf("unexpected command: %s %q", name, args)
		}
		return []byte("running"), nil
	}}
	const file = "/state/file"
	if err := e.WriteFile(file, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	e.DryRun = true
	if err := e.MkdirAll("/new", 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.WriteFile(file, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveAll("/state"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Exec(t.Context(), "fake", "stop"); err != nil {
		t.Fatal(err)
	}
	if b, err := e.Query(t.Context(), "fake", "status"); err != nil || string(b) != "running" {
		t.Fatalf("query: %q, %v", b, err)
	}
	if b, err := e.ReadFile(file); err != nil || string(b) != "original" || e.Exists("/new") {
		t.Fatalf("dry run mutated files: %q, %v", b, err)
	}
	for _, action := range []string{"mkdir -p /new", "write /state/file", "remove /state/file", "rm -rf /state", "fake stop"} {
		if !strings.Contains(out.String(), "[dry-run] "+action) {
			t.Errorf("missing %q in %q", action, out.String())
		}
	}
}

func TestRootedFiles(t *testing.T) {
	e := &Env{Root: t.TempDir()}
	const file = "/state/file"
	if err := e.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.MkdirAll("/state", 0700); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{"state": 0700, "state/file": 0600} {
		if fi, err := os.Stat(filepath.Join(e.Root, path)); err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", path, fi, err)
		}
	}
	if err := e.WriteFile(file+"/child", nil, 0600); err == nil {
		t.Fatal("created a child of a regular file")
	}
	if err := e.MkdirAll(file, 0700); err == nil {
		t.Fatal("accepted a regular file as a directory")
	}
	if err := e.Remove("/state"); err == nil {
		t.Fatal("removed a nonempty directory")
	}
	for range 2 {
		if err := e.Remove(file); err != nil || e.Exists(file) {
			t.Fatalf("remove file: %v", err)
		}
	}
	if err := e.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveAll("/state"); err != nil || e.Exists("/state") {
		t.Fatalf("remove tree: %v", err)
	}
}

func TestFakeEnvironment(t *testing.T) {
	e := &Env{Root: t.TempDir(), GOOS: "linux"}
	if !e.IsRoot() || e.OS() != "linux" {
		t.Fatal("fake environment ignored")
	}
	e.Euid = 501
	if e.IsRoot() {
		t.Fatal("regular login treated as root")
	}
	if _, err := e.Look("sh"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("fake root consulted host PATH: %v", err)
	}
	e.LookPath = func(name string) (string, error) {
		if name == "fake" {
			return "/bin/fake", nil
		}
		return "", exec.ErrNotFound
	}
	if !e.Have("fake") || e.Have("sh") {
		t.Fatal("lookup override ignored")
	}
}

func TestQueryCommandOutput(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("PATH", dir)
	t.Chdir(dir)
	const script = `#!/bin/sh
printf '%s\n' "$1"
if [ "$1" = fail ]; then
    printf 'unavailable\n' >&2
    exit 7
fi
`
	path := filepath.Join(dir, "fake")
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	e := Real(false, nil)
	if got, err := e.Look("fake"); err != nil || got != path {
		t.Fatalf("lookup: %q, %v", got, err)
	}
	if b, err := e.Query(t.Context(), "fake", "argument with spaces"); err != nil || string(b) != "argument with spaces\n" {
		t.Fatalf("query: %q, %v", b, err)
	}
	b, err := e.Exec(t.Context(), "fake", "fail")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 || string(b) != "fail\nunavailable\n" ||
		!strings.Contains(err.Error(), "fake fail") || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("lost command error or output: %q, %v", b, err)
	}
}
