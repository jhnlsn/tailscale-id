package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/version"
)

// CLI tests run serially because the commands write to the process streams.
func captureCLI(t *testing.T, run func()) (string, string) {
	t.Helper()
	dir := t.TempDir()
	file := func(name string) *os.File {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	read := func(f *os.File) string {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	out, stderr := file("stdout"), file("stderr")
	defer out.Close()
	defer stderr.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	os.Stdout, os.Stderr = out, stderr
	run()
	return read(out), read(stderr)
}

func invokeCLI(t *testing.T, wantExit int, args ...string) (string, string) {
	t.Helper()
	var code int
	out, stderr := captureCLI(t, func() { code = runCLI(args) })
	if code != wantExit {
		t.Fatalf("tsid %v exited %d, want %d\nstdout: %s\nstderr: %s", args, code, wantExit, out, stderr)
	}
	return out, stderr
}

func cliOutput(t *testing.T, args ...string) string {
	t.Helper()
	out, stderr := invokeCLI(t, 0, args...)
	if stderr != "" {
		t.Fatalf("tsid %v unexpected stderr: %s", args, stderr)
	}
	return out
}

func requireText(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q in:\n%s", s, got)
		}
	}
}

// cliHome installs a config in an isolated home and returns the state directory.
func cliHome(t *testing.T, settings string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	path := config.UserConfigPath(home)
	state := filepath.Join(home, "state")
	for _, dir := range []string{filepath.Dir(path), state} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, []byte("state_dir = \"~/state\"\n"+settings), 0600); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestCLIHelpAndVersion(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help"} {
		out := cliOutput(t, arg)
		requireText(t, out, "Usage: tsid <command>", "authorized-keys", "known-hosts", "upgrade")
		if strings.Contains(out, "debug") {
			t.Errorf("%s exposed the hidden debug command", arg)
		}
	}
	for _, arg := range []string{"version", "-v", "--version"} {
		if got := cliOutput(t, arg); got != version.String()+"\n" {
			t.Errorf("tsid %s: %q", arg, got)
		}
	}
	for _, name := range []string{"agent", "rotate", "status", "list", "why", "doctor", "authorized-keys", "known-hosts", "install", "uninstall", "upgrade"} {
		t.Run(name, func(t *testing.T) {
			if name == "upgrade" && os.Geteuid() == 0 {
				t.Skip("upgrade requires a login user before parsing flags")
			}
			out, stderr := invokeCLI(t, 0, name, "-h")
			if out != "" || !strings.HasPrefix(stderr, "Usage: tsid "+name+" ") {
				t.Fatalf("stdout %q, stderr %q", out, stderr)
			}
		})
	}
}

func TestCLIUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "Usage: tsid <command>"},
		{[]string{"unknown"}, 2, `tsid: unknown command "unknown"`},
		{[]string{"why"}, 2, "Usage: tsid why"},
		{[]string{"authorized-keys", "a", "b"}, 2, "Usage: tsid authorized-keys"},
		{[]string{"known-hosts"}, 2, "Usage: tsid known-hosts"},
		{[]string{"status", "--bogus"}, 1, "flag provided but not defined"},
		{[]string{"rotate", "other"}, 1, "tsid rotate: rotate takes no arguments"},
		{[]string{"install", "--dry-run", "other"}, 1, "tsid install: install takes only flags"},
		{[]string{"debug"}, 1, "usage: tsid debug status"},
		{[]string{"debug", "whois"}, 1, "usage: tsid debug whois"},
		{[]string{"debug", "other"}, 1, `unknown debug command "other"`},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			out, stderr := invokeCLI(t, tc.code, tc.args...)
			if out != "" || !strings.Contains(stderr, tc.want) || strings.Contains(stderr, "exit 2") {
				t.Fatalf("stdout %q, stderr %q", out, stderr)
			}
		})
	}
}
