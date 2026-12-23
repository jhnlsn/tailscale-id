package main

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/store"
)

func TestStatusReportsNewerGrantState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := filepath.Join(home, "config.toml")
	if err := os.WriteFile(cfg, []byte("local_user = \"deploy\"\nstate_dir = \"~/state\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "state", store.GrantsFile)
	if err := os.WriteFile(path, []byte(`{"schema":999}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cmdStatus(t.Context(), []string{"--config", cfg, "--json"}); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("expected status to report incompatible grant state, got %v", err)
	}
}

func TestLoginAccount(t *testing.T) {
	t.Setenv("SUDO_USER", "other")
	t.Setenv("HOME", t.TempDir())
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	got, err := loginAccount()
	if u.Uid == "0" {
		if err == nil {
			t.Fatal("accepted root")
		}
		return
	}
	if err != nil || got.Uid != u.Uid || got.HomeDir != u.HomeDir {
		t.Fatalf("%+v %v", got, err)
	}
}
