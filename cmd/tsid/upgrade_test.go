package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/version"
)

const testInstaller = "#!/bin/sh\n# tsid-user-install-v1\nRELEASE_VERSION=\"v0.10.0\"\n"

type upgradeTransport func(*http.Request) (*http.Response, error)

func (f upgradeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpgradeSelectsNewestCompatibleRelease(t *testing.T) {
	client := &http.Client{Transport: upgradeTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		switch r.URL.Path {
		case "/repos/jhnlsn/tailscale-id/releases":
			switch r.URL.Query().Get("page") {
			case "1":
				fmt.Fprintf(w, `[%s{"tag_name":"v0.9.9"}]`, strings.Repeat(`{"tag_name":"v1.0.0"},`, 99))
			case "2":
				fmt.Fprint(w, `[{"tag_name":"v0.10.0"},{"tag_name":"v0.11.0-rc.1"},{"tag_name":"v0.12.0","prerelease":true},{"tag_name":"v0.13.0","draft":true},{"tag_name":"v0.14"}]`)
			default:
				t.Fatalf("unexpected page %s", r.URL)
			}
		case "/jhnlsn/tailscale-id/releases/download/v0.10.0/install.sh":
			fmt.Fprint(w, testInstaller)
		default:
			t.Fatalf("unexpected URL %s", r.URL)
		}
		return w.Result(), nil
	})}
	got, script, err := upgradeInstaller(t.Context(), client, "v0.3.0", "", "")
	if err != nil || got != "v0.10.0" || string(script) != testInstaller {
		t.Fatalf("got %q %q %v", got, script, err)
	}
	for _, current := range []string{"v0.10.0", "v0.11.0", "v2.0.0"} {
		if _, script, err := upgradeInstaller(t.Context(), client, current, "", ""); err != nil || script != nil {
			t.Fatalf("expected no upgrade for %s: %q %v", current, script, err)
		}
	}
}

func TestUpgradeRejectsIncompatibleInstaller(t *testing.T) {
	for _, tc := range []struct{ name, pin, script string }{
		{"major", "", strings.Replace(testInstaller, "v0.10.0", "v1.0.0", 1)},
		{"prerelease", "", strings.Replace(testInstaller, "v0.10.0", "v0.10.0-beta", 1)},
		{"legacy", "", strings.Replace(testInstaller, "# tsid-user-install-v1", "", 1)},
		{"invalid pin", "v0.10", testInstaller},
		{"wrong tag", "v0.10.1", testInstaller},
		{"unknown version", "", strings.Replace(testInstaller, "v0.10.0", "__TSID_VERSION__", 1)},
		{"ambiguous", "", testInstaller + testInstaller},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, tc.script) }))
			defer mirror.Close()
			if _, _, err := upgradeInstaller(t.Context(), mirror.Client(), "v0.3.0", tc.pin, mirror.URL); err == nil {
				t.Fatal("unexpectedly accepted installer")
			}
		})
	}
}

func TestUpgradeFromMirror(t *testing.T) {
	template, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	target := version.Major + ".10.0"
	script := strings.ReplaceAll(string(template), "__TSID_VERSION__", target)
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, script)
	}))
	defer mirror.Close()
	for _, current := range []string{"dev", version.Major + ".9.0"} {
		got, b, err := upgradeInstaller(t.Context(), mirror.Client(), current, "", mirror.URL)
		if err != nil || got != target || string(b) != script {
			t.Fatalf("from %s: got %q, %v", current, got, err)
		}
	}
	if _, b, err := upgradeInstaller(t.Context(), mirror.Client(), version.Major+".11.0", "", mirror.URL); err != nil || b != nil {
		t.Fatalf("expected no downgrade, got %d bytes, %v", len(b), err)
	}
}

func TestUpgradePreservesFlagsAndOverridesEnvironment(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires a login user")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TSID_VERSION", "v8.0.0")
	t.Setenv("TEST_RESULT", filepath.Join(home, "result"))
	cfg := filepath.Join(home, "config.toml")
	if err := os.WriteFile(cfg, []byte("local_user = \"deploy\"\npolicy_only = true\nshadow = true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, strings.Replace(testInstaller, "v0.10.0", "v1.0.0", 1)+`echo "$TSID_VERSION $*" >"$TEST_RESULT"`)
	}))
	defer server.Close()
	t.Setenv("TSID_BASE_URL", server.URL)
	if err := cmdUpgrade(t.Context(), []string{"--check", "--version", "v1.0.0", "--config", cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(os.Getenv("TEST_RESULT")); !os.IsNotExist(err) {
		t.Fatalf("upgrade --check ran the installer: %v", err)
	}
	if err := cmdUpgrade(t.Context(), []string{"--version", "v1.0.0", "--config", cfg}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(os.Getenv("TEST_RESULT")); err != nil || string(b) != "v1.0.0 --policy --shadow\n" {
		t.Fatalf("got %q %v", b, err)
	}
}
