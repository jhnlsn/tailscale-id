package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/release"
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
	if got, b, err := upgradeInstaller(t.Context(), mirror.Client(), version.Major+".11.0", target, mirror.URL); err != nil || got != target || string(b) != script {
		t.Fatalf("explicit rollback: got %s, %d bytes, %v", got, len(b), err)
	}
}

// testRelease is a published release served over HTTPS. Tests change files to
// play an attacker who controls the download but not the signing workflow.
type testRelease struct {
	files map[string]string
	asked []string
	home  string
	up    *upgrader
}

func newTestRelease(t *testing.T, tag, script string) *testRelease {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("requires a login user")
	}
	archive, err := archiveName(t.Context(), tag)
	if err != nil {
		t.Fatal(err)
	}
	r := &testRelease{home: t.TempDir(), files: map[string]string{
		"install.sh": script, archive: testArchive(t), release.Bundle: "signature",
	}}
	r.files[release.Manifest] = fmt.Sprintf("%x  install.sh\n%x  %s\n", sha256.Sum256([]byte(script)), sha256.Sum256([]byte(r.files[archive])), archive)
	signed := r.files[release.Manifest]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		name := strings.TrimPrefix(req.URL.Path, "/")
		r.asked = append(r.asked, name)
		body, ok := r.files[name]
		if !ok {
			http.NotFound(w, req)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	r.up = &upgrader{client: server.Client(), verify: func(_ context.Context, manifest, signature []byte, got string) error {
		if string(manifest) != signed || string(signature) != "signature" || got != tag {
			return errors.New("bad signature")
		}
		return nil
	}}
	t.Setenv("HOME", r.home)
	t.Setenv("TSID_VERSION", "v8.0.0")
	t.Setenv("TEST_RESULT", filepath.Join(r.home, "result"))
	t.Setenv("TSID_BASE_URL", server.URL)
	if err := os.WriteFile(filepath.Join(r.home, "config.toml"), []byte("local_user = \"deploy\"\npolicy_only = true\nshadow = true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return r
}

// testArchive holds a tsid that records how the installer called it.
func testArchive(t *testing.T) string {
	t.Helper()
	body := "#!/bin/sh\necho \"tsid $*\" >\"$TEST_RESULT\"\n"
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "tsid", Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(tw, body)
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func (r *testRelease) upgrade(t *testing.T, args ...string) error {
	return r.up.run(t.Context(), append(args, "--config", filepath.Join(r.home, "config.toml")))
}

func (r *testRelease) result() string {
	b, _ := os.ReadFile(filepath.Join(r.home, "result"))
	return string(b)
}

func TestUpgradePreservesFlagsAndOverridesEnvironment(t *testing.T) {
	r := newTestRelease(t, "v1.0.0", strings.Replace(testInstaller, "v0.10.0", "v1.0.0", 1)+`echo "$TSID_VERSION $*" >"$TEST_RESULT"`)
	if err := r.upgrade(t, "--check", "--version", "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	if r.result() != "" {
		t.Fatal("upgrade --check ran the installer")
	}
	if err := r.upgrade(t, "--version", "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	if got := r.result(); got != "v1.0.0 --policy --shadow\n" {
		t.Fatalf("got %q", got)
	}
}

// The real installer must use the verified files and download nothing itself.
func TestUpgradeInstallsTheVerifiedFiles(t *testing.T) {
	template, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	r := newTestRelease(t, "v0.10.0", strings.ReplaceAll(string(template), "__TSID_VERSION__", "v0.10.0"))
	stubs := t.TempDir()
	for _, name := range []string{"tailscale", "cosign"} { // connected, and a valid signature
		if err := os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", stubs+":/usr/bin:/bin:/usr/sbin:/sbin")
	if err := r.upgrade(t, "--version", "v0.10.0"); err != nil {
		t.Fatal(err)
	}
	if got := r.result(); got != "tsid install --policy --shadow\n" {
		t.Fatalf("installed binary got %q", got)
	}
	slices.Sort(r.asked)
	if len(r.asked) != 4 || len(slices.Compact(r.asked)) != 4 {
		t.Fatalf("expected each file to be downloaded once, got %v", r.asked)
	}
}

func TestUpgradeRunsNothingUnverified(t *testing.T) {
	const tag = "v0.10.0"
	evil := `echo pwned >"$TEST_RESULT"` + "\n"
	archive, err := archiveName(t.Context(), tag)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		tamper     func(map[string]string)
	}{
		{"installer changed", "checksum mismatch for install.sh", func(f map[string]string) { f["install.sh"] += evil }},
		{"installer and manifest changed", "bad signature", func(f map[string]string) {
			f["install.sh"] += evil
			f[release.Manifest] = fmt.Sprintf("%x  install.sh\n", sha256.Sum256([]byte(f["install.sh"])))
		}},
		{"archive changed", "checksum mismatch for " + archive, func(f map[string]string) { f[archive] += "x" }},
		{"signature missing", "404", func(f map[string]string) { delete(f, release.Bundle) }},
		{"signature wrong", "bad signature", func(f map[string]string) { f[release.Bundle] = "other" }},
		{"manifest missing", "404", func(f map[string]string) { delete(f, release.Manifest) }},
		{"archive missing", "404", func(f map[string]string) { delete(f, archive) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRelease(t, tag, testInstaller+evil)
			tc.tamper(r.files)
			if err := r.upgrade(t, "--version", tag); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if got := r.result(); got != "" {
				t.Fatalf("installer ran: %q", got)
			}
		})
	}
}

func TestUpgradeRequiresHTTPS(t *testing.T) {
	r := newTestRelease(t, "v0.10.0", testInstaller+`echo pwned >"$TEST_RESULT"`)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fmt.Fprint(w, r.files[strings.TrimPrefix(req.URL.Path, "/")])
	}))
	defer plain.Close()
	redirect := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/install.sh", http.StatusFound))
	defer redirect.Close()
	r.up.client.CheckRedirect = newUpgrader().client.CheckRedirect
	r.up.client.Transport = redirect.Client().Transport
	for _, base := range []string{plain.URL, redirect.URL, "file://" + r.home} {
		t.Setenv("TSID_BASE_URL", base)
		if err := r.upgrade(t, "--version", "v0.10.0"); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
			t.Fatalf("%s: got %v", base, err)
		}
	}
	if r.result() != "" {
		t.Fatal("installer ran")
	}
}

func TestUpgradeDownloadLimits(t *testing.T) {
	client := newUpgrader().client
	client.Transport = upgradeTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/file", http.StatusFound)
		case "/file":
			fmt.Fprint(w, "abcd")
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
		return w.Result(), nil
	})
	const base = "https://example.invalid"
	if data, err := downloadUpgrade(t.Context(), client, base+"/start", 4); err != nil || string(data) != "abcd" {
		t.Fatalf("valid redirect at limit: %q, %v", data, err)
	}
	for path, reason := range map[string]string{"/file": "too large", "/loop": "too many redirects", "/missing": "404"} {
		if data, err := downloadUpgrade(t.Context(), client, base+path, 3); err == nil || !strings.Contains(err.Error(), reason) || len(data) > 0 {
			t.Errorf("%s returned %q, %v, want %s", path, data, err, reason)
		}
	}
}
