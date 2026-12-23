// Package installer tests scripts/install.sh by running it with a fake
// release and stubbed system commands (id, sudo, tailscale). The
// installed "tsid" records how it was called, so these tests cover what the
// script does; internal/install covers what `tsid install` does.
package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const script = "../../scripts/install.sh"

type sandbox struct {
	t               *testing.T
	dir, stubs, rel string
	binDir, log     string
	shell           string
}

func shells(t *testing.T) []string {
	var out []string
	for _, s := range []string{"sh", "dash", "bash"} {
		if p, err := exec.LookPath(s); err == nil {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		t.Skip("no shell")
	}
	return out
}

func arch() string {
	if runtime.GOARCH == "arm" {
		return "armv7"
	}
	return runtime.GOARCH
}

func newSandbox(t *testing.T, shell string) *sandbox {
	d := t.TempDir()
	s := &sandbox{t: t, dir: d, stubs: d + "/stubs", rel: d + "/release", binDir: d + "/.local/bin", log: d + "/log", shell: shell}
	for _, p := range []string{s.stubs, s.rel, s.binDir} {
		os.MkdirAll(p, 0o755)
	}
	s.stub("id", `[ "$1" = -u ] && { echo "${FAKE_UID:-501}"; exit 0; }; exec /usr/bin/id "$@"`)
	s.stub("tailscale", `[ -z "${FAKE_TS_DOWN:-}" ]`)
	s.stub("sudo", "exit 99")
	s.release("v1.2.3", "")
	return s
}

func (s *sandbox) stub(name, body string) {
	if err := os.WriteFile(filepath.Join(s.stubs, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		s.t.Fatal(err)
	}
}

// release writes a fake release. badSum, if set, replaces the checksum.
func (s *sandbox) release(version, badSum string) {
	body := []byte("#!/bin/sh\nif [ \"$1\" = install ]; then cp \"$0\" \"$HOME/.local/bin/tsid\"; fi\necho \"tsid $*\" >>\"$LOG\"\n")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "tsid", Mode: 0o755, Size: int64(len(body))})
	tw.Write(body)
	tw.Close()
	gz.Close()
	name := fmt.Sprintf("tsid_%s_%s_%s.tar.gz", strings.TrimPrefix(version, "v"), runtime.GOOS, arch())
	os.WriteFile(filepath.Join(s.rel, name), buf.Bytes(), 0o644)
	sum := fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
	if badSum != "" {
		sum = badSum
	}
	os.WriteFile(filepath.Join(s.rel, "checksums.txt"), []byte(sum+"  "+name+"\n"), 0o644)
}

func (s *sandbox) runScript(path string, env []string, args ...string) (string, error) {
	cmd := exec.Command(s.shell, append([]string{path}, args...)...)
	cmd.Env = append([]string{
		"PATH=" + s.stubs + ":/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=" + s.dir,
		"LOG=" + s.log,
		"TSID_BASE_URL=file://" + s.rel,
		"TSID_VERSION=v1.2.3",
	}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (s *sandbox) run(env []string, args ...string) (string, error) {
	return s.runScript(script, env, args...)
}

func (s *sandbox) calls() string {
	b, _ := os.ReadFile(s.log)
	return string(b)
}

func (s *sandbox) installed() bool {
	_, err := os.Stat(filepath.Join(s.binDir, "tsid"))
	return err == nil
}

func TestInstallScript(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			t.Run("peer install as a user", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run(nil)
				if err != nil || !s.installed() {
					t.Fatalf("%v\n%s", err, out)
				}
				if !strings.Contains(s.calls(), "tsid install\n") {
					t.Fatalf("calls:\n%s\n%s", s.calls(), out)
				}
				if !strings.Contains(out, "checksum OK") {
					t.Fatal(out)
				}
			})
			t.Run("peer install passes flags through", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run(nil, "--policy", "--shadow", "--targets", "tag:a,tag:b")
				if err != nil || !strings.Contains(s.calls(), "tsid install --policy --shadow --targets tag:a,tag:b\n") {
					t.Fatalf("%v\n%s\n%s", err, s.calls(), out)
				}
			})
			t.Run("environment sets the flags", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run([]string{"SUDO_USER=alice", "TSID_SHADOW=1"})
				if err != nil || !strings.Contains(s.calls(), "tsid install --shadow\n") {
					t.Fatalf("%v\n%s\n%s", err, s.calls(), out)
				}
			})
			t.Run("user uninstall", func(t *testing.T) {
				s := newSandbox(t, shell)
				if out, err := s.run(nil); err != nil {
					t.Fatalf("%v %s", err, out)
				}
				out, err := s.run(nil, "--uninstall", "--purge")
				if err != nil || s.installed() || !strings.Contains(s.calls(), "tsid uninstall --purge") {
					t.Fatalf("%v %s", err, out)
				}
			})

			refused := []struct {
				name, want string
				env        []string
				args       []string
				setup      func(*sandbox)
			}{
				{"checksum mismatch", "checksum mismatch", nil, nil,
					func(s *sandbox) { s.release("v1.2.3", strings.Repeat("0", 64)) }},
				{"tarball not in checksums", "not listed", nil, nil,
					func(s *sandbox) { os.WriteFile(s.rel+"/checksums.txt", []byte("abc  other\n"), 0o644) }},
				{"plain http", "non-HTTPS", []string{"TSID_BASE_URL=http://127.0.0.1:1"}, nil, nil},
				{"legacy system release", "predates user-only", nil, []string{"--version", "v0.2.0"}, nil},
				{"root without login", "non-root login", []string{"FAKE_UID=0"}, nil, nil},
				{"tailscale down", "not connected", []string{"FAKE_TS_DOWN=1"}, nil, nil},
				{"unknown option", "unknown option", nil, []string{"--frobnicate"}, nil},
				{"login override", "unknown option", nil, []string{"--local-user", "root"}, nil},
			}
			for _, c := range refused {
				t.Run(c.name, func(t *testing.T) {
					s := newSandbox(t, shell)
					if c.setup != nil {
						c.setup(s)
					}
					out, err := s.run(c.env, c.args...)
					if err == nil || !strings.Contains(out, c.want) {
						t.Fatalf("err=%v want %q\n%s", err, c.want, out)
					}
					if s.installed() || strings.Contains(s.calls(), "tsid install") {
						t.Fatalf("installed despite refusing:\n%s", s.calls())
					}
				})
			}

			signed := []struct {
				name, want string
				local      bool // TSID_BASE_URL is file://
				cosign     string
				bundle     bool
				installs   bool
			}{
				{"valid signature", "cosign signature OK", false, "exit 0", true, true},
				{"invalid signature", "signature verification of checksums.txt failed", false, "exit 1", true, false},
				{"missing signature", "refusing to install an unverified release", false, "exit 0", false, false},
				{"no cosign", "cosign is not installed", false, "", false, true},
				{"local signed files", "cosign signature OK", true, "exit 0", true, true},
				{"local files with a bad signature", "signature verification of checksums.txt failed", true, "exit 1", true, false},
				{"local unsigned build", "no signature", true, "exit 0", false, true},
			}
			for _, c := range signed {
				t.Run(c.name, func(t *testing.T) {
					s := newSandbox(t, shell)
					// Serve https://release.test from the release directory.
					s.stub("curl", `out=""
while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done
case "$1" in https://release.test/*) ;; file://*) ;; *) exit 3 ;; esac
cp "`+s.rel+`/${1##*/}" "$out" 2>/dev/null || exit 22`)
					if c.cosign != "" {
						s.stub("cosign", `echo "cosign $*" >>"$LOG"; `+c.cosign)
					}
					if c.bundle {
						os.WriteFile(s.rel+"/checksums.txt.sigstore.json", []byte("{}"), 0o644)
					}
					base := "https://release.test"
					if c.local {
						base = "file://" + s.rel
					}
					out, err := s.run([]string{"TSID_BASE_URL=" + base})
					if (err == nil) != c.installs || s.installed() != c.installs || !strings.Contains(out, c.want) {
						t.Fatalf("err=%v installed=%v, want installed=%v and %q\n%s", err, s.installed(), c.installs, c.want, out)
					}
					if c.bundle && c.cosign != "" && !strings.Contains(s.calls(), "--certificate-identity https://github.com/jhnlsn/tailscale-id/.github/workflows/release.yml@refs/tags/v1.2.3 ") {
						t.Fatalf("signature not tied to the exact release:\n%s", s.calls())
					}
				})
			}

			t.Run("dry run changes nothing", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run(nil, "--dry-run")
				if err != nil || s.installed() || s.calls() != "" || !strings.Contains(out, "[dry-run] download") {
					t.Fatalf("err=%v calls=%q\n%s", err, s.calls(), out)
				}
			})

			t.Run("a truncated download does nothing", func(t *testing.T) {
				s := newSandbox(t, shell)
				full, err := os.ReadFile(script)
				if err != nil {
					t.Fatal(err)
				}
				body := strings.TrimRight(string(full), "\n")
				end := strings.LastIndex(body, "\n") // start of the final `main "$@"`
				for _, n := range []int{end / 4, end / 2, 3 * end / 4, end - 200, end - 1, end} {
					p := filepath.Join(s.dir, "truncated.sh")
					os.WriteFile(p, []byte(body[:n]), 0o755)
					s.runScript(p, nil)
					if s.installed() || s.calls() != "" {
						t.Fatalf("prefix of %d bytes had side effects:\n%s", n, s.calls())
					}
				}
			})
		})
	}
}
