// Package installer tests scripts/install.sh by running it with a fake
// release and stubbed system commands (id, sudo, install, tailscale). The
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
	s := &sandbox{t: t, dir: d, stubs: d + "/stubs", rel: d + "/release", binDir: d + "/bin", log: d + "/log", shell: shell}
	for _, p := range []string{s.stubs, s.rel, s.binDir} {
		os.MkdirAll(p, 0o755)
	}
	s.stub("id", `[ "$1" = -u ] && { echo "${FAKE_UID:-501}"; exit 0; }; exec /usr/bin/id "$@"`)
	s.stub("tailscale", `[ -z "${FAKE_TS_DOWN:-}" ]`)
	s.stub("sudo", `echo "sudo $*" >>"$LOG"
if [ "$1" = -u ]; then shift 2; [ "$1" = -H ] && shift; fi
exec "$@"`)
	// install(1) without the ownership flags, which need root.
	s.stub("install", `while [ $# -gt 2 ]; do shift; done; cp "$1" "$2" && chmod 0755 "$2" && echo "install $2" >>"$LOG"`)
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
	body := []byte("#!/bin/sh\necho \"tsid $*\" >>\"$LOG\"\n")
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
		"TSID_BIN_DIR=" + s.binDir,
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
			t.Run("client install as a user", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run(nil, "--client")
				if err != nil || !s.installed() {
					t.Fatalf("%v\n%s", err, out)
				}
				if !strings.Contains(s.calls(), "tsid install --client\n") {
					t.Fatalf("calls:\n%s\n%s", s.calls(), out)
				}
				if !strings.Contains(out, "checksum OK") {
					t.Fatal(out)
				}
			})
			t.Run("server install passes flags through", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run([]string{"FAKE_UID=0"}, "--server", "--shadow", "--local-user", "john", "--targets", "tag:a,tag:b")
				if err != nil || !strings.Contains(s.calls(), "tsid install --server --shadow --local-user john --targets tag:a,tag:b\n") {
					t.Fatalf("%v\n%s\n%s", err, s.calls(), out)
				}
			})
			t.Run("environment sets the flags", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run([]string{"FAKE_UID=0", "TSID_ROLE=server", "TSID_SHADOW=1"})
				if err != nil || !strings.Contains(s.calls(), "tsid install --server --shadow\n") {
					t.Fatalf("%v\n%s\n%s", err, s.calls(), out)
				}
			})
			t.Run("client under sudo installs for the invoking user", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run([]string{"FAKE_UID=0", "SUDO_USER=alice"}, "--client")
				if err != nil || !strings.Contains(s.calls(), "sudo -u alice -H "+s.binDir+"/tsid install --client") {
					t.Fatalf("%v\n%s\n%s", err, s.calls(), out)
				}
			})

			refused := []struct {
				name, want string
				env        []string
				args       []string
				setup      func(*sandbox)
			}{
				{"checksum mismatch", "checksum mismatch", nil, []string{"--client"},
					func(s *sandbox) { s.release("v1.2.3", strings.Repeat("0", 64)) }},
				{"tarball not in checksums", "not listed", nil, []string{"--client"},
					func(s *sandbox) { os.WriteFile(s.rel+"/checksums.txt", []byte("abc  other\n"), 0o644) }},
				{"plain http", "non-HTTPS", []string{"TSID_BASE_URL=http://127.0.0.1:1"}, []string{"--client"}, nil},
				{"server without root", "needs root", nil, []string{"--server"}, nil},
				{"tailscale down", "not connected", []string{"FAKE_TS_DOWN=1"}, []string{"--client"}, nil},
				{"unknown option", "unknown option", nil, []string{"--frobnicate"}, nil},
				{"bad role", "role must be", []string{"TSID_ROLE=router"}, nil, nil},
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

			t.Run("dry run changes nothing", func(t *testing.T) {
				s := newSandbox(t, shell)
				out, err := s.run([]string{"FAKE_UID=0"}, "--server", "--dry-run")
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
					s.runScript(p, []string{"FAKE_UID=0"}, "--server")
					if s.installed() || s.calls() != "" {
						t.Fatalf("prefix of %d bytes had side effects:\n%s", n, s.calls())
					}
				}
			})
		})
	}
}
