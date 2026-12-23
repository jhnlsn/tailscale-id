package service

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/sys"
)

const (
	home = "/home/me"
	bin  = home + "/.local/bin/tsid"
	cfg  = home + `/a & b/%u $USER "config".toml`
	log  = home + "/<logs>/a&b.log"
)

func TestUserService(t *testing.T) {
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	target := domain + "/dev.tsid.agent"
	plist := home + "/Library/LaunchAgents/dev.tsid.agent.plist"
	unit := home + "/.config/systemd/user/tsid.service"
	for _, tc := range []struct {
		os, path    string
		start, stop []string
	}{
		{"linux", unit,
			[]string{"systemctl --user show-environment", "systemctl --user daemon-reload", "systemctl --user enable --now tsid.service"},
			[]string{"systemctl --user show-environment", "systemctl --user disable --now tsid.service"}},
		{"darwin", plist,
			[]string{"launchctl print " + domain, "launchctl bootstrap " + domain + " " + plist},
			[]string{"launchctl print " + target, "launchctl bootout " + target}},
	} {
		t.Run(tc.os, func(t *testing.T) {
			var calls []string
			var fail string
			failure := errors.New("manager unavailable")
			e := &sys.Env{
				Root: t.TempDir(), GOOS: tc.os, Euid: 501,
				LookPath: func(name string) (string, error) { return "/bin/" + name, nil },
				Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
					cmd := name + " " + strings.Join(args, " ")
					calls = append(calls, cmd)
					if cmd == fail {
						return nil, failure
					}
					return nil, nil
				},
			}
			checkCalls := func(want []string) {
				t.Helper()
				if !slices.Equal(calls, want) {
					t.Fatalf("commands = %q, want %q", calls, want)
				}
				calls = nil
			}
			ctx := t.Context()
			// An inactive session still gets a service file for the next login.
			// A command failure after the probe must be reported to the caller.
			for i, cmd := range tc.start {
				fail = cmd
				started, err := InstallUser(ctx, e, bin, cfg, home, log)
				if started || (i == 0 && err != nil) || (i > 0 && !errors.Is(err, failure)) || !e.Exists(tc.path) {
					t.Fatalf("failure at %q: started=%v err=%v file=%v", cmd, started, err, e.Exists(tc.path))
				}
				checkCalls(tc.start[:i+1])
			}
			fail = ""
			if started, err := InstallUser(ctx, e, bin, cfg, home, log); !started || err != nil {
				t.Fatalf("install: started=%v err=%v", started, err)
			}
			checkCalls(tc.start)
			fi, err := os.Stat(e.P(tc.path))
			if err != nil || fi.Mode().Perm() != 0600 {
				t.Fatalf("service file: %v %v", fi, err)
			}
			data, err := e.ReadFile(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.os == "linux" {
				if !strings.Contains(string(data), `ExecStart="%h/.local/bin/tsid" agent --config "/home/me/a & b/%%u $$USER \"config\".toml"`) {
					t.Fatalf("unexpected ExecStart in %s", data)
				}
			} else {
				var job struct {
					Args   []string `xml:"dict>array>string"`
					Values []string `xml:"dict>string"`
				}
				if err := xml.Unmarshal(data, &job); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(job.Args, []string{bin, "agent", "--config", cfg}) || !slices.Equal(job.Values, []string{Label, log, log}) {
					t.Fatalf("invalid plist: %+v", job)
				}
			}

			fail = tc.stop[1]
			if err := RemoveUser(ctx, e, home); !errors.Is(err, failure) || !e.Exists(tc.path) {
				t.Fatalf("failed stop should keep service file: %v", err)
			}
			checkCalls(tc.stop)
			fail = ""
			if err := RemoveUser(ctx, e, home); err != nil || e.Exists(tc.path) {
				t.Fatalf("remove: %v", err)
			}
			checkCalls(tc.stop)
			if err := RemoveUser(ctx, e, home); err != nil {
				t.Fatal(err)
			}
			checkCalls(nil)
		})
	}
}

func TestInstallWithoutServiceFile(t *testing.T) {
	for _, platform := range []string{"linux", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			e := &sys.Env{Root: t.TempDir(), GOOS: platform, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				t.Fatalf("called %s %v without a service file", name, args)
				return nil, nil
			}}
			if platform == "linux" {
				// Without systemctl, leave the user in manual mode.
				started, err := InstallUser(t.Context(), e, bin, cfg, home, log)
				if started || err != nil || e.Exists(UserPath(platform, home)) {
					t.Fatalf("missing manager: started=%v err=%v", started, err)
				}
			}
			e.LookPath = func(name string) (string, error) { return "/bin/" + name, nil }
			if err := e.WriteFile(home, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if started, err := InstallUser(t.Context(), e, bin, cfg, home, log); started || err == nil {
				t.Fatalf("blocked destination: started=%v err=%v", started, err)
			}
		})
	}
}

func TestSystemInstalled(t *testing.T) {
	for _, p := range []string{
		"/etc/systemd/system/tsid.service", "/etc/init.d/tsid", "/usr/local/etc/rc.d/tsid",
		"/Library/LaunchDaemons/dev.tsid.agent.plist", "/etc/ssh/sshd_config.d/10-tsid.conf",
	} {
		e := &sys.Env{Root: t.TempDir()}
		if err := e.WriteFile(UserPath("linux", home), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if SystemInstalled(e) {
			t.Fatal("mistook user service for a system installation")
		}
		if err := e.WriteFile(p, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if !SystemInstalled(e) {
			t.Errorf("missed system installation at %s", p)
		}
	}
}
