//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/semver"

	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/version"
)

// TestMixedVersions runs the working tree against each stable release tag
// in this major, including earlier patches. A release must pass this suite
// before publication. A shallow clone must not silently skip the baseline.
func TestMixedVersions(t *testing.T) {
	const baseline = "v0.3.0"
	if ref, ok := strings.CutPrefix(os.Getenv("GITHUB_REF"), "refs/tags/"); ok {
		if !semver.IsValid(ref) || semver.Canonical(ref) != ref || semver.Major(ref) != version.Major {
			t.Fatalf("release tag %q must be a canonical semantic version in %s", ref, version.Major)
		}
	}
	out, err := run("", "git", "tag", "--list", version.Major+".*")
	if err != nil {
		t.Fatalf("listing release tags: %v: %s", err, out)
	}
	tags := strings.Fields(out)
	if !slices.Contains(tags, baseline) || semver.Major(baseline) != version.Major {
		t.Fatalf("missing compatibility baseline %s for %s; fetch the release tags", baseline, version.Major)
	}
	for _, tag := range tags {
		if !semver.IsValid(tag) || semver.Canonical(tag) != tag || semver.Prerelease(tag) != "" || os.Getenv("GITHUB_REF") == "refs/tags/"+tag {
			continue
		}
		t.Run(tag, func(t *testing.T) { testBidirectional(t, tag) })
	}
}

func (n *node) startReleasePeer(tag string, port, remotePort int) {
	e := n.e
	t := e.t
	t.Helper()
	src := t.TempDir()
	archive := filepath.Join(src, "release.tar")
	e.must("../..", "git", "archive", "--format=tar", "-o", archive, "refs/tags/"+tag, "go.mod", "go.sum", "internal", "cmd/tsid")
	e.must(src, "tar", "-xf", archive)
	driver, err := os.ReadFile("testdata/compatpeer.go")
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(src, "cmd/compatpeer/main.go"), string(driver))
	bin := filepath.Join(src, "bin")
	e.must(src, "go", "build", "-ldflags", "-X github.com/jhnlsn/tailscale-id/internal/version.Version="+tag,
		"-o", bin+"/", "./cmd/compatpeer", "./cmd/tsid")
	n.cli = filepath.Join(bin, "tsid")
	n.managed = semver.Compare(tag, "v0.3.0") >= 0
	n.agent = e.start(n.name+"-"+tag, n.dir, []string{"HOME=" + n.dir, "SSH_AUTH_SOCK="},
		filepath.Join(bin, "compatpeer"), e.user, strconv.Itoa(port), strconv.Itoa(remotePort), n.socks)
}

// Check both directions without relying on in-process state from either build.
func (e *env) checkExchange(release string) {
	t := e.t
	t.Helper()
	waitFor(t, "reciprocal grants, discovery and host keys", 90*time.Second, func() bool {
		for _, n := range []*node{e.laptop, e.server} {
			if n.agent != nil {
				select {
				case <-n.agent.done:
					t.Fatalf("%s exited: %s", release, tail(n.agent.log.String(), 10))
				default:
				}
			}
			g, err := store.LoadGrants(filepath.Join(n.dir, "state", "state.json"))
			if err != nil || len(g.Nodes) != 1 {
				return false
			}
			h, err := store.LoadHosts(filepath.Join(n.dir, "state", "hosts.json"))
			if err != nil || len(h.Hosts) != 1 || len(h.Agents) != 1 {
				return false
			}
			for id := range h.Hosts {
				a, r := h.Agents[id], h.Receipts[id]
				if a.Status != "online" || a.Protocol != 2 || r == nil || r.Error != "" ||
					len(r.AcceptedKeys) != 1 || !slices.Equal(r.AcceptedUsers, []string{e.user}) {
					return false
				}
				if n == e.server && release != "" && a.Version != release {
					t.Fatalf("expected a %s peer, discovered %s", release, a.Version)
				}
			}
		}
		return true
	})
	if release == "" || !e.laptop.managed {
		return // Before v0.3.0 the installer and configuration were system-wide.
	}
	// Each CLI must still understand the other version's default TOML,
	// persisted grants and host cache after an upgrade or rollback.
	for _, pair := range [][2]*node{{e.server, e.laptop}, {e.laptop, e.server}} {
		reader, writer := pair[0], pair[1]
		out := e.must(writer.dir, reader.cli, "status", "--config", "config.toml", "--json")
		var status struct {
			Grants store.Grants
			Hosts  store.Hosts
		}
		if err := json.Unmarshal([]byte(out), &status); err != nil || len(status.Grants.Nodes) != 1 || len(status.Hosts.Hosts) != 1 {
			t.Fatalf("%s reading %s state: %v: %s", reader.name, writer.name, err, out)
		}
	}
}
