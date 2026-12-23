package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/jhnlsn/tailscale-id/internal/release"
	"github.com/jhnlsn/tailscale-id/internal/version"
)

var installerTag = regexp.MustCompile(`(?m)^RELEASE_VERSION="([^"]+)"$`)

// upgrader downloads a release, verifies it and runs its installer.
type upgrader struct {
	client *http.Client
	// verify checks that the release workflow signed manifest for tag.
	verify func(ctx context.Context, manifest, signature []byte, tag string) error
}

func newUpgrader() *upgrader {
	return &upgrader{verify: release.VerifyManifest, client: &http.Client{
		Timeout: 5 * time.Minute, // An archive can be slow to arrive.
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to non-HTTPS URL %s", r.URL)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}}
}

func (u *upgrader) run(ctx context.Context, args []string) error {
	if _, err := loginAccount(); err != nil {
		return err
	}
	fs := newFlags("upgrade", "[--check] [--version vX.Y.Z]")
	check := fs.Bool("check", false, "report the selected release without running the installer")
	ver := fs.String("version", "", "exact release to install (default: newest stable release in the current major)")
	cfgPath := fs.String("config", "", "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("upgrade takes only flags")
	}
	cfg, _, err := resolveConfig(*cfgPath)
	if err != nil {
		return err
	}
	current := version.Current()
	mirror := strings.TrimRight(os.Getenv("TSID_BASE_URL"), "/")
	tag, script, err := upgradeInstaller(ctx, u.client, current, *ver, mirror)
	if err != nil {
		return err
	}
	if script == nil {
		fmt.Printf("tsid %s: no newer stable release in this major.\n", current)
		return nil
	}
	if *check {
		fmt.Printf("Installed %s, selected %s. No changes made.\n", current, tag)
		return nil
	}
	dir, err := os.MkdirTemp("", "tsid-upgrade-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := u.fetchVerified(ctx, dir, releaseURL(mirror, tag), tag, script); err != nil {
		return fmt.Errorf("%w; nothing was installed", err)
	}
	fmt.Printf("Verified the signature of tsid %s.\n", tag)
	argv := []string{filepath.Join(dir, "install.sh")}
	if cfg.PolicyOnly {
		argv = append(argv, "--policy")
	}
	if cfg.Shadow {
		argv = append(argv, "--shadow")
	}
	cmd := exec.CommandContext(ctx, "sh", argv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Install the files that were verified instead of downloading them again.
	cmd.Env = append(os.Environ(), "TSID_VERSION="+tag, "TSID_BASE_URL=file://"+dir)
	return cmd.Run()
}

// fetchVerified leaves everything the installer needs for this machine in dir.
// It writes nothing unless the release's signature covers every file.
func (u *upgrader) fetchVerified(ctx context.Context, dir, base, tag string, script []byte) error {
	manifest, err := downloadUpgrade(ctx, u.client, base+"/"+release.Manifest, 1<<20)
	if err != nil {
		return err
	}
	signature, err := downloadUpgrade(ctx, u.client, base+"/"+release.Bundle, 1<<20)
	if err != nil {
		return err
	}
	if err := u.verify(ctx, manifest, signature, tag); err != nil {
		return err
	}
	if err := release.CheckFile(manifest, "install.sh", script); err != nil {
		return err
	}
	archive, err := archiveName(ctx, tag)
	if err != nil {
		return err
	}
	data, err := downloadUpgrade(ctx, u.client, base+"/"+archive, 256<<20)
	if err != nil {
		return err
	}
	if err := release.CheckFile(manifest, archive, data); err != nil {
		return err
	}
	for name, b := range map[string][]byte{"install.sh": script, release.Manifest: manifest, release.Bundle: signature, archive: data} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// archiveName returns the archive install.sh will ask for. It asks uname like
// the script does, because this binary's own architecture can differ from the
// machine's (Rosetta, or a 32-bit build on a 64-bit kernel).
func archiveName(ctx context.Context, tag string) (string, error) {
	out, err := exec.CommandContext(ctx, "uname", "-sm").Output()
	if err != nil {
		return "", fmt.Errorf("uname: %w", err)
	}
	system, machine, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	switch {
	case machine == "x86_64":
		machine = "amd64"
	case machine == "aarch64":
		machine = "arm64"
	case strings.HasPrefix(machine, "armv7"), machine == "armv8l":
		machine = "armv7"
	}
	return fmt.Sprintf("tsid_%s_%s_%s.tar.gz", strings.TrimPrefix(tag, "v"), strings.ToLower(system), machine), nil
}

func releaseURL(mirror, tag string) string {
	if mirror != "" {
		return mirror
	}
	return "https://github.com/jhnlsn/tailscale-id/releases/download/" + tag
}

// upgradeInstaller returns a nil script when no upgrade is needed. A mirror
// serves a single release, so check its embedded tag against the same policy.
// The script is not verified yet. Do not run it before fetchVerified succeeds.
func upgradeInstaller(ctx context.Context, client *http.Client, current, requested, mirror string) (string, []byte, error) {
	if current == "dev" {
		current = version.Major
	}
	if requested == "" && !semver.IsValid(current) {
		return "", nil, errors.New("cannot determine installed major version, specify --version vX.Y.Z")
	}
	tag := requested
	if tag != "" && semver.Canonical(tag) != tag {
		return "", nil, fmt.Errorf("invalid release %q, expected vX.Y.Z", tag)
	}
	if mirror == "" {
		if tag == "" {
			var err error
			tag, err = latestStable(ctx, client, semver.Major(current))
			if err != nil {
				return "", nil, err
			}
			if semver.Compare(tag, current) <= 0 {
				return "", nil, nil
			}
		}
	}
	script, err := downloadUpgrade(ctx, client, releaseURL(mirror, tag)+"/install.sh", 1<<20)
	if err != nil {
		return "", nil, err
	}
	if !bytes.Contains(script, []byte("\n# tsid-user-install-v1\n")) {
		return "", nil, errors.New("release does not support user-only installation")
	}
	matches := installerTag.FindAllSubmatch(script, 2)
	if len(matches) != 1 {
		return "", nil, errors.New("missing or ambiguous installer release")
	}
	actual := string(matches[0][1])
	if semver.Canonical(actual) != actual || tag != "" && actual != tag {
		return "", nil, fmt.Errorf("unexpected installer release %q", actual)
	}
	if tag == "" { // A mirror with no explicit pin.
		if semver.Major(actual) != semver.Major(current) || semver.Prerelease(actual) != "" {
			return "", nil, fmt.Errorf("release %s requires an explicit --version", actual)
		}
		if semver.Compare(actual, current) <= 0 {
			return "", nil, nil
		}
	}
	return actual, script, nil
}

// GitHub's "latest" can point to another major or a maintenance release.
// Compare published versions numerically across all pages.
func latestStable(ctx context.Context, client *http.Client, major string) (string, error) {
	const releases = "https://api.github.com/repos/jhnlsn/tailscale-id/releases?per_page=100&page="
	var best string
	for page := 1; ; page++ {
		data, err := downloadUpgrade(ctx, client, fmt.Sprint(releases, page), 32<<20)
		if err != nil {
			return "", err
		}
		var items []struct {
			Tag        string `json:"tag_name"`
			Draft      bool   `json:"draft"`
			Prerelease bool   `json:"prerelease"`
		}
		if err := json.Unmarshal(data, &items); err != nil {
			return "", err
		}
		for _, r := range items {
			if r.Draft || r.Prerelease || semver.Canonical(r.Tag) != r.Tag || semver.Prerelease(r.Tag) != "" {
				continue
			}
			if semver.Major(r.Tag) == major && semver.Compare(r.Tag, best) > 0 {
				best = r.Tag
			}
		}
		if len(items) < 100 {
			return best, nil
		}
	}
}

func downloadUpgrade(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("refusing to download from a non-HTTPS URL: %s", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading %s: %s", url, res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("download too large: %s", url)
	}
	return b, err
}
