package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/jhnlsn/tailscale-id/internal/version"
)

var installerTag = regexp.MustCompile(`(?m)^RELEASE_VERSION="([^"]+)"$`)

// upgradeInstaller returns a nil script when no upgrade is needed. A mirror
// serves a single release, so check its embedded tag against the same policy.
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
		mirror = "https://github.com/jhnlsn/tailscale-id/releases/download/" + tag
	}
	script, err := downloadUpgrade(ctx, client, strings.TrimRight(mirror, "/")+"/install.sh", 1<<20)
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
