// Package release checks that release files were published by this project's
// release workflow.
//
// The workflow signs checksums.txt with a short-lived Sigstore certificate that
// names the workflow and the tag it ran for. checksums.txt lists the SHA-256 of
// every other file, including install.sh.
package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Names of the signed manifest and its signature in every release.
const (
	Manifest = "checksums.txt"
	Bundle   = "checksums.txt.sigstore.json"
)

const (
	issuer   = "https://token.actions.githubusercontent.com"
	workflow = "https://github.com/jhnlsn/tailscale-id/.github/workflows/release.yml@refs/tags/"
)

// VerifyManifest checks that the release workflow signed manifest while
// running for exactly this tag. It fetches Sigstore's current trusted keys,
// starting from the root of trust built into the sigstore library.
func VerifyManifest(ctx context.Context, manifest, signature []byte, tag string) error {
	opts := tuf.DefaultOptions()
	opts.Context = ctx
	opts.DisableLocalCache = true
	client, err := tuf.New(opts)
	if err != nil {
		return fmt.Errorf("fetching Sigstore's trusted keys: %w", err)
	}
	trusted, err := root.GetTrustedRoot(client)
	if err != nil {
		return fmt.Errorf("fetching Sigstore's trusted keys: %w", err)
	}
	return verifyManifest(trusted, manifest, signature, tag)
}

func verifyManifest(trusted root.TrustedMaterial, manifest, signature []byte, tag string) error {
	if tag == "" {
		return fmt.Errorf("no release tag to verify %s against", Manifest)
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(signature); err != nil {
		return fmt.Errorf("reading %s: %w", Bundle, err)
	}
	v, err := verify.NewVerifier(trusted,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1))
	if err != nil {
		return err
	}
	id, err := verify.NewShortCertificateIdentity(issuer, "", workflow+tag, "")
	if err != nil {
		return err
	}
	if _, err := v.Verify(&b, verify.NewPolicy(
		verify.WithArtifact(bytes.NewReader(manifest)),
		verify.WithCertificateIdentity(id))); err != nil {
		return fmt.Errorf("%s is not signed by the %s release: %w", Manifest, tag, err)
	}
	return nil
}

// CheckFile compares data with the SHA-256 that a verified manifest lists for
// name.
func CheckFile(manifest []byte, name string, data []byte) error {
	want := ""
	for line := range strings.Lines(string(manifest)) {
		f := strings.Fields(line)
		if len(f) != 2 || strings.TrimPrefix(f[1], "*") != name {
			continue
		}
		if want != "" {
			return fmt.Errorf("%s is listed twice in %s", name, Manifest)
		}
		want = f[0]
	}
	if want == "" {
		return fmt.Errorf("%s is not listed in %s", name, Manifest)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("checksum mismatch for %s (expected %s, got %s)", name, want, got)
	}
	return nil
}
