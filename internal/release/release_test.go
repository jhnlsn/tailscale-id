package release

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// testdata holds the published manifest and signature of v0.3.0, and
// Sigstore's public trusted keys, so these tests need no network.
func load(t *testing.T) (trusted root.TrustedMaterial, manifest, signature []byte) {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	trusted, err := root.NewTrustedRootFromJSON(read("trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	return trusted, read(Manifest), read(Bundle)
}

func TestVerifyManifest(t *testing.T) {
	trusted, manifest, signature := load(t)
	if err := verifyManifest(trusted, manifest, signature, "v0.3.0"); err != nil {
		t.Fatalf("genuine release refused: %v", err)
	}
	tampered := bytes.Replace(manifest, []byte("bffff93b"), []byte("bffff93c"), 1)
	if bytes.Equal(tampered, manifest) {
		t.Fatal("nothing changed")
	}
	var parsed map[string]any
	if err := json.Unmarshal(signature, &parsed); err != nil {
		t.Fatal(err)
	}
	parsed["verificationMaterial"].(map[string]any)["tlogEntries"] = []any{}
	unlogged, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                string
		manifest, signature []byte
		tag                 string
	}{
		{"changed manifest", tampered, signature, "v0.3.0"},
		{"older release served as a newer one", manifest, signature, "v0.4.0"},
		{"tag prefix", manifest, signature, "v0.3"},
		{"no tag", manifest, signature, ""},
		{"empty signature", manifest, nil, "v0.3.0"},
		{"signature is not a bundle", manifest, []byte(`{}`), "v0.3.0"},
		{"no transparency log entry", manifest, unlogged, "v0.3.0"},
	} {
		if err := verifyManifest(trusted, tc.manifest, tc.signature, tc.tag); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestCheckFile(t *testing.T) {
	const sum = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" // "hello"
	for _, tc := range []struct{ name, manifest, file, data, want string }{
		{"match", sum + "  a\n", "a", "hello", ""},
		{"binary mode", sum + " *a\n", "a", "hello", ""},
		{"changed", sum + "  a\n", "a", "hello!", "mismatch"},
		{"not listed", sum + "  a.sig\n", "a", "hello", "not listed"},
		{"listed twice", sum + "  a\n" + sum + "  a\n", "a", "hello", "twice"},
		{"empty", "", "a", "hello", "not listed"},
	} {
		err := CheckFile([]byte(tc.manifest), tc.file, []byte(tc.data))
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.want)
		}
	}
}
