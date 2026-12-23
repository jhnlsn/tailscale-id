package version

import (
	"strings"
	"testing"
)

func TestBuildDescription(t *testing.T) {
	v, c, d := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = v, c, d })
	Version, Commit, Date = "v0.4.1", "abc123", "2026-01-02"
	if got := String(); got != "tsid v0.4.1 (abc123) built 2026-01-02" {
		t.Fatal(got)
	}
	Version, Commit, Date = "dev", "", ""
	// The toolchain may supply a module version and VCS revision.
	got := String()
	if Current() == "" || !strings.HasPrefix(got, "tsid "+Current()) ||
		strings.Contains(got, " built ") || strings.Contains(got, "()") || strings.Contains(got, "(devel)") {
		t.Fatalf("missing build metadata: %q", got)
	}
}
