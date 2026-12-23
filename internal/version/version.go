// Package version carries build information set by goreleaser ldflags.
package version

import "runtime/debug"

// Major is the compatibility line for development builds. A new line
// requires an explicit change here and a migration plan for existing users.
const Major = "v0"

// Set at build time with -ldflags "-X ...".
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// Current uses the release tag, or Go's embedded module version for source builds.
func Current() string {
	if Version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
	}
	return Version
}

// String returns a one-line description of the build.
func String() string {
	v, c := Current(), Commit
	if c == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && len(s.Value) >= 12 {
					c = s.Value[:12]
				}
			}
		}
	}
	s := "tsid " + v
	if c != "" {
		s += " (" + c + ")"
	}
	if Date != "" {
		s += " built " + Date
	}
	return s
}
