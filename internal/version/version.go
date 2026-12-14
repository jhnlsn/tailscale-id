// Package version carries build information set by goreleaser ldflags.
package version

import "runtime/debug"

// Set at build time with -ldflags "-X ...".
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// String returns a one-line description of the build.
func String() string {
	v, c := Version, Commit
	if c == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && len(s.Value) >= 12 {
					c = s.Value[:12]
				}
			}
			if v == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
				v = bi.Main.Version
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
