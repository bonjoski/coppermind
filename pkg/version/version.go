// Package version defines the single source of truth for the Coppermind project version,
// build commit hash, and build timestamp.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

var (
	// Version is the current semantic version of Coppermind.
	Version = "0.13.1"

	// SchemaVersion is the current SQLite vault schema version (PRAGMA user_version).
	SchemaVersion = 11

	// Commit is the git commit SHA injected at build time via -ldflags.
	Commit = "dev"

	// BuildTime is the ISO-8601/RFC-3339 build timestamp injected at build time via -ldflags.
	BuildTime = ""
)

func init() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if (Commit == "" || Commit == "dev") && s.Value != "" {
					if len(s.Value) > 12 {
						Commit = s.Value[:12]
					} else {
						Commit = s.Value
					}
				}
			case "vcs.time":
				if BuildTime == "" && s.Value != "" {
					BuildTime = s.Value
				}
			}
		}
	}
}

// OSArch returns the normalized runtime OS and architecture tuple.
func OSArch() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// String returns formatted version details.
func String() string {
	if Commit != "dev" && Commit != "" {
		if BuildTime != "" {
			return fmt.Sprintf("%s (%s, %s)", Version, Commit, BuildTime)
		}
		return fmt.Sprintf("%s (%s)", Version, Commit)
	}
	return Version
}
