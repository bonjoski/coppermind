// Package version defines the single source of truth for the Coppermind project version,
// build commit hash, and build timestamp via github.com/bonjoski/kit/buildinfo.
package version

import (
	"fmt"
	"runtime"
	"strings"

	kitbuildinfo "github.com/bonjoski/kit/buildinfo"
)

var (
	// Version is the current semantic version of Coppermind.
	Version = "1.1.0"

	// SchemaVersion is the current SQLite vault schema version (PRAGMA user_version).
	SchemaVersion = 13

	// Commit is the git commit SHA injected at build time via -ldflags.
	Commit = "dev"

	// BuildTime is the ISO-8601/RFC-3339 build timestamp injected at build time via -ldflags.
	BuildTime = ""
)

func init() {
	c := Commit
	if c == "dev" {
		c = ""
	}
	info := kitbuildinfo.Resolve("coppermind", Version, c, BuildTime)
	if info.Commit != "" && info.Commit != "none" {
		commit := strings.TrimSpace(info.Commit)
		if len(commit) > 12 {
			commit = commit[:12]
		}
		Commit = commit
	}
	if info.Date != "" && info.Date != "unknown" {
		BuildTime = info.Date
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
