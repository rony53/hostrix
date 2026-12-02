// Package version holds build metadata injected with -ldflags.
package version

var (
	Version = "0.2.0-dev"
	Commit  = "unknown"
)

func String() string { return Version + " (" + Commit + ")" }
