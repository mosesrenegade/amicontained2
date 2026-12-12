// Package version holds the build version information.
package version

import (
	"runtime"
	"runtime/debug"
)

// VERSION indicates which version of the binary is running. It is set at
// build time with -ldflags "-X github.com/mosesrenegade/amicontained2/version.VERSION=...".
var VERSION string

// GITCOMMIT indicates which git hash the binary was built off of. It is set at
// build time like VERSION.
var GITCOMMIT string

// Version returns VERSION, falling back to the module version recorded by
// `go install ...@version`.
func Version() string {
	if VERSION != "" {
		return VERSION
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "unknown"
}

// Commit returns GITCOMMIT, falling back to the VCS revision recorded by the
// Go toolchain.
func Commit() string {
	if GITCOMMIT != "" {
		return GITCOMMIT
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				return s.Value[:7]
			}
		}
	}
	return "unknown"
}

// GoVersion returns the Go version the binary was built with.
func GoVersion() string {
	return runtime.Version()
}
