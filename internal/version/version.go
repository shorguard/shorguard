// Package version carries build metadata, set with -ldflags at build time.
package version

// Version is overridden at build time: -ldflags "-X github.com/shorguard/shorguard/internal/version.Version=v0.1.0"
var Version = "dev"
