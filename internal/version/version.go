// Package version defines the canonical fallback version string for copatel binaries and servers.
package version

import "strings"

// Default is the fallback release version when not overridden at link time.
const Default = "v3.1.0"

// Resolve returns v when non-empty or Default otherwise.
func Resolve(v string) string {
	if clean := strings.TrimSpace(v); clean != "" {
		return clean
	}
	return Default
}
