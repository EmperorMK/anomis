// Package build carries identity and terms into the binary.
//
// The version and the licence notice are compiled in rather than read from a file
// beside the executable, because a licence file does not travel: the single binary
// is what gets copied and redistributed, and a redistributor who never saw LICENSE
// cannot have been told what the terms were.
//
// Nothing here is meant to be unremovable. A string in a binary can be stripped by
// anyone determined, and the executable would still run. Its value is evidential: it
// fixes what the terms were in the artifact someone is holding, which is what a
// takedown or a dispute turns on.
package build

const (
	// Owner is the copyright holder.
	Owner = "emperormk01"

	// Notice includes the required attribution. The complete license text is
	// distributed separately in LICENSE and referenced by the CLI.
	Notice = "Required Notice: Copyright " + Owner + " (https://github.com/EmperorMK/anomis)\nPolyForm Noncommercial License 1.0.0"

	// LicenseURL points at the terms.
	LicenseURL = "See the LICENSE file distributed with this software."
)

// Version is the release version, plain (no v prefix), injected at link
// time with -ldflags "-X anomis/internal/build.Version=0.1.3".
//
// It is the single source every surface reads: the CLI version and usage
// lines add the v prefix for display, the MCP serverInfo reports the same
// value, and the default user-agent carries it too, so the surfaces cannot
// drift apart the way a hardcoded CLI version and a separate build version
// once did.
//
// The default below is what a plain `go build` from the tree reports: a
// development build of the current release line, not a release pretending
// to be one. The value is a var, not a const, because -X can only set a
// string variable.
var Version = "0.1.3-dev"
