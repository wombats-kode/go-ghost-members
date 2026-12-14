//go:build ghoststaging

package ghost

import (
	"os"
	"regexp"
)

var numericRelease = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)

// StagingVersionOverride reports whether any numeric Ghost release is accepted. It
// needs both a ghoststaging build and GHOST_STAGING_ANY_RELEASE=true at run time.
// Identity and membership checks stay on.
func StagingVersionOverride() bool { return os.Getenv("GHOST_STAGING_ANY_RELEASE") == "true" }

func stagingAccepted(release string) bool {
	return StagingVersionOverride() && numericRelease.MatchString(release)
}
