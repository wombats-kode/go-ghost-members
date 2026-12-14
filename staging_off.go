//go:build !ghoststaging

package ghost

// StagingVersionOverride is false in every normal build.
func StagingVersionOverride() bool { return false }

func stagingAccepted(string) bool { return false }
