//go:build ghoststaging

package ghost

import "testing"

func TestStagingVersionOverride(t *testing.T) {
	t.Setenv("GHOST_STAGING_ANY_RELEASE", "")
	if Accepted("7.0.0") || StagingVersionOverride() {
		t.Fatal("staging override enabled without its flag")
	}
	t.Setenv("GHOST_STAGING_ANY_RELEASE", "true")
	if !Accepted("7.0.0") || !StagingVersionOverride() || Accepted("7.0.0-custom") {
		t.Fatal("staging flag must permit only a numeric release")
	}
	f := newFixture(t)
	f.version = "7.0.0"
	if err := f.client.CheckRelease(t.Context()); err != nil {
		t.Fatalf("staging release refused: %v", err)
	}
}
