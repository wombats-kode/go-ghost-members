package ghost

import (
	"context"
	"testing"
)

func TestBrandImageRejectsOtherOrigins(t *testing.T) {
	for _, image := range []string{"http://pub.example/logo.png", "https://other.example/logo.png", "https://pub.example@other.example/logo.png", "https://pub.example/logo.png#fragment", "file:///etc/passwd"} {
		if _, err := BrandImage(context.Background(), "https://pub.example", image); err == nil {
			t.Fatalf("accepted %q", image)
		}
	}
}
