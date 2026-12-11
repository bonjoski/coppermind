package version

import (
	"os"
	"strings"
	"testing"
)

func TestVersion_Format(t *testing.T) {
	if Version != "0.13.0" {
		t.Fatalf("expected Version 0.13.0, got %q", Version)
	}
	if SchemaVersion < 11 {
		t.Fatalf("expected SchemaVersion >= 11, got %d", SchemaVersion)
	}
	str := String()
	if !strings.Contains(str, Version) {
		t.Errorf("expected version string to contain %q, got %q", Version, str)
	}
	raw, err := os.ReadFile("../../VERSION")
	if err != nil {
		t.Fatalf("failed reading ../../VERSION: %v", err)
	}
	if got := strings.TrimSpace(string(raw)); got != Version {
		t.Errorf("VERSION file drift: VERSION=%q != pkg/version.Version=%q", got, Version)
	}
}
