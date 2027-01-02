package version

import (
	"strings"
	"testing"

	kitbuildinfo "github.com/bonjoski/kit/buildinfo"
)

func TestVersion_Format(t *testing.T) {
	if Version != "1.2.0" {
		t.Fatalf("expected Version 1.2.0, got %q", Version)
	}
	if SchemaVersion < 11 {
		t.Fatalf("expected SchemaVersion >= 11, got %d", SchemaVersion)
	}
	str := String()
	if !strings.Contains(str, Version) {
		t.Errorf("expected version string to contain %q, got %q", Version, str)
	}
	if err := kitbuildinfo.CheckVersionFile("../../VERSION", Version); err != nil {
		t.Errorf("VERSION file check failed: %v", err)
	}
	if Commit != "dev" && len(Commit) > 12 {
		t.Errorf("expected Commit truncated to <=12 chars, got %q (len=%d)", Commit, len(Commit))
	}
}
