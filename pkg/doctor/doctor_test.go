package doctor

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestDoctor_13PillarsAndCleanHomeWAL(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	cleanCwd := t.TempDir()

	// Isolate env so optional integrations report INFO rather than false-green PASS
	t.Setenv("COPPERMIND_PROFILE", "local")
	t.Setenv("COPPERMIND_PROJECT", "")
	t.Setenv("COPPERMIND_PROVIDER", "")
	t.Setenv("COPPERMIND_MODEL", "")
	t.Setenv("COPPERMIND_LITELLM_URL", "")
	t.Setenv("LOCKSMITH_SOCKET", "")

	rep := RunDiagnosticsWithOptions(ctx, DoctorOptions{
		DataDir: tmpDir,
		Cwd:     cleanCwd,
	})
	if len(rep.Pillars) != 13 {
		t.Fatalf("expected 13 diagnostic pillars, got %d", len(rep.Pillars))
	}
	if rep.VaultName != "default" {
		t.Errorf("expected clean-slate vault name 'default', got %q", rep.VaultName)
	}
	if !rep.WALMode {
		t.Errorf("expected WAL mode active on clean-slate bootstrap, got false")
	}
	if rep.SchemaVersion != sqlite.CurrentSchemaVersion {
		t.Errorf("expected schema version %d, got %d", sqlite.CurrentSchemaVersion, rep.SchemaVersion)
	}
	if !rep.Healthy {
		t.Errorf("expected clean-slate local report to be Healthy (warnings=%t failures=%t)", rep.HasWarnings, rep.HasFailures)
	}

	for _, p := range rep.Pillars {
		if p.Status == StatusFail {
			t.Errorf("diagnostic pillar failed: %s - %s", p.Name, p.Message)
		}
		if strings.HasPrefix(p.Name, "8.") && p.Status != StatusInfo {
			t.Errorf("expected unconfigured LiteLLM pillar to be INFO, got %s (%s)", p.Status, p.Message)
		}
		if strings.HasPrefix(p.Name, "9.") && p.Status != StatusInfo {
			t.Errorf("expected unconfigured/PATH-only Locksmith pillar to be INFO, got %s (%s)", p.Status, p.Message)
		}
		if strings.Contains(p.Message, "sk-proj-") {
			t.Errorf("secret probe leaked into diagnostic output: %s", p.Message)
		}
	}
}

func TestDoctor_LegacyRootDBMigrationAndBackwardCompat(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("failed to init store: %v", err)
	}
	defer store.Close()

	results := RunDiagnostics(ctx, tmpDir)
	if len(results) < 11 {
		t.Fatalf("expected at least 11 diagnostic pillars, got %d", len(results))
	}
	for _, p := range results {
		if p.Status == StatusFail {
			t.Errorf("diagnostic pillar failed: %s - %s", p.Name, p.Message)
		}
	}
}
