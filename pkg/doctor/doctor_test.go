package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestDoctor_14PillarsAndCleanHomeWAL(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	cleanCwd := t.TempDir()

	// Isolate env & HOME so optional integrations and CMVEC1 packs report FALLBACK/INFO deterministically
	t.Setenv("HOME", t.TempDir())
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
	if len(rep.Pillars) != 14 {
		t.Fatalf("expected 14 diagnostic pillars, got %d", len(rep.Pillars))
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
	if !rep.HasInit {
		t.Errorf("expected clean-slate vault to report HasInit=true on empty Merkle chain")
	}
	if !rep.HasFallback {
		t.Errorf("expected clean-slate vault without CMVEC1 pack to report HasFallback=true")
	}

	for _, p := range rep.Pillars {
		if p.Status == StatusFail {
			t.Errorf("diagnostic pillar failed: %s - %s", p.Name, p.Message)
		}
		if strings.HasPrefix(p.Name, "4.") && p.Status != StatusFallback {
			t.Errorf("expected unconfigured CMVEC1 pillar to report FALLBACK, got %s (%s)", p.Status, p.Message)
		}
		if strings.HasPrefix(p.Name, "8.") && p.Status != StatusInfo {
			t.Errorf("expected unconfigured LiteLLM pillar to be INFO, got %s (%s)", p.Status, p.Message)
		}
		if strings.HasPrefix(p.Name, "9.") && p.Status != StatusInfo {
			t.Errorf("expected unconfigured/PATH-only Locksmith pillar to be INFO, got %s (%s)", p.Status, p.Message)
		}
		if strings.HasPrefix(p.Name, "12.") && p.Status != StatusInit {
			t.Errorf("expected empty Merkle vault pillar to report INIT, got %s (%s)", p.Status, p.Message)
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

func TestDoctor_DaemonUDSHygieneAndSymlinkRefusal(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	cleanCwd := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COPPERMIND_PROFILE", "local")

	// 1. Stale regular PID file triggers WARN without --fix, cleaned with --fix
	stalePID := filepath.Join(tmpDir, "coppermind.sock.pid")
	if err := os.WriteFile(stalePID, []byte("999999\n"), 0600); err != nil {
		t.Fatalf("write stale pid: %v", err)
	}
	repWarn := RunDiagnosticsWithOptions(ctx, DoctorOptions{DataDir: tmpDir, Cwd: cleanCwd})
	last := repWarn.Pillars[len(repWarn.Pillars)-1]
	if last.Status != StatusWarn {
		t.Errorf("expected WARN on stale PID without --fix, got %s (%s)", last.Status, last.Message)
	}
	repFix := RunDiagnosticsWithOptions(ctx, DoctorOptions{DataDir: tmpDir, Cwd: cleanCwd, Fix: true})
	lastFix := repFix.Pillars[len(repFix.Pillars)-1]
	if lastFix.Status != StatusPass {
		t.Errorf("expected PASS after --fix stale cleanup, got %s (%s)", lastFix.Status, lastFix.Message)
	}
	if _, err := os.Lstat(stalePID); !os.IsNotExist(err) {
		t.Errorf("expected stale PID to be removed by doctor --fix")
	}

	// 2. Symlink in daemon control path must FAIL closed even with --fix
	victim := filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(victim, []byte("do-not-touch"), 0600)
	if err := os.Symlink(victim, stalePID); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	repSym := RunDiagnosticsWithOptions(ctx, DoctorOptions{DataDir: tmpDir, Cwd: cleanCwd, Fix: true})
	lastSym := repSym.Pillars[len(repSym.Pillars)-1]
	if lastSym.Status != StatusFail {
		t.Errorf("expected FAIL closed on symlink daemon control path, got %s (%s)", lastSym.Status, lastSym.Message)
	}
}

func TestDoctor_SurfacesPersistedWorkerFailureSummaries(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	cleanCwd := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COPPERMIND_PROFILE", "local")
	t.Setenv("COPPERMIND_PROJECT", "")

	dbPath := filepath.Join(tmpDir, "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	payload := `[{"reason":"lens_engine_uninitialized","task_type":"reflect_lens","count":16,"last_error":"lens engine is not initialized on worker","last_at":"2026-12-26T12:00:00Z"}]`
	if err := store.SetVaultMetadata(ctx, "worker_failure_stats_json", payload); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	rep := RunDiagnosticsWithOptions(ctx, DoctorOptions{DataDir: tmpDir, Cwd: cleanCwd})
	if len(rep.WorkerFailures) != 1 || rep.WorkerFailures[0].Count != 16 || rep.WorkerFailures[0].Reason != "lens_engine_uninitialized" {
		t.Fatalf("expected WorkerFailures populated with lens_engine_uninitialized x16, got %+v", rep.WorkerFailures)
	}
	found := false
	for _, p := range rep.Pillars {
		if strings.HasPrefix(p.Name, "7.") {
			found = true
			if p.Status != StatusWarn || !strings.Contains(p.Message, "16") || !strings.Contains(p.Message, "lens_engine_uninitialized") {
				t.Fatalf("unexpected Pillar 7 status/message: %s - %s", p.Status, p.Message)
			}
		}
	}
	if !found {
		t.Fatalf("Pillar 7 missing from doctor report")
	}
}
