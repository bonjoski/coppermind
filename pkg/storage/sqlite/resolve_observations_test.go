package sqlite

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func TestSQLiteStore_ResolveObservationsByScopeDryRunAndBefore(t *testing.T) {
	store, err := NewSQLiteStore(filepath.Join(t.TempDir(), "bulk_resolve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()

	tOld := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	cutoff := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)

	seed := func(id, sc string, ts time.Time) {
		t.Helper()
		err := store.Store(ctx, &brain.MemoryNode{
			ID:         id,
			SessionID:  "default",
			Scope:      sc,
			Category:   "observation",
			Content:    "obs " + id,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "medium",
			Status:     "open",
			CreatedAt:  ts,
			UpdatedAt:  ts,
		})
		if err != nil {
			t.Fatalf("save %s: %v", id, err)
		}
	}

	seed("obs_old_root", "bonjoski/demo", tOld)
	seed("obs_old_child", "bonjoski/demo/sub", tOld)
	seed("obs_new_root", "bonjoski/demo", tNew)
	seed("obs_old_sibling", "bonjoski/other", tOld)

	// 1. Dry-run with before cutoff must count 2 (root + child) and mutate 0.
	nDry, err := store.ResolveObservationsByScope(ctx, "bonjoski/demo", cutoff, true)
	if err != nil || nDry != 2 {
		t.Fatalf("dry-run expected 2, got n=%d err=%v", nDry, err)
	}
	if n, _ := store.GetByID(ctx, "obs_old_root"); n.Status != "open" {
		t.Fatalf("dry-run mutated obs_old_root")
	}

	// 2. Real execute with before cutoff resolves exact 2; leaves newer obs and sibling scope open.
	nExec, err := store.ResolveObservationsByScope(ctx, "bonjoski/demo", cutoff, false)
	if err != nil || nExec != 2 {
		t.Fatalf("resolve expected 2, got n=%d err=%v", nExec, err)
	}
	for id, want := range map[string]string{
		"obs_old_root":    "resolved",
		"obs_old_child":   "resolved",
		"obs_new_root":    "open",
		"obs_old_sibling": "open",
	} {
		n, err := store.GetByID(ctx, id)
		if err != nil || n.Status != want {
			t.Errorf("%s status = %q (err=%v), want %q", id, n.Status, err, want)
		}
	}

	// 3. Concurrent cancellation race stress on ResolveWorkingObservations & ResolveObservationsByScope.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 2*time.Millisecond)
			defer cancel()
			_, _ = store.ResolveWorkingObservations(cctx, storage.WorkingResolveFilter{
				Scope:          "bonjoski/demo",
				RepoRootSHA256: "sha_race",
				Lenses:         []string{"security-architect"},
				AuditStages:    []string{"pre_commit_working"},
			})
			_, _ = store.ResolveObservationsByScope(cctx, "bonjoski/demo", cutoff, false)
		}()
	}
	wg.Wait()
}
