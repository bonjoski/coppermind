package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func floatPtr(v float64) *float64 {
	return &v
}

func TestSQLiteCoverage_BaselineImmutabilityAndScopeIsolation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "coppermind.db")
	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()

	// 1. Insert immutable baseline for repoA under bonjoski/repo-a.
	base, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/repo-a",
		RepoRootSHA256:  "repo_a_sha",
		CommitSHA:       "1111111",
		BaseRef:         "HEAD",
		Format:          "go",
		IsBaseline:      true,
		TotalLinesHit:   70,
		TotalLinesTotal: 100,
		TotalLinePct:    70.0,
		ContentSHA256:   "hash1",
		CreatedAt:       time.Now().UTC().Add(-2 * time.Minute),
		Files: []storage.CoverageFileMetricRecord{
			{RelPath: "pkg/a.go", LinesHit: 70, LinesTotal: 100, UncoveredLines: makeSeq(1, 300)},
		},
	}, storage.CoverageUpsertOptions{})
	if err != nil {
		t.Fatalf("upsert baseline: %v", err)
	}
	if len(base.Files) != 1 || len(base.Files[0].UncoveredLines) != maxStoredUncoveredLines {
		t.Fatalf("expected uncovered lines capped at %d, got %d", maxStoredUncoveredLines, len(base.Files[0].UncoveredLines))
	}

	// 2. Attempting a second baseline without --reset-baseline --confirm fails closed.
	_, err = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/repo-a",
		RepoRootSHA256:  "repo_a_sha",
		CommitSHA:       "2222222",
		Format:          "go",
		IsBaseline:      true,
		TotalLinesHit:   95,
		TotalLinesTotal: 100,
		TotalLinePct:    95.0,
	}, storage.CoverageUpsertOptions{})
	if !errors.Is(err, storage.ErrBaselineImmutable) {
		t.Fatalf("expected ErrBaselineImmutable on duplicate baseline, got %v", err)
	}

	// 3. --reset-baseline without --confirm also fails closed.
	_, err = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/repo-a",
		RepoRootSHA256:  "repo_a_sha",
		CommitSHA:       "2222222",
		Format:          "go",
		IsBaseline:      true,
		TotalLinesHit:   95,
		TotalLinesTotal: 100,
		TotalLinePct:    95.0,
	}, storage.CoverageUpsertOptions{ResetBaseline: true, ConfirmReset: false})
	if !errors.Is(err, storage.ErrBaselineImmutable) {
		t.Fatalf("expected ErrBaselineImmutable without confirm, got %v", err)
	}

	// 4. Non-baseline re-ingest at the exact same (commit, format) as baseline cannot overwrite/demote baseline.
	_, err = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/repo-a",
		RepoRootSHA256:  "repo_a_sha",
		CommitSHA:       "1111111",
		Format:          "go",
		IsBaseline:      false,
		TotalLinesHit:   99,
		TotalLinesTotal: 100,
		TotalLinePct:    99.0,
	}, storage.CoverageUpsertOptions{})
	if !errors.Is(err, storage.ErrBaselineImmutable) {
		t.Fatalf("expected ErrBaselineImmutable when overwriting baseline commit without reset, got %v", err)
	}

	// 5. Normal non-baseline snapshot on commit 2222222 succeeds with diff_line_pct = nil (doc-only).
	snap2, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:            "bonjoski/repo-a",
		RepoRootSHA256:   "repo_a_sha",
		CommitSHA:        "2222222",
		BaseRef:          "HEAD~1",
		Format:           "go",
		IsBaseline:       false,
		TotalLinesHit:    82,
		TotalLinesTotal:  100,
		TotalLinePct:     82.0,
		DiffLinesTotal:   0,
		DiffLinesCovered: 0,
		DiffLinePct:      nil,
		CreatedAt:        time.Now().UTC().Add(-1 * time.Minute),
	}, storage.CoverageUpsertOptions{})
	if err != nil {
		t.Fatalf("upsert snap2: %v", err)
	}
	if snap2.DiffLinePct != nil {
		t.Fatalf("expected nil DiffLinePct, got %v", *snap2.DiffLinePct)
	}

	// 6. Seed sibling and parent scopes and verify strict isolation.
	for _, sc := range []string{"bonjoski", "bonjoski/repo-b"} {
		_, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
			Scope:           sc,
			RepoRootSHA256:  "sha_" + sc,
			CommitSHA:       "3333333",
			Format:          "lcov",
			IsBaseline:      true,
			TotalLinesHit:   50,
			TotalLinesTotal: 100,
			TotalLinePct:    50.0,
			DiffLinePct:     floatPtr(100.0),
		}, storage.CoverageUpsertOptions{})
		if err != nil {
			t.Fatalf("seed scope %s: %v", sc, err)
		}
	}

	repoASnaps, err := store.ListCoverageSnapshots(ctx, storage.CoverageQueryFilter{
		Scope:     "bonjoski/repo-a",
		ScopeMode: scope.ModeExact,
	})
	if err != nil {
		t.Fatalf("ListCoverageSnapshots: %v", err)
	}
	if len(repoASnaps) != 2 {
		t.Fatalf("expected 2 snapshots for bonjoski/repo-a, got %d", len(repoASnaps))
	}
	for _, s := range repoASnaps {
		if s.Scope != "bonjoski/repo-a" {
			t.Fatalf("cross-scope leak detected: got %q", s.Scope)
		}
	}

	// 7. Explicit --reset-baseline --confirm replaces baseline cleanly while keeping old snapshot.
	newBase, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/repo-a",
		RepoRootSHA256:  "repo_a_sha",
		CommitSHA:       "4444444",
		Format:          "go",
		IsBaseline:      true,
		TotalLinesHit:   85,
		TotalLinesTotal: 100,
		TotalLinePct:    85.0,
		CreatedAt:       time.Now().UTC(),
	}, storage.CoverageUpsertOptions{ResetBaseline: true, ConfirmReset: true})
	if err != nil {
		t.Fatalf("reset baseline with confirm: %v", err)
	}
	gotBase, err := store.GetBaselineCoverageSnapshot(ctx, "bonjoski/repo-a", "repo_a_sha")
	if err != nil {
		t.Fatalf("GetBaselineCoverageSnapshot: %v", err)
	}
	if gotBase == nil || gotBase.ID != newBase.ID {
		t.Fatalf("expected active baseline %q, got %+v", newBase.ID, gotBase)
	}
}

func TestSQLiteCoverage_MigrationFromV11AndConcurrentWAL(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy_v11.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 11;`); err != nil {
		t.Fatalf("set v11: %v", err)
	}
	_ = rawDB.Close()

	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore migration: %v", err)
	}
	defer store.Close()

	var userVer int
	if err := store.DB().QueryRow("PRAGMA user_version").Scan(&userVer); err != nil {
		t.Fatalf("query user_version: %v", err)
	}
	if userVer != CurrentSchemaVersion {
		t.Fatalf("expected user_version=%d after migration, got %d", CurrentSchemaVersion, userVer)
	}

	// N=8 parallel writers + readers stress test.
	var wg sync.WaitGroup
	ctx := context.Background()
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, uErr := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
				Scope:           fmt.Sprintf("bonjoski/wt-%d", idx),
				RepoRootSHA256:  fmt.Sprintf("sha-%d", idx),
				CommitSHA:       fmt.Sprintf("commit-%d", idx),
				Format:          "go",
				IsBaseline:      true,
				TotalLinesHit:   80 + idx,
				TotalLinesTotal: 100,
				TotalLinePct:    float64(80 + idx),
				Files: []storage.CoverageFileMetricRecord{
					{RelPath: "main.go", LinesHit: 80 + idx, LinesTotal: 100, UncoveredLines: []int{1, 2, 3}},
				},
			}, storage.CoverageUpsertOptions{})
			if uErr != nil {
				errs <- uErr
				return
			}
			snaps, lErr := store.ListCoverageSnapshots(ctx, storage.CoverageQueryFilter{
				Scope:     fmt.Sprintf("bonjoski/wt-%d", idx),
				ScopeMode: scope.ModeExact,
			})
			if lErr != nil {
				errs <- lErr
				return
			}
			if len(snaps) != 1 {
				errs <- fmt.Errorf("worker %d expected 1 snapshot, got %d", idx, len(snaps))
				return
			}
			metrics, mErr := store.GetCoverageFileMetrics(ctx, snaps[0].ID)
			if mErr != nil || len(metrics) != 1 {
				errs <- fmt.Errorf("worker %d file metrics err=%v len=%d", idx, mErr, len(metrics))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent N=8 error: %v", e)
	}
}

func makeSeq(start, count int) []int {
	out := make([]int, count)
	for i := 0; i < count; i++ {
		out[i] = start + i
	}
	return out
}
