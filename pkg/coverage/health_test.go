package coverage

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
	_ "modernc.org/sqlite"
)

func TestComputeTestHealth_ZeroBaselineReportsUnavailableCleanly(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.NewSQLiteStore(filepath.Join(t.TempDir(), "health_empty.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	repoDir := initTempGitRepo(t)
	writeRepoFile(t, repoDir, "pkg/a.go", "package pkg\nfunc A() int { return 1 }\n")
	writeRepoFile(t, repoDir, "pkg/a_test.go", "package pkg\nimport \"testing\"\nfunc TestA(t *testing.T) { if A() != 1 { t.Fail() } }\n")
	gitCommitAll(t, repoDir, "init")

	// Empty vault -> all rate/delta metrics must be unavailable (never fake 0%).
	sc, err := ComputeTestHealth(ctx, store, TestHealthOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeExact,
		RepoRoot:  repoDir,
	})
	if err != nil {
		t.Fatalf("ComputeTestHealth(empty): %v", err)
	}
	if sc.HasExplicitBaseline ||
		sc.OverallCoverageDeltaStatus != MetricStatusUnavailable || sc.OverallCoverageDeltaPct != nil ||
		sc.DiffLineTrendStatus != MetricStatusUnavailable || sc.DiffLineTrendMedianPct != nil ||
		sc.ConversionRateStatus != MetricStatusUnavailable || sc.ConversionRatePct != nil ||
		sc.WaiverRateStatus != MetricStatusUnavailable || sc.WaiverRatePct != nil ||
		sc.RecurrenceRateStatus != MetricStatusUnavailable || sc.RecurrenceRatePct != nil ||
		sc.AdversarialTestMix.DeltaStatus != MetricStatusUnavailable || sc.AdversarialTestMix.AdversarialAddedSinceBase != nil {
		t.Fatalf("expected all rate/delta metrics unavailable on empty repo, got %+v", sc)
	}
	if sc.AdversarialTestMix.Status != MetricStatusAvailable || sc.AdversarialTestMix.TotalTestFiles != 1 || sc.AdversarialTestMix.AdversarialTestFiles != 0 {
		t.Fatalf("expected 1 non-adversarial test file on disk, got %+v", sc.AdversarialTestMix)
	}

	// Non-baseline snapshot alone MUST still report OverallCoverageDeltaStatus = unavailable (no fake 0%).
	covPath := filepath.Join(t.TempDir(), "cover.out")
	_ = os.WriteFile(covPath, []byte("mode: set\npkg/a.go:2.1,2.28 1 1\n"), 0o600)
	if _, err := IngestFile(ctx, store, covPath, IngestOptions{
		Scope:    "bonjoski/demo",
		RepoRoot: repoDir,
	}); err != nil {
		t.Fatalf("IngestFile non-baseline: %v", err)
	}

	sc2, err := ComputeTestHealth(ctx, store, TestHealthOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeExact,
		RepoRoot:  repoDir,
	})
	if err != nil {
		t.Fatalf("ComputeTestHealth(non-baseline): %v", err)
	}
	if sc2.HasExplicitBaseline || sc2.OverallCoverageDeltaStatus != MetricStatusUnavailable || sc2.OverallCoverageDeltaPct != nil {
		t.Fatalf("non-baseline snapshot must keep overall coverage delta unavailable, got %+v", sc2)
	}
	if sc2.LatestTotalLinePct == nil || *sc2.LatestTotalLinePct != 100.0 {
		t.Fatalf("expected latest total line pct 100.0, got %v", sc2.LatestTotalLinePct)
	}
}

func TestComputeTestHealth_FullScorecardAndScopeIsolation(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.NewSQLiteStore(filepath.Join(t.TempDir(), "health_full.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	repoDir := initTempGitRepo(t)
	writeRepoFile(t, repoDir, "go.mod", "module github.com/bonjoski/demo\n\ngo 1.25.0\n")
	writeRepoFile(t, repoDir, "pkg/calc.go", "package pkg\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n")
	writeRepoFile(t, repoDir, "pkg/calc_test.go", "package pkg\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 { t.Fatal(\"bad\") }\n}\n")
	gitCommitAll(t, repoDir, "baseline")

	// 1. Baseline snapshot: 50.0% (lines 3-4 hit, lines 6-7 miss => 2/4)
	covBase := filepath.Join(t.TempDir(), "base.out")
	_ = os.WriteFile(covBase, []byte("mode: set\ngithub.com/bonjoski/demo/pkg/calc.go:3.24,4.14 1 1\ngithub.com/bonjoski/demo/pkg/calc.go:6.1,7.2 1 0\n"), 0o600)
	baseRes, err := IngestFile(ctx, store, covBase, IngestOptions{
		Scope:      "bonjoski/demo",
		RepoRoot:   repoDir,
		IsBaseline: true,
	})
	if err != nil {
		t.Fatalf("IngestFile baseline: %v", err)
	}

	// 2. Commit 2: add fuzz + race + negative test file, ingest 75.0% overall + 60.0% diff-line.
	writeRepoFile(t, repoDir, "pkg/parse_test.go", `package pkg
import (
	"errors"
	"testing"
)
func FuzzParse(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		t.Parallel()
		if errors.Is(nil, nil) {}
	})
}
`)
	gitCommitAll(t, repoDir, "add fuzz")

	diff60 := 60.0
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:            "bonjoski/demo",
		RepoRootSHA256:   baseRes.Snapshot.RepoRootSHA256,
		CommitSHA:        "commit-2",
		BaseRef:          "HEAD~1",
		Format:           "go",
		TotalLinesHit:    75,
		TotalLinesTotal:  100,
		TotalLinePct:     75.0,
		DiffLinesTotal:   10,
		DiffLinesCovered: 6,
		DiffLinePct:      &diff60,
		CreatedAt:        baseRes.Snapshot.CreatedAt.Add(1 * time.Minute),
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("upsert snap2: %v", err)
	}

	// 3. Commit 3: add negative-only test file, ingest 80.0% overall + 90.0% diff-line.
	writeRepoFile(t, repoDir, "pkg/neg_test.go", `package pkg
import "testing"
func TestNeg(t *testing.T) {
	wantErr := true
	if !wantErr { t.Fatal("nope") }
}
`)
	gitCommitAll(t, repoDir, "add neg")

	diff90 := 90.0
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:            "bonjoski/demo",
		RepoRootSHA256:   baseRes.Snapshot.RepoRootSHA256,
		CommitSHA:        "commit-3",
		BaseRef:          "HEAD~1",
		Format:           "go",
		TotalLinesHit:    80,
		TotalLinesTotal:  100,
		TotalLinePct:     80.0,
		DiffLinesTotal:   10,
		DiffLinesCovered: 9,
		DiffLinePct:      &diff90,
		CreatedAt:        baseRes.Snapshot.CreatedAt.Add(2 * time.Minute),
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("upsert snap3: %v", err)
	}
	// Doc-only snapshot (DiffLinePct = nil) must not dilute rolling median!
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/demo",
		RepoRootSHA256:  baseRes.Snapshot.RepoRootSHA256,
		CommitSHA:       "commit-4-docs",
		BaseRef:         "HEAD~1",
		Format:          "go",
		TotalLinesHit:   80,
		TotalLinesTotal: 100,
		TotalLinePct:    80.0,
		DiffLinePct:     nil,
		CreatedAt:       baseRes.Snapshot.CreatedAt.Add(3 * time.Minute),
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("upsert snap4: %v", err)
	}

	// 4. Seed resolved CRIT/HIGH observations:
	// - Cluster 1 (path-traversal): 2 occurrences across 2 distinct diffs (recurring = true) -> obs1 verified, obs2 waived
	// - Cluster 2 (sql-injection): 2 occurrences on the SAME diff_sha256 (multi-lens same commit => recurring = false!) -> obs3 verified, obs4 missing
	seedWithDiff := func(sc, sev, ep, msg, dh, diffSHA string) *brain.MemoryNode {
		n, rErr := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "s1",
			Scope:      sc,
			Category:   "observation",
			Content:    msg,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   sev,
			Status:     "resolved",
			DedupHash:  dh,
			Metadata: map[string]string{
				"entry_point": ep,
				"diff_sha256": diffSHA,
			},
		})
		if rErr != nil {
			t.Fatalf("Remember(%s): %v", dh, rErr)
		}
		return n
	}

	obs1 := seedWithDiff("bonjoski/demo", "critical", "pkg/calc.go:Open", "[CRITICAL] security-architect: CWE-22 path traversal #1", "h1", "diff-1")
	obs2 := seedWithDiff("bonjoski/demo", "high", "pkg/calc.go:Open", "[HIGH] security-architect: CWE-22 path traversal #2", "h2", "diff-2")
	obs3 := seedWithDiff("bonjoski/demo", "high", "pkg/db.go:Query", "[HIGH] security-architect: CWE-89 sql injection #1", "h3", "diff-same")
	_ = seedWithDiff("bonjoski/demo", "high", "pkg/db.go:Query", "[HIGH] red-team: CWE-89 sql injection #2", "h4", "diff-same")

	// Sibling scope data MUST NEVER leak into bonjoski/demo!
	sibObs := seedWithDiff("bonjoski/sibling", "critical", "pkg/sib.go:Leak", "[CRITICAL] red-team: CWE-798 hardcoded secret", "sib-1", "diff-sib1")
	_ = seedWithDiff("bonjoski/sibling", "critical", "pkg/sib.go:Leak", "[CRITICAL] red-team: CWE-798 hardcoded secret #2", "sib-2", "diff-sib2")
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/sibling",
		RepoRootSHA256:  "sib-sha",
		CommitSHA:       "sib-base",
		Format:          "go",
		IsBaseline:      true,
		TotalLinesHit:   10,
		TotalLinesTotal: 100,
		TotalLinePct:    10.0,
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("upsert sibling baseline: %v", err)
	}

	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{
		{
			ObservationID:  obs1.ID,
			Scope:          "bonjoski/demo",
			RepoRootSHA256: baseRes.Snapshot.RepoRootSHA256,
			TestRef:        "pkg/parse_test.go:FuzzParse",
			Status:         lenses.TestProofStatusVerified,
			CreatedAt:      baseRes.Snapshot.CreatedAt.Add(1 * time.Minute),
			UpdatedAt:      baseRes.Snapshot.CreatedAt.Add(1 * time.Minute),
		},
		{
			ObservationID:  obs2.ID,
			Scope:          "bonjoski/demo",
			RepoRootSHA256: baseRes.Snapshot.RepoRootSHA256,
			WaiverReason:   "Documentation comment clarification with zero code change",
			Status:         lenses.TestProofStatusWaived,
			CreatedAt:      baseRes.Snapshot.CreatedAt.Add(1 * time.Minute),
			UpdatedAt:      baseRes.Snapshot.CreatedAt.Add(1 * time.Minute),
		},
		{
			ObservationID:  obs3.ID,
			Scope:          "bonjoski/demo",
			RepoRootSHA256: baseRes.Snapshot.RepoRootSHA256,
			TestRef:        "pkg/neg_test.go:TestNeg",
			Status:         lenses.TestProofStatusVerified,
			CreatedAt:      baseRes.Snapshot.CreatedAt.Add(2 * time.Minute),
			UpdatedAt:      baseRes.Snapshot.CreatedAt.Add(2 * time.Minute),
		},
		{
			ObservationID:  sibObs.ID,
			Scope:          "bonjoski/sibling",
			RepoRootSHA256: "sib-sha",
			TestRef:        "pkg/sib_test.go:TestSib",
			Status:         lenses.TestProofStatusVerified,
		},
	}); err != nil {
		t.Fatalf("UpsertTestProofs: %v", err)
	}

	sc, err := ComputeTestHealth(ctx, store, TestHealthOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeExact,
		RepoRoot:  repoDir,
	})
	if err != nil {
		t.Fatalf("ComputeTestHealth: %v", err)
	}

	if sc.ResolvedCritHighCount != 4 || sc.VerifiedProofCount != 2 || sc.WaivedProofCount != 1 || sc.MissingProofCount != 1 {
		t.Fatalf("unexpected finding/proof counts: %+v", sc)
	}
	// Conversion: 2 / (4 - 1) = 66.67%
	if sc.ConversionRatePct == nil || *sc.ConversionRatePct != 66.67 {
		t.Fatalf("expected conversion rate 66.67%%, got %v", sc.ConversionRatePct)
	}
	// Waiver rate: 1 / 4 = 25.0%
	if sc.WaiverRatePct == nil || *sc.WaiverRatePct != 25.0 {
		t.Fatalf("expected waiver rate 25.0%%, got %v", sc.WaiverRatePct)
	}
	// Recurrence: 1 recurring out of 2 clusters = 50.0%
	if sc.TotalPatternClusters != 2 || sc.RecurringPatternClusters != 1 || sc.RecurrenceRatePct == nil || *sc.RecurrenceRatePct != 50.0 {
		t.Fatalf("expected 1/2 (50.0%%) recurring clusters, got %d/%d (%v)", sc.RecurringPatternClusters, sc.TotalPatternClusters, sc.RecurrenceRatePct)
	}
	// Overall Coverage Delta: 80.0 - 50.0 = +30.0 pp
	if !sc.HasExplicitBaseline || sc.OverallCoverageDeltaStatus != MetricStatusAvailable || sc.OverallCoverageDeltaPct == nil || *sc.OverallCoverageDeltaPct != 30.0 {
		t.Fatalf("expected overall delta +30.0 pp, got status=%s val=%v", sc.OverallCoverageDeltaStatus, sc.OverallCoverageDeltaPct)
	}
	// Diff-Line Median: median(60.0, 90.0) = 75.0%
	if sc.DiffLineTrendStatus != MetricStatusAvailable || sc.DiffLineTrendSampleCount != 2 || sc.DiffLineTrendMedianPct == nil || *sc.DiffLineTrendMedianPct != 75.0 {
		t.Fatalf("expected diff-line median 75.0%% over 2 snapshots, got status=%s samples=%d med=%v",
			sc.DiffLineTrendStatus, sc.DiffLineTrendSampleCount, sc.DiffLineTrendMedianPct)
	}

	mix := sc.AdversarialTestMix
	if mix.Status != MetricStatusAvailable || mix.TotalTestFiles != 3 || mix.AdversarialTestFiles != 2 ||
		mix.FuzzTestFiles != 1 || mix.NegativeAssertionFiles != 2 || mix.RaceTestedFiles != 1 {
		t.Fatalf("unexpected adversarial mix: %+v", mix)
	}
	if mix.DeltaStatus != MetricStatusAvailable ||
		mix.AdversarialAddedSinceBase == nil || *mix.AdversarialAddedSinceBase != 2 ||
		mix.FuzzAddedSinceBase == nil || *mix.FuzzAddedSinceBase != 1 ||
		mix.NegativeAddedSinceBase == nil || *mix.NegativeAddedSinceBase != 2 ||
		mix.RaceAddedSinceBase == nil || *mix.RaceAddedSinceBase != 1 ||
		mix.ProofVerifiedTestFiles != 2 ||
		mix.ProofVerifiedAddedSinceBase == nil || *mix.ProofVerifiedAddedSinceBase != 2 {
		t.Fatalf("unexpected adversarial mix delta: %+v", mix)
	}

	// Policy denial check.
	if _, err := ComputeTestHealth(ctx, store, TestHealthOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeExact,
		AllowScope: func(s string) bool {
			return s == "bonjoski/other"
		},
	}); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied, got %v", err)
	}
}

func TestComputeTestHealth_PreV12ReadOnlyVaultDegradesGracefully(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	// Minimal pre-v12 schema with memory_nodes only (missing coverage_snapshots & finding_test_proofs).
	if _, err := rawDB.Exec(`
		CREATE TABLE memory_nodes (
			id TEXT PRIMARY KEY,
			session_id TEXT NOT NULL,
			category TEXT NOT NULL,
			content TEXT NOT NULL,
			vector_blob BLOB,
			provenance TEXT NOT NULL,
			taint_score REAL DEFAULT 0.0,
			metadata_json TEXT,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			prev_hash TEXT NOT NULL DEFAULT '',
			hash TEXT NOT NULL DEFAULT '',
			expires_at INTEGER DEFAULT NULL,
			derived INTEGER NOT NULL DEFAULT 0,
			source_lens TEXT DEFAULT '',
			parent_ids_json TEXT DEFAULT '[]',
			severity TEXT DEFAULT '',
			status TEXT DEFAULT 'open',
			dedup_hash TEXT DEFAULT '',
			authority_tier TEXT NOT NULL DEFAULT 'TIER_3_EPISODIC',
			lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE',
			author_identity TEXT DEFAULT '',
			author_role TEXT DEFAULT '',
			superseded_by_id TEXT DEFAULT '',
			supersedes_id TEXT DEFAULT '',
			rationale TEXT DEFAULT '',
			advisory_ref TEXT DEFAULT '',
			embedding_model TEXT DEFAULT 'local-hash-128',
			embedding_dim INTEGER DEFAULT 128,
			access_count INTEGER DEFAULT 0,
			last_accessed_at INTEGER DEFAULT 0,
			content_sha256 TEXT DEFAULT '',
			scope TEXT NOT NULL DEFAULT ''
		);
	`); err != nil {
		t.Fatalf("create legacy memory_nodes: %v", err)
	}
	_ = rawDB.Close()

	roStore, err := sqlite.NewReadOnlySQLiteStoreFromURI(project.ReadOnlyURI(dbPath, true))
	if err != nil {
		t.Fatalf("NewReadOnlySQLiteStoreFromURI: %v", err)
	}
	defer roStore.Close()

	sc, err := ComputeTestHealth(context.Background(), roStore, TestHealthOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeExact,
	})
	if err != nil {
		t.Fatalf("expected pre-v12 read-only vault to degrade cleanly, got %v", err)
	}
	if sc.OverallCoverageDeltaStatus != MetricStatusUnavailable || sc.ConversionRateStatus != MetricStatusUnavailable {
		t.Fatalf("expected unavailable metrics on pre-v12 vault, got %+v", sc)
	}
}

func TestComputeTestHealth_SubtreeDoesNotCrossPairBaselineAcrossRepos(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.NewSQLiteStore(filepath.Join(t.TempDir(), "subtree_baseline.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	// repo-b has an older baseline; repo-a has a newer non-baseline snapshot and NO baseline.
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/repo-b",
		RepoRootSHA256:  "sha-b",
		CommitSHA:       "b1",
		Format:          "go",
		IsBaseline:      true,
		TotalLinesHit:   10,
		TotalLinesTotal: 100,
		TotalLinePct:    10.0,
		CreatedAt:       now.Add(-2 * time.Minute),
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("upsert repo-b baseline: %v", err)
	}
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/repo-a",
		RepoRootSHA256:  "sha-a",
		CommitSHA:       "a1",
		Format:          "go",
		IsBaseline:      false,
		TotalLinesHit:   80,
		TotalLinesTotal: 100,
		TotalLinePct:    80.0,
		CreatedAt:       now,
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("upsert repo-a latest: %v", err)
	}

	sc, err := ComputeTestHealth(ctx, store, TestHealthOptions{
		Scope:     "bonjoski",
		ScopeMode: scope.ModeSubtree,
	})
	if err != nil {
		t.Fatalf("ComputeTestHealth(subtree): %v", err)
	}
	if sc.HasExplicitBaseline || sc.OverallCoverageDeltaStatus != MetricStatusUnavailable || sc.OverallCoverageDeltaPct != nil {
		t.Fatalf("subtree query cross-paired repo-a latest with repo-b baseline: %+v", sc)
	}
}

func FuzzParseUnifiedDiffAddedTextByTestFile(f *testing.F) {
	f.Add("diff --git a/pkg/a_test.go b/pkg/a_test.go\n+++ b/pkg/a_test.go\n@@ -1,0 +1,2 @@\n+func FuzzX(f *testing.F) {}\n+t.Parallel()\n")
	f.Add("diff --git a/x b/x\n+++ b/../../etc/passwd_test.go\n@@ -0,0 +1 @@\n+pwn\n")
	f.Fuzz(func(t *testing.T, diffText string) {
		res := ParseUnifiedDiffAddedTextByTestFile(diffText)
		for p := range res {
			if isUnsafeFuzzedRelPath(p) || !lenses.IsAllowlistedTestFile(p) {
				t.Fatalf("unsafe or non-test diff path accepted: %q", p)
			}
		}
	})
}
