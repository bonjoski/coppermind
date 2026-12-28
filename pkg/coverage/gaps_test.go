package coverage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func seedResolvedObs(t *testing.T, mgr *brain.Manager, sc, sev, entryPoint, content, dedup string) *brain.MemoryNode {
	t.Helper()
	node, err := mgr.Remember(context.Background(), brain.RememberRequest{
		SessionID:  "s1",
		Scope:      sc,
		Category:   "observation",
		Content:    content,
		Provenance: brain.ProvenanceLocalWorkspace,
		Derived:    true,
		SourceLens: "security-architect",
		Severity:   sev,
		Status:     "resolved",
		DedupHash:  dedup,
		Metadata: map[string]string{
			"entry_point": entryPoint,
		},
	})
	if err != nil {
		t.Fatalf("seedResolvedObs(%s): %v", dedup, err)
	}
	return node
}

func TestAuditTestGaps_RiskRankingAndScopeIsolation(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "gaps.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()
	ctx := context.Background()

	repoDir := t.TempDir()
	repoSHA := lenses.ComputeRepoRootSHA256(repoDir)

	// Seed high-coverage recurring SQLi cluster (95% cov) and low-coverage recurring path-traversal cluster (20% cov) in bonjoski/demo.
	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/db/high_cov.go:Query", "[HIGH] security-architect: CWE-89 SQL injection via string concat #1", "hi-1")
	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/db/high_cov.go:Query", "[HIGH] security-architect: CWE-89 SQL injection via string concat #2", "hi-2")
	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/fs/low_cov.go:Open", "[HIGH] security-architect: CWE-22 path traversal via os.Open #1", "lo-1")
	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/fs/low_cov.go:Open", "[HIGH] security-architect: CWE-22 path traversal via os.Open #2", "lo-2")

	// Seed single HIGH (must NOT surface) and single CRITICAL with missing proof (MUST surface).
	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/one/one.go:One", "[HIGH] security-architect: SSRF single finding", "one-hi")
	seedResolvedObs(t, mgr, "bonjoski/demo", "critical", "pkg/crit/auth.go:Verify", "[CRITICAL] red-team: CWE-347 signature verification bypass", "one-crit")

	// Seed sibling repo recurring CRIT/HIGH findings and low coverage: MUST NEVER leak into bonjoski/demo.
	seedResolvedObs(t, mgr, "bonjoski/other-repo", "critical", "pkg/sib/secret.go:Leak", "[CRITICAL] red-team: CWE-798 hardcoded secret #1", "sib-1")
	seedResolvedObs(t, mgr, "bonjoski/other-repo", "critical", "pkg/sib/secret.go:Leak", "[CRITICAL] red-team: CWE-798 hardcoded secret #2", "sib-2")

	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/demo",
		RepoRootSHA256:  repoSHA,
		CommitSHA:       "abc123",
		Format:          "go",
		TotalLinesHit:   115,
		TotalLinesTotal: 200,
		TotalLinePct:    57.5,
		CreatedAt:       time.Now().UTC(),
		Files: []storage.CoverageFileMetricRecord{
			{RelPath: "pkg/fs/low_cov.go", LinesHit: 20, LinesTotal: 100},
			{RelPath: "pkg/crit/auth.go", LinesHit: 50, LinesTotal: 100},
			{RelPath: "pkg/db/high_cov.go", LinesHit: 95, LinesTotal: 100},
		},
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("UpsertCoverageSnapshot(demo): %v", err)
	}
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/other-repo",
		RepoRootSHA256:  "other-sha",
		CommitSHA:       "def456",
		Format:          "go",
		TotalLinesHit:   5,
		TotalLinesTotal: 100,
		TotalLinePct:    5.0,
		CreatedAt:       time.Now().UTC(),
		Files: []storage.CoverageFileMetricRecord{
			{RelPath: "pkg/sib/secret.go", LinesHit: 5, LinesTotal: 100},
		},
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("UpsertCoverageSnapshot(other): %v", err)
	}

	rep, err := AuditTestGaps(ctx, store, TestGapsOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeExact,
		RepoRoot:  repoDir,
		Limit:     20,
	})
	if err != nil {
		t.Fatalf("AuditTestGaps: %v", err)
	}
	if !rep.CoverageAvailable || rep.RepoMedianCoveragePct == nil || *rep.RepoMedianCoveragePct != 50.0 {
		t.Fatalf("expected coverage available with 50.0%% median, got avail=%t med=%v", rep.CoverageAvailable, rep.RepoMedianCoveragePct)
	}
	if len(rep.Gaps) != 3 {
		t.Fatalf("expected 3 gaps (low_cov path-traversal, single CRIT crypto-verification, high_cov sql-injection), got %d: %+v", len(rep.Gaps), rep.Gaps)
	}
	for _, g := range rep.Gaps {
		if g.Scope != "bonjoski/demo" || g.PatternKey == "hardcoded-secret" || g.PatternKey == "ssrf" {
			t.Fatalf("unexpected sibling leak or single-HIGH finding in gaps: %+v", g)
		}
	}
	// Low-coverage file (20%) with recurring HIGH findings MUST rank above high-coverage file (95%).
	if rep.Gaps[0].PatternKey != "path-traversal" {
		t.Fatalf("expected low-coverage path-traversal ranked #1, got #1=%s (score=%.2f) #2=%s (score=%.2f) #3=%s (score=%.2f)",
			rep.Gaps[0].PatternKey, rep.Gaps[0].RiskScore,
			rep.Gaps[1].PatternKey, rep.Gaps[1].RiskScore,
			rep.Gaps[2].PatternKey, rep.Gaps[2].RiskScore)
	}
	var sqlIdx, ptIdx = -1, -1
	for i, g := range rep.Gaps {
		if g.PatternKey == "path-traversal" {
			ptIdx = i
		}
		if g.PatternKey == "sql-injection" {
			sqlIdx = i
		}
	}
	if ptIdx < 0 || sqlIdx < 0 || rep.Gaps[ptIdx].RiskScore <= rep.Gaps[sqlIdx].RiskScore {
		t.Fatalf("expected path-traversal (low cov) risk > sql-injection (high cov) risk: %+v", rep.Gaps)
	}

	// Policy enforcement: restricted AllowScope denies ModeAll and foreign scopes.
	if _, err := AuditTestGaps(ctx, store, TestGapsOptions{
		Scope:     "bonjoski/other-repo",
		ScopeMode: scope.ModeExact,
		AllowScope: func(s string) bool {
			return s == "bonjoski/demo"
		},
	}); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for disallowed scope, got %v", err)
	}
	if _, err := AuditTestGaps(ctx, store, TestGapsOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeAll,
		AllowScope: func(s string) bool {
			return s == "bonjoski/demo"
		},
	}); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for ModeAll under restricted AllowScope, got %v", err)
	}
}

func TestAuditTestGaps_PairedTraitChecksSymlinkSafeAndProofJoin(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "traits.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()
	ctx := context.Background()

	repo := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside_test.go")
	_ = os.WriteFile(outside, []byte("package x\nfunc FuzzTrap(f *testing.F){}\n"), 0600)

	// 1. concurrency-race file with paired test lacking t.Parallel/goroutines.
	_ = os.MkdirAll(filepath.Join(repo, "pkg", "cache"), 0700)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "cache", "mem.go"), []byte("package cache\nfunc Put(){}\n"), 0600)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "cache", "mem_test.go"), []byte("package cache\nimport \"testing\"\nfunc TestPut(t *testing.T){}\n"), 0600)

	// 2. path-traversal file with symlinked test pointing outside repoRoot -> refused fail-closed as missing paired test.
	_ = os.MkdirAll(filepath.Join(repo, "pkg", "fs"), 0700)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "fs", "read.go"), []byte("package fs\nfunc Read(){}\n"), 0600)
	_ = os.Symlink(outside, filepath.Join(repo, "pkg", "fs", "read_test.go"))

	// 3. covered sql-injection file with verified proofs + table/negative test + 90% cov -> omitted by default.
	_ = os.MkdirAll(filepath.Join(repo, "pkg", "ok"), 0700)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "ok", "sql.go"), []byte("package ok\nfunc Query(){}\n"), 0600)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "ok", "sql_test.go"), []byte("package ok\nimport \"testing\"\nfunc TestQuery(t *testing.T){ cases := []struct{wantErr bool}{{true}}; _ = cases }\n"), 0600)

	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/cache/mem.go:Put", "[HIGH] systems-architect: data race in cache Put #1", "race-1")
	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/cache/mem.go:Put", "[HIGH] systems-architect: data race in cache Put #2", "race-2")
	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/fs/read.go:Read", "[HIGH] security-architect: CWE-22 path traversal #1", "pt-1")
	seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/fs/read.go:Read", "[HIGH] security-architect: CWE-22 path traversal #2", "pt-2")

	ok1 := seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/ok/sql.go:Query", "[HIGH] security-architect: CWE-89 sql injection #1", "ok-1")
	ok2 := seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/ok/sql.go:Query", "[HIGH] security-architect: CWE-89 sql injection #2", "ok-2")

	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{
		{ObservationID: ok1.ID, Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", TestRef: "pkg/ok/sql_test.go:TestQuery", Status: "verified"},
		{ObservationID: ok2.ID, Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", TestRef: "pkg/ok/sql_test.go:TestQuery", Status: "verified"},
	}); err != nil {
		t.Fatalf("UpsertTestProofs: %v", err)
	}

	rep, err := AuditTestGaps(ctx, store, TestGapsOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeExact,
		RepoRoot:  repo,
	})
	if err != nil {
		t.Fatalf("AuditTestGaps: %v", err)
	}
	if len(rep.Gaps) != 2 {
		t.Fatalf("expected 2 gap clusters (covered sql-injection omitted), got %d: %+v", len(rep.Gaps), rep.Gaps)
	}

	foundRace, foundPT := false, false
	for _, g := range rep.Gaps {
		switch g.PatternKey {
		case "concurrency-race":
			foundRace = true
			if !containsStr(g.MissingTraits, "race_safe") {
				t.Fatalf("expected concurrency-race missing race_safe trait, got %+v", g.MissingTraits)
			}
		case "path-traversal":
			foundPT = true
			if !containsStr(g.GapReasons, "paired_test_missing") {
				t.Fatalf("expected symlinked test file refused as paired_test_missing, got %+v", g.GapReasons)
			}
			for _, tr := range g.ObservedTraits {
				if tr == "fuzz" {
					t.Fatalf("SECURITY VIOLATION: symlinked outside test file traits leaked: %+v", g.ObservedTraits)
				}
			}
		default:
			t.Fatalf("unexpected gap pattern: %s", g.PatternKey)
		}
	}
	if !foundRace || !foundPT {
		t.Fatalf("missing expected gap clusters: race=%t pt=%t", foundRace, foundPT)
	}

	// IncludeCovered surfaces the verified sql-injection cluster cleanly.
	repAll, err := AuditTestGaps(ctx, store, TestGapsOptions{
		Scope:          "bonjoski/demo",
		ScopeMode:      scope.ModeExact,
		RepoRoot:       repo,
		IncludeCovered: true,
	})
	if err != nil || len(repAll.Gaps) != 3 {
		t.Fatalf("expected 3 clusters with IncludeCovered=true, got err=%v len=%d", err, len(repAll.Gaps))
	}
	for _, g := range repAll.Gaps {
		if g.PatternKey == "sql-injection" && g.VerifiedProofCount != 2 {
			t.Fatalf("expected VerifiedProofCount=2 on sql-injection, got %+v", g)
		}
	}
	_ = strings.Contains
}

func containsStr(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func TestAuditTestGaps_DeniesEmptyScopeUnderRestrictedPolicy(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "pol.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	allow := func(s string) bool { return s == "bonjoski/demo" }
	if _, err := AuditTestGaps(context.Background(), store, TestGapsOptions{
		Scope:      "",
		ScopeMode:  scope.ModeSubtree,
		AllowScope: allow,
	}); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied on empty scope under restricted policy, got %v", err)
	}
	if _, err := FindBriefTestGapHotspot(context.Background(), store, BriefHotspotOptions{
		Scope:        "",
		ScopeMode:    scope.ModeSubtree,
		AllowScope:   allow,
		TouchedFiles: []string{"pkg/a.go"},
	}); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied in FindBriefTestGapHotspot on empty scope, got %v", err)
	}
}

func TestFindBriefTestGapHotspot_ProofLookupNotTruncatedByLimit(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "proof_limit.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()
	ctx := context.Background()

	obs1 := seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/auth/tok.go:Verify", "[HIGH] security-architect: CWE-347 signature check #1", "tok-1")
	obs2 := seedResolvedObs(t, mgr, "bonjoski/demo", "high", "pkg/auth/tok.go:Verify", "[HIGH] security-architect: CWE-347 signature check #2", "tok-2")

	// Persist older verified proofs for obs1/obs2, then flood 220 newer unrelated proofs.
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{
		{ObservationID: obs1.ID, Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", TestRef: "pkg/auth/tok_test.go:TestVerify", Status: "verified", UpdatedAt: time.Now().UTC().Add(-24 * time.Hour)},
		{ObservationID: obs2.ID, Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", TestRef: "pkg/auth/tok_test.go:TestVerify", Status: "verified", UpdatedAt: time.Now().UTC().Add(-24 * time.Hour)},
	}); err != nil {
		t.Fatalf("UpsertTestProofs target: %v", err)
	}
	bulk := make([]storage.TestProofRecord, 0, 220)
	for i := 0; i < 220; i++ {
		bulk = append(bulk, storage.TestProofRecord{
			ObservationID:  filepath.ToSlash("flood_" + string(rune('a'+i/26)) + string(rune('a'+i%26))),
			Scope:          "bonjoski/demo",
			RepoRootSHA256: "demo-sha",
			TestRef:        "pkg/other/o_test.go:TestO",
			Status:         "verified",
			UpdatedAt:      time.Now().UTC().Add(time.Duration(i) * time.Second),
		})
	}
	if err := store.UpsertTestProofs(ctx, bulk); err != nil {
		t.Fatalf("UpsertTestProofs bulk: %v", err)
	}

	hs, err := FindBriefTestGapHotspot(ctx, store, BriefHotspotOptions{
		Scope:        "bonjoski/demo",
		ScopeMode:    scope.ModeExact,
		TouchedFiles: []string{"pkg/auth/tok.go"},
	})
	if err != nil {
		t.Fatalf("FindBriefTestGapHotspot: %v", err)
	}
	if hs != nil {
		t.Fatalf("expected nil hotspot when verified proofs exist beyond 200-row updated_at window, got %+v", hs)
	}
}

func TestAuditTestGaps_SkipsSanitizeRejectedObservation(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "sanitize_skip.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	rawPrivKey := "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + strings.Repeat("A", 64) + "\n-----END " + "OPENSSH PRIVATE KEY-----"
	for i, dh := range []string{"sec-1", "sec-2"} {
		if err := store.Store(ctx, &brain.MemoryNode{
			ID:        "obs_sec_" + string(rune('a'+i)),
			SessionID: "s1",
			Scope:     "bonjoski/demo",
			Category:  "observation",
			Content:   "[CRITICAL] red-team: CWE-798 leaked " + rawPrivKey,
			Derived:   true,
			Severity:  "critical",
			Status:    "resolved",
			DedupHash: dh,
			Metadata:  map[string]string{"entry_point": "pkg/sec/key.go:Load"},
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("Store(%s): %v", dh, err)
		}
	}

	rep, err := AuditTestGaps(ctx, store, TestGapsOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeExact,
	})
	if err != nil {
		t.Fatalf("AuditTestGaps: %v", err)
	}
	if rep.GapClustersCount != 0 || len(rep.Gaps) != 0 {
		t.Fatalf("expected SanitizeMemory-rejected secret observations skipped fail-closed, got %+v", rep)
	}
}
