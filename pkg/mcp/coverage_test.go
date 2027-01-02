package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/epvp"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestMCP_CoverageSummaryToolAndScopeIsolation(t *testing.T) {
	var found bool
	for _, name := range ToolNames() {
		if name == "coppermind_coverage_summary" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("coppermind_coverage_summary missing from ToolNames()")
	}

	dbPath := filepath.Join(t.TempDir(), "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	_, err = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:            "bonjoski/alpha",
		RepoRootSHA256:   "sha-alpha",
		CommitSHA:        "aaa111",
		Format:           "go",
		IsBaseline:       true,
		TotalLinesHit:    60,
		TotalLinesTotal:  100,
		TotalLinePct:     60.0,
		DiffLinesTotal:   0,
		DiffLinesCovered: 0,
		DiffLinePct:      nil,
		CreatedAt:        time.Now().UTC().Add(-2 * time.Minute),
	}, storage.CoverageUpsertOptions{})
	if err != nil {
		t.Fatalf("seed baseline: %v", err)
	}
	diffPct := 90.0
	_, err = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:            "bonjoski/alpha",
		RepoRootSHA256:   "sha-alpha",
		CommitSHA:        "bbb222",
		BaseRef:          "HEAD~1",
		Format:           "go",
		IsBaseline:       false,
		TotalLinesHit:    75,
		TotalLinesTotal:  100,
		TotalLinePct:     75.0,
		DiffLinesTotal:   10,
		DiffLinesCovered: 9,
		DiffLinePct:      &diffPct,
		CreatedAt:        time.Now().UTC(),
	}, storage.CoverageUpsertOptions{})
	if err != nil {
		t.Fatalf("seed second snapshot: %v", err)
	}
	_, err = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/beta",
		RepoRootSHA256:  "sha-beta",
		CommitSHA:       "ccc333",
		Format:          "lcov",
		IsBaseline:      true,
		TotalLinesHit:   10,
		TotalLinesTotal: 100,
		TotalLinePct:    10.0,
	}, storage.CoverageUpsertOptions{})
	if err != nil {
		t.Fatalf("seed sibling snapshot: %v", err)
	}

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = mgr.Close() }()
	mgr.SetPolicy(epvp.Policy{
		RequireMemguardPrewrite: true,
		BlockRawSecrets:         true,
		AllowedVaultScopes:      []string{"bonjoski/*"},
		MaxRecallLimit:          20,
		RequireSignedCapsules:   true,
	})

	var out bytes.Buffer
	srv := NewServer(mgr, &out)

	args, _ := json.Marshal(map[string]any{
		"scope": "bonjoski/alpha",
	})
	res, err := srv.callCoverageSummary(ctx, args)
	if err != nil {
		t.Fatalf("callCoverageSummary failed: %v", err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("expected text content in MCP response")
	}
	var got coverage.CoverageSummary
	if err := json.Unmarshal([]byte(res.Content[0].Text), &got); err != nil {
		t.Fatalf("unmarshal MCP summary: %v", err)
	}
	if got.SnapshotsCount != 2 || !got.HasExplicitBaseline || got.Latest == nil {
		t.Fatalf("unexpected MCP summary: %+v", got)
	}
	if got.Latest.DeltaVsBasePct == nil || *got.Latest.DeltaVsBasePct != 15.0 {
		t.Fatalf("expected DeltaVsBasePct=15.0, got %v", got.Latest.DeltaVsBasePct)
	}
	if got.Latest.DiffLinePct == nil || *got.Latest.DiffLinePct != 90.0 {
		t.Fatalf("expected DiffLinePct=90.0, got %v", got.Latest.DiffLinePct)
	}
	for _, s := range got.Recent {
		if s.Scope != "bonjoski/alpha" {
			t.Fatalf("sibling scope leak in MCP summary: %q", s.Scope)
		}
	}

	// Seed parent, sibling, and child scopes to test AllowedVaultScopes post-filtering.
	for _, extra := range []struct {
		scope string
		sha   string
	}{
		{"", "sha-root"},
		{"bonjoski", "sha-parent"},
		{"bonjoski/alpha/restricted", "sha-child"},
	} {
		_, err = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
			Scope:           extra.scope,
			RepoRootSHA256:  extra.sha,
			CommitSHA:       "ddd444",
			Format:          "go",
			IsBaseline:      true,
			TotalLinesHit:   15,
			TotalLinesTotal: 100,
			TotalLinePct:    15.0,
		}, storage.CoverageUpsertOptions{})
		if err != nil {
			t.Fatalf("seed extra scope %q: %v", extra.scope, err)
		}
	}

	// Policy denial on disallowed scope and on scope_mode=all when restricted.
	badScopeArgs, _ := json.Marshal(map[string]any{"scope": "other/repo"})
	if _, err := srv.callCoverageSummary(ctx, badScopeArgs); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for disallowed scope, got %v", err)
	}
	allArgs, _ := json.Marshal(map[string]any{"scope": "bonjoski/alpha", "scope_mode": "all"})
	if _, err := srv.callCoverageSummary(ctx, allArgs); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for scope_mode=all under restricted policy, got %v", err)
	}

	// Narrow policy AllowedVaultScopes=["bonjoski/alpha"] must filter out "", "bonjoski", and "bonjoski/alpha/restricted"
	// even under scope_mode=ancestors|lineage|subtree.
	narrowMgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = narrowMgr.Close() }()
	narrowMgr.SetPolicy(epvp.Policy{
		RequireMemguardPrewrite: true,
		BlockRawSecrets:         true,
		AllowedVaultScopes:      []string{"bonjoski/alpha"},
		MaxRecallLimit:          20,
		RequireSignedCapsules:   true,
	})
	narrowSrv := NewServer(narrowMgr, &bytes.Buffer{})
	for _, mode := range []string{"ancestors", "lineage", "subtree"} {
		mArgs, _ := json.Marshal(map[string]any{"scope": "bonjoski/alpha", "scope_mode": mode})
		mRes, err := narrowSrv.callCoverageSummary(ctx, mArgs)
		if err != nil {
			t.Fatalf("narrow callCoverageSummary mode=%s failed: %v", mode, err)
		}
		var mGot coverage.CoverageSummary
		if err := json.Unmarshal([]byte(mRes.Content[0].Text), &mGot); err != nil {
			t.Fatalf("unmarshal mode=%s: %v", mode, err)
		}
		if mGot.SnapshotsCount != 2 {
			t.Fatalf("mode=%s expected only 2 bonjoski/alpha snapshots, got %d (%+v)", mode, mGot.SnapshotsCount, mGot.Recent)
		}
		for _, snap := range mGot.Recent {
			if snap.Scope != "bonjoski/alpha" {
				t.Fatalf("AllowedVaultScopes bypass in mode=%s: leaked scope %q", mode, snap.Scope)
			}
		}
	}
}

func TestMCP_StatusTestHealthAndPolicy(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mcp_status_health.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = mgr.Close() }()
	mgr.SetPolicy(epvp.Policy{
		RequireMemguardPrewrite: true,
		BlockRawSecrets:         true,
		AllowedVaultScopes:      []string{"bonjoski/*"},
		MaxRecallLimit:          20,
		RequireSignedCapsules:   true,
	})
	srv := NewServer(mgr, &bytes.Buffer{})

	// 1. Zero-baseline scope reports unavailable cleanly in both text and StructuredContent.
	argsAlpha, _ := json.Marshal(map[string]any{"scope": "bonjoski/alpha"})
	res0, err := srv.callStatus(ctx, argsAlpha)
	if err != nil {
		t.Fatalf("callStatus(zero-baseline): %v", err)
	}
	if len(res0.Content) == 0 || !strings.Contains(res0.Content[0].Text, "Test-Maturity Scorecard") || !strings.Contains(res0.Content[0].Text, "unavailable") {
		t.Fatalf("expected scorecard unavailable text, got: %+v", res0.Content)
	}
	scMap, ok := res0.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("expected StructuredContent map, got %T", res0.StructuredContent)
	}
	th0, ok := scMap["test_health"].(*coverage.TestHealthScorecard)
	if !ok || th0 == nil || th0.OverallCoverageDeltaStatus != coverage.MetricStatusUnavailable {
		t.Fatalf("expected unavailable TestHealthScorecard, got %+v", scMap["test_health"])
	}

	// 2. Seed baseline + delta snapshot + resolved observation & proof in bonjoski/alpha + sibling leak guard in bonjoski/beta.
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/alpha",
		RepoRootSHA256:  "sha-alpha",
		CommitSHA:       "c1",
		Format:          "go",
		IsBaseline:      true,
		TotalLinesHit:   50,
		TotalLinesTotal: 100,
		TotalLinePct:    50.0,
		CreatedAt:       time.Now().UTC().Add(-2 * time.Minute),
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("seed baseline: %v", err)
	}
	diff88 := 88.0
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:            "bonjoski/alpha",
		RepoRootSHA256:   "sha-alpha",
		CommitSHA:        "c2",
		Format:           "go",
		TotalLinesHit:    70,
		TotalLinesTotal:  100,
		TotalLinePct:     70.0,
		DiffLinesTotal:   10,
		DiffLinesCovered: 9,
		DiffLinePct:      &diff88,
		CreatedAt:        time.Now().UTC(),
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("seed snap2: %v", err)
	}
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/beta",
		RepoRootSHA256:  "sha-beta",
		CommitSHA:       "cb1",
		Format:          "go",
		IsBaseline:      true,
		TotalLinesHit:   10,
		TotalLinesTotal: 100,
		TotalLinePct:    10.0,
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("seed sibling: %v", err)
	}

	obs, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "s1",
		Scope:      "bonjoski/alpha",
		Category:   "observation",
		Content:    "[HIGH] security-architect: CWE-22 path traversal",
		Provenance: brain.ProvenanceLocalWorkspace,
		Derived:    true,
		SourceLens: "security-architect",
		Severity:   "high",
		Status:     "resolved",
		DedupHash:  "alpha-1",
		Metadata:   map[string]string{"entry_point": "pkg/a.go:Open", "diff_sha256": "da1"},
	})
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{
		ObservationID:  obs.ID,
		Scope:          "bonjoski/alpha",
		RepoRootSHA256: "sha-alpha",
		TestRef:        "pkg/a_test.go:TestOpen_RejectsTraversal",
		Status:         "verified",
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}}); err != nil {
		t.Fatalf("UpsertTestProofs: %v", err)
	}

	res1, err := srv.callStatus(ctx, argsAlpha)
	if err != nil {
		t.Fatalf("callStatus(populated): %v", err)
	}
	scMap1 := res1.StructuredContent.(map[string]any)
	th1 := scMap1["test_health"].(*coverage.TestHealthScorecard)
	if th1.OverallCoverageDeltaPct == nil || *th1.OverallCoverageDeltaPct != 20.0 ||
		th1.ConversionRatePct == nil || *th1.ConversionRatePct != 100.0 ||
		th1.DiffLineTrendMedianPct == nil || *th1.DiffLineTrendMedianPct != 88.0 ||
		th1.AdversarialTestMix.ProofVerifiedTestFiles != 1 {
		t.Fatalf("unexpected populated MCP test_health: %+v", th1)
	}

	// 3. Policy denial for disallowed scope and scope_mode=all.
	badArgs, _ := json.Marshal(map[string]any{"scope": "other/repo"})
	if _, err := srv.callStatus(ctx, badArgs); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for disallowed scope, got %v", err)
	}
	allArgs, _ := json.Marshal(map[string]any{"scope": "bonjoski/alpha", "scope_mode": "all"})
	if _, err := srv.callStatus(ctx, allArgs); !errors.Is(err, brain.ErrPolicyDenied) {
		t.Fatalf("expected ErrPolicyDenied for scope_mode=all, got %v", err)
	}

	// 4. COPPERMIND_SCOPE env override must not bind CWD test files onto foreign scope.
	t.Setenv("COPPERMIND_SCOPE", "bonjoski/alpha")
	envRes, err := srv.callStatus(ctx, nil)
	if err != nil {
		t.Fatalf("callStatus(COPPERMIND_SCOPE): %v", err)
	}
	envMap := envRes.StructuredContent.(map[string]any)
	envTH := envMap["test_health"].(*coverage.TestHealthScorecard)
	if envTH.Scope != "bonjoski/alpha" || envTH.AdversarialTestMix.Status != coverage.MetricStatusUnavailable {
		t.Fatalf("COPPERMIND_SCOPE leaked CWD test files onto bonjoski/alpha: %+v", envTH)
	}
}
