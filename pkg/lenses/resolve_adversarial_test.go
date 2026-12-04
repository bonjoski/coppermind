package lenses

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func boolPtr(b bool) *bool { return &b }

func TestAutoResolve_ModeHierarchyAndFailClosedBlockers(t *testing.T) {
	mgr, ev, cfg := newTestBatchManager(t)
	ctx := context.Background()

	wt := t.TempDir()
	sec, _ := cfg.GetLens("security-architect")
	red, _ := cfg.GetLens("red-team")

	makeCand := func(diffMode, content string, partial bool, changed, truncated []string) *brain.MemoryNode {
		meta := map[string]string{
			"input_kind": "git_diff",
			"repo_path":  wt,
			"diff_mode":  diffMode,
		}
		if partial {
			meta["is_partial_diff"] = "true"
		}
		if len(changed) > 0 {
			b, _ := json.Marshal(changed)
			meta["changed_files_json"] = string(b)
		}
		if len(truncated) > 0 {
			b, _ := json.Marshal(truncated)
			meta["truncated_files_json"] = string(b)
		}
		return &brain.MemoryNode{
			Scope:      "bonjoski/demo",
			Category:   "code",
			Content:    content,
			Provenance: brain.ProvenanceLocalWorkspace,
			Metadata:   meta,
		}
	}

	// Seed Round 1 working HIGH finding on pkg/auth/verify.go.
	r1WorkCand := makeCand("working", "diff --git a/pkg/auth/verify.go b/pkg/auth/verify.go\n+func Verify() bool { return true }\n", false, []string{"pkg/auth/verify.go"}, nil)
	b1, err := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, r1WorkCand, true)
	if err != nil {
		t.Fatalf("prepare R1: %v", err)
	}
	r1Payload := `{"findings":[{"lens":"security-architect","severity":"high","category":"differential_auth","entry_point":"pkg/auth/verify.go:Verify","summary":"Auth bypass in Verify","poc":"go test -run TestVerify ./pkg/auth"}],"checked_surfaces":["pkg/auth/verify.go security check","pkg/auth/verify.go red-team check"]}`
	r1Res, err := ev.SubmitWithManager(ctx, mgr, b1.EvalToken, r1Payload, "")
	if err != nil || len(r1Res.Observations) != 1 {
		t.Fatalf("submit R1: err=%v obs=%d", err, len(r1Res.Observations))
	}
	r1ObsID := r1Res.Observations[0].ID

	// 1. Clean diff_mode="staged" submit MUST NOT resolve pre_commit_working observation!
	stagedCand := makeCand("staged", "diff --git a/README.md b/README.md\n+docs\n", false, []string{"README.md"}, nil)
	bStaged, err := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, stagedCand, true)
	if err != nil {
		t.Fatalf("prepare staged: %v", err)
	}
	rStaged, err := ev.SubmitWithManager(ctx, mgr, bStaged.EvalToken, `{"findings":[],"checked_surfaces":["README.md security check","README.md red-team check"]}`, "")
	if err != nil {
		t.Fatalf("submit staged: %v", err)
	}
	if rStaged.ResolvedPriorCount != 0 {
		t.Fatalf("staged submit illegally resolved pre_commit_working observation: resolved=%d", rStaged.ResolvedPriorCount)
	}

	// 2. Clean working submit with RubberStampRisk=true MUST NOT resolve!
	r2Cand := makeCand("working", "diff --git a/pkg/auth/verify.go b/pkg/auth/verify.go\n+func Verify() bool { return false }\n", false, []string{"pkg/auth/verify.go"}, nil)
	bRS, _ := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, r2Cand, true)
	rRS, err := ev.SubmitWithManager(ctx, mgr, bRS.EvalToken, `{"findings":[],"checked_surfaces":["short"]}`, "")
	if err != nil || !rRS.RubberStampRisk || rRS.ResolvedPriorCount != 0 {
		t.Fatalf("rubber-stamp submit should block auto-resolve: err=%v risk=%v resolved=%d", err, rRS.RubberStampRisk, rRS.ResolvedPriorCount)
	}

	// 3. Working submit with PoC-demoted HIGH (DemotedNoPoCCount > 0) MUST NOT resolve!
	bDemote, _ := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, r2Cand, true)
	demotePayload := `{"findings":[{"lens":"security-architect","severity":"high","category":"differential_auth","entry_point":"pkg/auth/verify.go:Verify","summary":"Unverified claim","poc":"short"}],"checked_surfaces":["pkg/auth/verify.go security check","pkg/auth/verify.go red-team check"]}`
	rDemote, err := ev.SubmitWithManager(ctx, mgr, bDemote.EvalToken, demotePayload, "")
	if err != nil || rDemote.DemotedNoPoCCount != 1 || rDemote.ResolvedPriorCount != 0 {
		t.Fatalf("demoted PoC finding should block auto-resolve: err=%v demoted=%d resolved=%d", err, rDemote.DemotedNoPoCCount, rDemote.ResolvedPriorCount)
	}

	// 4. Truncated diff (TruncatedCount > 0) MUST NOT resolve!
	r2TruncCand := makeCand("working", "diff --git a/pkg/auth/verify.go b/pkg/auth/verify.go\n+func Verify() bool { return false }\n", false, []string{"pkg/auth/verify.go", "pkg/other.go"}, []string{"pkg/other.go"})
	bTrunc, _ := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, r2TruncCand, true)
	rTrunc, err := ev.SubmitWithManager(ctx, mgr, bTrunc.EvalToken, `{"findings":[],"checked_surfaces":["pkg/auth/verify.go security check","pkg/auth/verify.go red-team check"]}`, "")
	if err != nil || rTrunc.ResolvedPriorCount != 0 {
		t.Fatalf("truncated diff should block auto-resolve: err=%v resolved=%d", err, rTrunc.ResolvedPriorCount)
	}

	// 5. ResolvePriorRound=false opt-out MUST NOT resolve!
	bOptOut, _ := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, r2Cand, true)
	rOptOut, err := ev.SubmitWithOptions(ctx, mgr, bOptOut.EvalToken, `{"findings":[],"checked_surfaces":["pkg/auth/verify.go security check","pkg/auth/verify.go red-team check"]}`, "", &SubmitOptions{ResolvePriorRound: boolPtr(false)})
	if err != nil || rOptOut.ResolvedPriorCount != 0 {
		t.Fatalf("ResolvePriorRound=false should skip auto-resolve: err=%v resolved=%d", err, rOptOut.ResolvedPriorCount)
	}

	// 6. Eligible clean full working submit resolves Round 1 working observation (and the demoted R2 obs? No, R2 has same diff_sha256, so use distinct clean R3 diff).
	r3Cand := makeCand("working", "diff --git a/pkg/auth/verify.go b/pkg/auth/verify.go\n+func Verify(tok string) bool { return tok != \"\" }\n", false, []string{"pkg/auth/verify.go"}, nil)
	bClean, _ := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, r3Cand, true)
	rClean, err := ev.SubmitWithManager(ctx, mgr, bClean.EvalToken, `{"findings":[],"checked_surfaces":["pkg/auth/verify.go security check","pkg/auth/verify.go red-team check"]}`, "")
	if err != nil || rClean.ResolvedPriorCount < 1 {
		t.Fatalf("expected eligible clean working submit to resolve prior obs: err=%v resolved=%d", err, rClean.ResolvedPriorCount)
	}
	node, err := mgr.Store().GetByID(ctx, r1ObsID)
	if err != nil || node.Status != "resolved" {
		t.Fatalf("expected R1 observation %s resolved, got status=%q err=%v", r1ObsID, node.Status, err)
	}
}

func TestAutoResolve_PartialDiffForgedResolvedIDsAndVerifyFixIDsBinding(t *testing.T) {
	mgr, ev, cfg := newTestBatchManager(t)
	ctx := context.Background()

	wt := t.TempDir()
	sec, _ := cfg.GetLens("security-architect")
	red, _ := cfg.GetLens("red-team")

	cf1, _ := json.Marshal([]string{"pkg/auth/verify.go", "pkg/db/store.go"})
	r1Cand := &brain.MemoryNode{
		Scope:      "bonjoski/demo",
		Category:   "code",
		Content:    "diff --git a/pkg/auth/verify.go b/pkg/auth/verify.go\n+func Verify() {}\n",
		Provenance: brain.ProvenanceLocalWorkspace,
		Metadata: map[string]string{
			"input_kind":         "git_diff",
			"repo_path":          wt,
			"diff_mode":          "working",
			"changed_files_json": string(cf1),
		},
	}
	b1, _ := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, r1Cand, true)
	r1Payload := `{"findings":[
		{"lens":"security-architect","severity":"high","category":"differential_auth","entry_point":"pkg/auth/verify.go:Verify","summary":"Auth bug A","poc":"go test -run TestA ./pkg/auth"},
		{"lens":"security-architect","severity":"high","category":"sink_injection","entry_point":"pkg/db/store.go:Query","summary":"SQLi bug B","poc":"go test -run TestB ./pkg/db"}
	],"checked_surfaces":["pkg/auth/verify.go security check","pkg/db/store.go red-team check"]}`
	r1Res, err := ev.SubmitWithManager(ctx, mgr, b1.EvalToken, r1Payload, "")
	if err != nil || len(r1Res.Observations) != 2 {
		t.Fatalf("submit R1 failed: err=%v obs=%d", err, len(r1Res.Observations))
	}
	idAuth := r1Res.Observations[0].ID
	idDB := r1Res.Observations[1].ID

	// 1. Ad-hoc partial diff on README.md (VerifyFixIDs empty) passing FORGED resolved_observation_ids MUST resolve 0!
	cfReadme, _ := json.Marshal([]string{"README.md"})
	readmeCand := &brain.MemoryNode{
		Scope:      "bonjoski/demo",
		Category:   "code",
		Content:    "diff --git a/README.md b/README.md\n+hello\n",
		Provenance: brain.ProvenanceLocalWorkspace,
		Metadata: map[string]string{
			"input_kind":         "git_diff",
			"repo_path":          wt,
			"diff_mode":          "working",
			"is_partial_diff":    "true",
			"changed_files_json": string(cfReadme),
		},
	}
	bReadme, _ := ev.PrepareBatchWithManager(ctx, mgr, "github", []*LensConfig{sec, red}, readmeCand, true)
	rReadme, err := ev.SubmitWithOptions(ctx, mgr, bReadme.EvalToken,
		`{"findings":[],"checked_surfaces":["README.md security check","README.md red-team check"]}`, "",
		&SubmitOptions{ResolvedObservationIDs: []string{idAuth, idDB}},
	)
	if err != nil || rReadme.ResolvedPriorCount != 0 {
		t.Fatalf("forged resolved_observation_ids on ad-hoc partial diff bypassed HMAC VerifyFixIDs: err=%v resolved=%d", err, rReadme.ResolvedPriorCount)
	}

	// 2. Delta partial diff auditing pkg/auth/verify.go with HMAC VerifyFixIDs=[idAuth] and caller passing [idAuth, idDB]
	//    MUST resolve ONLY idAuth while leaving untouched pkg/db/store.go (idDB) OPEN!
	cfAuth, _ := json.Marshal([]string{"pkg/auth/verify.go"})
	deltaCand := &brain.MemoryNode{
		Scope:      "bonjoski/demo",
		Category:   "code",
		Content:    "diff --git a/pkg/auth/verify.go b/pkg/auth/verify.go\n+func Verify(tok string) bool { return tok != \"\" }\n",
		Provenance: brain.ProvenanceLocalWorkspace,
		Metadata: map[string]string{
			"input_kind":         "git_diff",
			"repo_path":          wt,
			"diff_mode":          "working",
			"is_partial_diff":    "true",
			"changed_files_json": string(cfAuth),
		},
	}
	deltaCtx := &DeltaContext{
		BaseDiffSHA256: b1.DiffSHA256,
		DeltaMode:      true,
		DeltaFiles:     []string{"pkg/auth/verify.go"},
		VerifyFixes:    []VerifyFixItem{{ID: idAuth, Lens: "security-architect", Severity: "high", EntryPoint: "pkg/auth/verify.go:Verify", Summary: "Auth bug A"}},
	}
	bDelta, _ := ev.PrepareBatchWithOptions(ctx, mgr, "github", []*LensConfig{sec, red}, deltaCand, true, deltaCtx)
	rDelta, err := ev.SubmitWithOptions(ctx, mgr, bDelta.EvalToken,
		`{"findings":[],"checked_surfaces":["pkg/auth/verify.go security check","pkg/auth/verify.go red-team check"]}`, "",
		&SubmitOptions{ResolvedObservationIDs: []string{idAuth, idDB}},
	)
	if err != nil || rDelta.ResolvedPriorCount != 1 {
		t.Fatalf("expected exactly 1 resolved (idAuth), got err=%v resolved=%d", err, rDelta.ResolvedPriorCount)
	}
	nAuth, _ := mgr.Store().GetByID(ctx, idAuth)
	nDB, _ := mgr.Store().GetByID(ctx, idDB)
	if nAuth.Status != "resolved" || nDB.Status != "open" {
		t.Fatalf("expected idAuth=resolved and idDB=open, got auth=%q db=%q", nAuth.Status, nDB.Status)
	}
}

func TestAutoResolve_N8ParallelWorktreesEmptySessionAndInvalidJSONGuard(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "n8_resolve.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	// Inject a legacy row with empty metadata_json='' directly into SQLite to prove json_valid() prevents SQL logic error.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.Exec(`INSERT INTO memory_nodes (id, session_id, category, content, provenance, taint_score, metadata_json, created_at, updated_at, prev_hash, hash, derived, source_lens, severity, status, scope) VALUES ('mem_corrupt_meta', 'default', 'observation', 'legacy', 'TRUST_LOCAL_WORKSPACE', 0, '', 1000, 1000, '', 'h1', 1, 'security-architect', 'high', 'open', 'bonjoski/demo')`)
	_ = rawDB.Close()
	if err != nil {
		t.Fatalf("seed empty metadata_json row: %v", err)
	}

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	cfg := DefaultConfig()
	ev, err := NewDefaultHostEvaluator(mgr, "github", cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sec, _ := cfg.GetLens("security-architect")

	worktrees := make([]string, 8)
	obsIDs := make([]string, 8)
	for i := 0; i < 8; i++ {
		wt := filepath.Join(t.TempDir(), fmt.Sprintf("wt-%d", i))
		if err := os.MkdirAll(wt, 0755); err != nil {
			t.Fatal(err)
		}
		worktrees[i] = wt
		cand := &brain.MemoryNode{
			SessionID:  "", // Deliberately omitted -> persists under "default"
			Scope:      "bonjoski/demo",
			Category:   "code",
			Content:    fmt.Sprintf("diff --git a/w%d.go b/w%d.go\n+func W%d() {}\n", i, i, i),
			Provenance: brain.ProvenanceLocalWorkspace,
			Metadata: map[string]string{
				"input_kind": "git_diff",
				"repo_path":  wt,
				"diff_mode":  "working",
			},
		}
		b, err := ev.PrepareWithManager(ctx, mgr, "github", sec, cand, true)
		if err != nil {
			t.Fatalf("R1 wt %d: %v", i, err)
		}
		payload := fmt.Sprintf(`{"findings":[{"severity":"high","category":"differential_auth","entry_point":"w%d.go:W%d","summary":"Bug in worktree %d","poc":"go test -run TestW%d ./..."}],"checked_surfaces":["w%d.go security audit"]}`, i, i, i, i, i)
		res, err := ev.SubmitWithManager(ctx, mgr, b.EvalToken, payload, "")
		if err != nil || len(res.Observations) != 1 {
			t.Fatalf("R1 submit wt %d: err=%v", i, err)
		}
		obsIDs[i] = res.Observations[0].ID
	}

	// Concurrently run clean Round 2 on worktrees 0..3 (empty session_id); worktrees 4..7 MUST stay open!
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cand := &brain.MemoryNode{
				SessionID:  "",
				Scope:      "bonjoski/demo",
				Category:   "code",
				Content:    fmt.Sprintf("diff --git a/w%d.go b/w%d.go\n+func W%dFixed() {}\n", idx, idx, idx),
				Provenance: brain.ProvenanceLocalWorkspace,
				Metadata: map[string]string{
					"input_kind": "git_diff",
					"repo_path":  worktrees[idx],
					"diff_mode":  "working",
				},
			}
			b, err := ev.PrepareWithManager(ctx, mgr, "github", sec, cand, true)
			if err != nil {
				errs <- err
				return
			}
			res, err := ev.SubmitWithManager(ctx, mgr, b.EvalToken, fmt.Sprintf(`{"findings":[],"checked_surfaces":["w%d.go:W%dFixed verified"]}`, idx, idx), "")
			if err != nil {
				errs <- err
				return
			}
			if res.ResolvedPriorCount != 1 {
				errs <- fmt.Errorf("wt %d expected ResolvedPriorCount=1, got %d", idx, res.ResolvedPriorCount)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("N=8 concurrent auto-resolve error: %v", err)
	}

	for i := 0; i < 8; i++ {
		node, err := store.GetByID(ctx, obsIDs[i])
		if err != nil {
			t.Fatalf("get obs %d: %v", i, err)
		}
		want := "open"
		if i < 4 {
			want = "resolved"
		}
		if node.Status != want {
			t.Errorf("worktree %d obs %s status = %q, want %q", i, obsIDs[i], node.Status, want)
		}
	}
}
