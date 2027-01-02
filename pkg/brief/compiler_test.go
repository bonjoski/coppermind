package brief

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/epvp"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestBrief_Strict800TokenCeilingAndContentSlots(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "brief.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	// Seed rich invariants, dead-end, scratchpad handoff, and pending inbox ticket
	for i := 0; i < 6; i++ {
		_, _ = mgr.Remember(ctx, brain.RememberRequest{
			SessionID:     "coppermind",
			Category:      "architecture",
			AuthorityTier: "TIER_1_ARCHITECTURE",
			Content:       "Invariant in pkg/mcp/server.go: always enforce strict URI allowlists and never expose arbitrary local files via MCP resources " + strings.Repeat("detail ", 30),
			Provenance:    brain.ProvenanceLocalWorkspace,
		})
	}
	_, _ = mgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "coppermind",
		Category:   "dead_end",
		Content:    "Dead-end tried: synchronous access_count UPDATE on Recall caused WAL write contention under N=8; use async coalesced channel instead.",
		Provenance: brain.ProvenanceLocalWorkspace,
	})
	_ = mgr.Scratchpad().Set(ctx, "handoff:main", `{"agent_id":"a1","goal":"ship brief","next_step":"run tests"}`, 5*time.Minute)
	_ = store.EnqueuePendingTicket(ctx, sqlite.PendingLensTicket{
		LensName:  "security-architect",
		MemoryID:  "mem_1",
		Summary:   "Commit abc123 touched exec.Command",
		Status:    "pending",
		CreatedAt: time.Now(),
	})

	res, err := Compile(ctx, mgr, BriefRequest{
		MaxTokens:    HardMaxTokens,
		TouchedFiles: []string{"pkg/mcp/server.go"},
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if res.EstimatedTokens > HardMaxTokens || len(res.Markdown) > HardMaxTokens*4 {
		t.Fatalf("brief exceeded hard 800-token ceiling: est=%d chars=%d", res.EstimatedTokens, len(res.Markdown))
	}
	if !strings.Contains(res.Markdown, "<coppermind_brief") || !strings.Contains(res.Markdown, "Invariants") || !strings.Contains(res.Markdown, "INBOX") {
		t.Fatalf("expected structured brief with invariants and inbox, got:\n%s", res.Markdown)
	}
}

func TestBrief_Slot2StrictScopeIsolationBeforeLimit(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "brief_scope.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	seedObs := func(sc, sev, msg string) {
		t.Helper()
		if _, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "s1",
			Scope:      sc,
			Category:   "observation",
			Content:    msg,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   sev,
			Status:     "open",
		}); err != nil {
			t.Fatalf("seedObs(%s): %v", sc, err)
		}
	}

	// Seed older target + ancestor + child observations FIRST so newer sibling rows would crowd out LIMIT 4
	// if SQL scope filtering were not pushed before LIMIT.
	seedObs("bonjoski/demo", "high", "TARGET_OBS: fix path validation in demo")
	seedObs("bonjoski", "critical", "ANCESTOR_OBS: org invariant alert")
	seedObs("bonjoski/demo/sub", "high", "CHILD_OBS: nested subpackage alert")
	for i := 0; i < 12; i++ {
		seedObs("bonjoski/other-repo", "critical", "SIBLING_LEAK_OBS: secret sibling finding")
	}

	// Seed 12 older sibling inbox tickets: half with explicit ticket.Scope, half legacy (empty t.Scope)
	// linked to a sibling git_commit memory node (JOIN fallback).
	sibNode, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "other-repo",
		Scope:      "bonjoski/other-repo",
		Category:   "git_commit",
		Content:    "Git commit on sibling repo",
		Provenance: brain.ProvenanceLocalWorkspace,
	})
	if err != nil {
		t.Fatal(err)
	}
	baseTime := time.Now().Add(-24 * time.Hour)
	for i := 0; i < 12; i++ {
		tScope := "bonjoski/other-repo"
		memID := "sib_mem_" + string(rune('a'+i))
		if i%2 == 0 {
			tScope = ""
			memID = sibNode.ID
		}
		if err := store.EnqueuePendingTicket(ctx, sqlite.PendingLensTicket{
			ID:        "sib_tkt_" + string(rune('a'+i)),
			LensName:  "security-architect",
			MemoryID:  memID,
			RepoName:  "other-repo",
			Scope:     tScope,
			Summary:   "SIBLING_LEAK_TICKET: unrelated repo commit",
			Status:    "pending",
			CreatedAt: baseTime.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("EnqueuePendingTicket sibling %d: %v", i, err)
		}
	}
	if err := store.EnqueuePendingTicket(ctx, sqlite.PendingLensTicket{
		ID:        "demo_tkt_1",
		LensName:  "red-team",
		MemoryID:  "demo_mem_1",
		RepoName:  "demo",
		Scope:     "bonjoski/demo",
		Summary:   "TARGET_TICKET: demo commit awaiting audit",
		Status:    "pending",
		CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("EnqueuePendingTicket target: %v", err)
	}

	// 1. ancestors mode: includes target + org ancestor, excludes sibling & child; zero LIMIT starvation.
	resAnc, err := Compile(ctx, mgr, BriefRequest{
		RepoDir:   dir,
		Scope:     "bonjoski/demo",
		ScopeMode: "ancestors",
		MaxTokens: HardMaxTokens,
	})
	if err != nil {
		t.Fatalf("Compile(ancestors): %v", err)
	}
	if strings.Contains(resAnc.Markdown, "SIBLING_LEAK_") {
		t.Fatalf("sibling alert/ticket leaked into ancestors brief:\n%s", resAnc.Markdown)
	}
	if strings.Contains(resAnc.Markdown, "CHILD_OBS:") {
		t.Fatalf("child alert leaked into ancestors brief:\n%s", resAnc.Markdown)
	}
	if !strings.Contains(resAnc.Markdown, "TARGET_OBS:") || !strings.Contains(resAnc.Markdown, "ANCESTOR_OBS:") {
		t.Fatalf("expected TARGET_OBS and ANCESTOR_OBS (no LIMIT starvation), got:\n%s", resAnc.Markdown)
	}
	if resAnc.PendingInboxCount != 1 || !strings.Contains(resAnc.Markdown, "TARGET_TICKET:") {
		t.Fatalf("expected PendingInboxCount=1 with TARGET_TICKET, got count=%d:\n%s", resAnc.PendingInboxCount, resAnc.Markdown)
	}

	// 2. exact mode: excludes ancestor and child and sibling.
	resExact, err := Compile(ctx, mgr, BriefRequest{
		RepoDir:   dir,
		Scope:     "bonjoski/demo",
		ScopeMode: "exact",
		MaxTokens: HardMaxTokens,
	})
	if err != nil {
		t.Fatalf("Compile(exact): %v", err)
	}
	if strings.Contains(resExact.Markdown, "ANCESTOR_OBS:") || strings.Contains(resExact.Markdown, "CHILD_OBS:") || strings.Contains(resExact.Markdown, "SIBLING_LEAK_") {
		t.Fatalf("unexpected non-exact alert/ticket in exact brief:\n%s", resExact.Markdown)
	}
	if resExact.OpenAlertsCount != 1 || resExact.PendingInboxCount != 1 {
		t.Fatalf("expected 1 alert and 1 ticket in exact mode, got alerts=%d tickets=%d", resExact.OpenAlertsCount, resExact.PendingInboxCount)
	}

	// 3. subtree mode: includes target + child, excludes ancestor and sibling.
	resSub, err := Compile(ctx, mgr, BriefRequest{
		RepoDir:   dir,
		Scope:     "bonjoski/demo",
		ScopeMode: "subtree",
		MaxTokens: HardMaxTokens,
	})
	if err != nil {
		t.Fatalf("Compile(subtree): %v", err)
	}
	if strings.Contains(resSub.Markdown, "ANCESTOR_OBS:") || strings.Contains(resSub.Markdown, "SIBLING_LEAK_") {
		t.Fatalf("unexpected ancestor/sibling in subtree brief:\n%s", resSub.Markdown)
	}
	if !strings.Contains(resSub.Markdown, "TARGET_OBS:") || !strings.Contains(resSub.Markdown, "CHILD_OBS:") {
		t.Fatalf("expected TARGET_OBS and CHILD_OBS in subtree brief:\n%s", resSub.Markdown)
	}

	// 4. Policy defense-in-depth: restricted AllowedVaultScopes blocks disallowed scopes even in Slot 2.
	mgr.SetPolicy(epvp.Policy{
		AllowedVaultScopes: []string{"bonjoski/demo"},
	})
	resPol, err := Compile(ctx, mgr, BriefRequest{
		RepoDir:   dir,
		Scope:     "bonjoski/demo",
		ScopeMode: "ancestors",
		MaxTokens: HardMaxTokens,
	})
	if err != nil {
		t.Fatalf("Compile(policy): %v", err)
	}
	if strings.Contains(resPol.Markdown, "ANCESTOR_OBS:") || strings.Contains(resPol.Markdown, "SIBLING_LEAK_") {
		t.Fatalf("policy failed to block disallowed scope in Slot 2:\n%s", resPol.Markdown)
	}

	// 5. Unscoped repo (activeScope=="" with default ModeAncestors) excludes non-global scopes.
	mgrUnscoped := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgrUnscoped.Close()
	t.Setenv("COPPERMIND_SCOPE", "")
	resUnscoped, err := Compile(ctx, mgrUnscoped, BriefRequest{
		RepoDir:   t.TempDir(),
		MaxTokens: HardMaxTokens,
	})
	if err != nil {
		t.Fatalf("Compile(unscoped): %v", err)
	}
	if strings.Contains(resUnscoped.Markdown, "SIBLING_LEAK_") || strings.Contains(resUnscoped.Markdown, "TARGET_OBS:") {
		t.Fatalf("scoped observations/tickets leaked into unscoped ModeAncestors brief:\n%s", resUnscoped.Markdown)
	}
	// Reserved merkle_epoch_* keys must be rejected by SetVaultMetadata.
	if err := store.SetVaultMetadata(ctx, "merkle_epoch_version", "1"); err == nil {
		t.Fatalf("expected SetVaultMetadata to reject reserved merkle_epoch_version key")
	}
}

func TestBrief_Slot4GuardrailsScopeTokenAndLatencySLA(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "brief_guardrails.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	// Seed TIER_1 invariant and 2 resolved HIGH findings each for target and sibling scopes.
	_, err = mgr.Remember(ctx, brain.RememberRequest{
		SessionID:     "demo",
		Scope:         "bonjoski/demo",
		Category:      "architecture",
		AuthorityTier: "TIER_1_ARCHITECTURE",
		Content:       "Architecture rule: always confine workspace file access.",
		Provenance:    brain.ProvenanceLocalWorkspace,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, dh := range []string{"pt-1", "pt-2"} {
		_, err = mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "demo",
			Scope:      "bonjoski/demo",
			Category:   "observation",
			Content:    "[HIGH] security-architect: CWE-22 path traversal via os.Open in file.go #" + string(rune('a'+i)),
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "resolved",
			DedupHash:  dh,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, dh := range []string{"sib-sql-1", "sib-sql-2"} {
		_, err = mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "other",
			Scope:      "bonjoski/other-repo",
			Category:   "observation",
			Content:    "[HIGH] security-architect: CWE-89 sql injection in sibling query.go #" + string(rune('a'+i)),
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "resolved",
			DedupHash:  dh,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	rep, err := lenses.DistillMentors(ctx, mgr, lenses.DistillMentorsOptions{Project: "demo"})
	if err != nil {
		t.Fatalf("DistillMentors: %v", err)
	}
	if !rep.Persisted || rep.DistilledCount != 2 {
		t.Fatalf("expected 2 distilled cards, got %+v", rep)
	}

	// Warm up embedded default mentor catalog once before checking <8ms SLA.
	_, _ = Compile(ctx, mgr, BriefRequest{
		RepoDir:      dir,
		Scope:        "bonjoski/demo",
		TouchedFiles: []string{"pkg/fs/open.go"},
		DetectedSDKs: []string{"go"},
		IncludeWhy:   true,
	})

	var best time.Duration
	var res *BriefResult
	for i := 0; i < 5; i++ {
		r, cErr := Compile(ctx, mgr, BriefRequest{
			RepoDir:      dir,
			Scope:        "bonjoski/demo",
			TouchedFiles: []string{"pkg/fs/open.go"},
			DetectedSDKs: []string{"go"},
			IncludeWhy:   true,
			MaxTokens:    HardMaxTokens,
		})
		if cErr != nil {
			t.Fatalf("Compile run %d: %v", i, cErr)
		}
		if i == 0 || r.Duration < best {
			best = r.Duration
		}
		res = r
	}

	if res.EstimatedTokens > HardMaxTokens || len(res.Markdown) > HardMaxTokens*4 {
		t.Fatalf("brief exceeded <=800-token ceiling: est=%d chars=%d", res.EstimatedTokens, len(res.Markdown))
	}
	maxWarmSLA := 8 * time.Millisecond * raceSLAMultiplier
	if best >= maxWarmSLA {
		t.Fatalf("brief exceeded <%v warm SLA: best=%v", maxWarmSLA, best)
	}
	if !strings.Contains(res.Markdown, "## Guardrails") {
		t.Fatalf("expected Slot 4 '## Guardrails' heading, got:\n%s", res.Markdown)
	}
	if !strings.Contains(res.Markdown, "GUARDRAIL|"+capsule.TierMentorCapsule+"|"+lenses.DistilledMentorCapsuleName) {
		t.Fatalf("expected distilled guardrail card in Slot 4, got:\n%s", res.Markdown)
	}
	if strings.Contains(res.Markdown, "parameterized SQL") || strings.Contains(res.Markdown, "Use parameterized SQL queries") {
		t.Fatalf("sibling repo distilled SQL guardrail leaked into bonjoski/demo brief:\n%s", res.Markdown)
	}
	if res.MentorNudgesCount > lenses.MaxMentorNudgeCards {
		t.Fatalf("Slot 4 exceeded max %d cards: %d", lenses.MaxMentorNudgeCards, res.MentorNudgesCount)
	}

	// Verify every individual line in ## Guardrails stays strictly <= 120 tokens.
	if idx := strings.Index(res.Markdown, "## Guardrails\n"); idx >= 0 {
		section := res.Markdown[idx+len("## Guardrails\n"):]
		for _, line := range strings.Split(section, "\n") {
			if strings.HasPrefix(line, "</coppermind_brief>") || strings.TrimSpace(line) == "" {
				break
			}
			if tok := lenses.EstimateTokens(line); tok > lenses.MaxMentorNudgeTokens {
				t.Fatalf("guardrail line exceeded %d tokens (%d): %s", lenses.MaxMentorNudgeTokens, tok, line)
			}
		}
	}
}

func TestBrief_Slot4TestGapHotspotIntegration(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "brief_hotspot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	seedObs := func(sc, ep, msg, dh string) *brain.MemoryNode {
		t.Helper()
		n, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "s1",
			Scope:      sc,
			Category:   "observation",
			Content:    msg,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "resolved",
			DedupHash:  dh,
			Metadata:   map[string]string{"entry_point": ep},
		})
		if err != nil {
			t.Fatalf("seedObs(%s): %v", dh, err)
		}
		return n
	}

	// Target recurring path-traversal hotspot on pkg/fs/open.go (unproved + 25% coverage < 75% median).
	seedObs("bonjoski/demo", "pkg/fs/open.go:Open", "[HIGH] security-architect: CWE-22 path traversal via os.Open #1", "demo-pt-1")
	seedObs("bonjoski/demo", "pkg/fs/open.go:Open", "[HIGH] security-architect: CWE-22 path traversal via os.Open #2", "demo-pt-2")

	// Sibling recurring SQLi on pkg/sib/query.go AND even same path pkg/fs/open.go under bonjoski/other-repo: must NEVER leak.
	seedObs("bonjoski/other-repo", "pkg/fs/open.go:Open", "[CRITICAL] red-team: CWE-89 sibling SQL injection #1", "sib-sql-1")
	seedObs("bonjoski/other-repo", "pkg/fs/open.go:Open", "[CRITICAL] red-team: CWE-89 sibling SQL injection #2", "sib-sql-2")

	// Verified & well-covered file pkg/ok/safe.go in bonjoski/demo: must NOT trigger hotspot hint.
	ok1 := seedObs("bonjoski/demo", "pkg/ok/safe.go:Run", "[HIGH] security-architect: CWE-400 bounded read #1", "demo-ok-1")
	ok2 := seedObs("bonjoski/demo", "pkg/ok/safe.go:Run", "[HIGH] security-architect: CWE-400 bounded read #2", "demo-ok-2")
	repoSHA := lenses.ComputeRepoRootSHA256(dir)
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{
		{ObservationID: ok1.ID, Scope: "bonjoski/demo", RepoRootSHA256: repoSHA, TestRef: "pkg/ok/safe_test.go:TestRun", Status: "verified"},
		{ObservationID: ok2.ID, Scope: "bonjoski/demo", RepoRootSHA256: repoSHA, TestRef: "pkg/ok/safe_test.go:TestRun", Status: "verified"},
	}); err != nil {
		t.Fatalf("UpsertTestProofs: %v", err)
	}
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/demo",
		RepoRootSHA256:  repoSHA,
		CommitSHA:       "c1",
		Format:          "go",
		TotalLinesHit:   115,
		TotalLinesTotal: 200,
		TotalLinePct:    57.5,
		CreatedAt:       time.Now().UTC(),
		Files: []storage.CoverageFileMetricRecord{
			{RelPath: "pkg/fs/open.go", LinesHit: 25, LinesTotal: 100},
			{RelPath: "pkg/ok/safe.go", LinesHit: 90, LinesTotal: 100},
		},
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("UpsertCoverageSnapshot: %v", err)
	}

	res, err := Compile(ctx, mgr, BriefRequest{
		RepoDir:      dir,
		Scope:        "bonjoski/demo",
		ScopeMode:    "exact",
		TouchedFiles: []string{"pkg/fs/open.go", "pkg/ok/safe.go"},
		IncludeWhy:   true,
		MaxTokens:    HardMaxTokens,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if res.EstimatedTokens > HardMaxTokens || len(res.Markdown) > HardMaxTokens*charsPerToken {
		t.Fatalf("brief exceeded <=800 tokens: est=%d chars=%d", res.EstimatedTokens, len(res.Markdown))
	}
	if res.TestGapHotspotCount != 1 {
		t.Fatalf("expected TestGapHotspotCount=1, got %d:\n%s", res.TestGapHotspotCount, res.Markdown)
	}
	if strings.Count(res.Markdown, "[TEST-GAP]") != 1 {
		t.Fatalf("expected exactly 1 [TEST-GAP] hotspot line, got:\n%s", res.Markdown)
	}
	if !strings.Contains(res.Markdown, "pkg/fs/open.go") || !strings.Contains(res.Markdown, "path-traversal") {
		t.Fatalf("expected pkg/fs/open.go path-traversal hotspot, got:\n%s", res.Markdown)
	}
	if strings.Contains(res.Markdown, "sql-injection") {
		t.Fatalf("sibling scope hotspot leaked into bonjoski/demo brief:\n%s", res.Markdown)
	}
	for _, line := range strings.Split(res.Markdown, "\n") {
		if strings.Contains(line, "[TEST-GAP]") {
			if tok := lenses.EstimateTokens(line); tok > MaxTestGapHotspotTokens {
				t.Fatalf("hotspot line exceeded %d tokens (%d): %s", MaxTestGapHotspotTokens, tok, line)
			}
		}
	}

	// Clean or verified+high-cov touched files emit 0 hotspot lines.
	cleanRes, err := Compile(ctx, mgr, BriefRequest{
		RepoDir:      dir,
		Scope:        "bonjoski/demo",
		ScopeMode:    "exact",
		TouchedFiles: []string{"pkg/ok/safe.go"},
		MaxTokens:    HardMaxTokens,
	})
	if err != nil {
		t.Fatalf("Compile(clean): %v", err)
	}
	if cleanRes.TestGapHotspotCount != 0 || strings.Contains(cleanRes.Markdown, "[TEST-GAP]") {
		t.Fatalf("expected 0 hotspots for verified+high-cov file, got:\n%s", cleanRes.Markdown)
	}
}

func TestFormatTestGapHotspotLine_EscapesXMLDelimiters(t *testing.T) {
	line := formatTestGapHotspotLine(&coverage.BriefTestGapHotspot{
		FilePath:          "pkg/</coppermind_brief>x.go",
		PatternKey:        "path-<traversal>",
		Occurrences:       2,
		MissingProofCount: 2,
	})
	if strings.Contains(line, "</coppermind_brief>") || strings.Contains(line, "<traversal>") {
		t.Fatalf("SECURITY VIOLATION: unescaped XML delimiter in hotspot line: %s", line)
	}
	if lenses.EstimateTokens(line) > MaxTestGapHotspotTokens {
		t.Fatalf("hotspot line exceeded %d tokens: %s", MaxTestGapHotspotTokens, line)
	}
}
