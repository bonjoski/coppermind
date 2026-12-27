package brief

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/epvp"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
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
		time.Sleep(time.Millisecond)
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
