package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
)

func TestSQLiteMaintain_BackfillRechainMixedV2ToV3AndRejectsTampered(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "mixed_merkle.db")
	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	session := "mixed-sess"
	now := time.Now().UTC().Add(-48 * time.Hour)

	// Seed 2 legacy v2 SHA-256 records with scope=''.
	h1 := computeNodeHashScoped(legacyGenesisHash, "v2-1", session, "", "git_commit", "legacy v2 commit 1", now.UnixNano())
	h2 := computeNodeHashScoped(h1, "v2-2", session, "", "git_commit", "legacy v2 commit 2", now.Add(time.Second).UnixNano())
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES
		  ('v2-1', ?, 'git_commit', 'legacy v2 commit 1', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, ''),
		  ('v2-2', ?, 'git_commit', 'legacy v2 commit 2', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
	`, session, now.UnixNano(), now.UnixNano(), legacyGenesisHash, h1,
		session, now.Add(time.Second).UnixNano(), now.Add(time.Second).UnixNano(), h1, h2)
	if err != nil {
		t.Fatal(err)
	}

	// Migrate session to MERKLE_EPOCH_V3 and append a v3 node with scope=''.
	if _, err := store.MigrateSessionToEpochV3(ctx, session); err != nil {
		t.Fatalf("MigrateSessionToEpochV3: %v", err)
	}
	if err := store.Store(ctx, &brain.MemoryNode{
		ID:         "v3-1",
		SessionID:  session,
		Category:   "git_commit",
		Content:    "v3 commit 3",
		Provenance: brain.ProvenanceLocalWorkspace,
		Scope:      "",
		CreatedAt:  now.Add(2 * time.Second),
		UpdatedAt:  now.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("Store v3-1: %v", err)
	}

	// Backfill scope on both v2-1 (in legacy v2 prefix!) and v3-1 (in v3 suffix!) inside RunWriteTx.
	updated, err := store.ApplyScopeBackfillTx(ctx, map[string][]ScopeUpdate{
		session: {
			{ID: "v2-1", SessionID: session, NewScope: "bonjoski/demo"},
			{ID: "v3-1", SessionID: session, NewScope: "bonjoski/demo"},
		},
	})
	if err != nil {
		t.Fatalf("ApplyScopeBackfillTx: %v", err)
	}
	if updated != 2 {
		t.Fatalf("expected 2 updated rows, got %d", updated)
	}

	intact, cnt, badID, vErr := store.VerifySessionChain(ctx, session)
	if !intact || vErr != nil || cnt != 3 {
		t.Fatalf("VerifySessionChain after mixed v2/v3 backfill failed: intact=%v cnt=%d bad=%q err=%v", intact, cnt, badID, vErr)
	}

	// Verify pre-tampered session fails closed and is NOT silently re-sealed.
	if _, err := store.db.Exec(`UPDATE memory_nodes SET content = 'tampered!' WHERE id = 'v3-1'`); err != nil {
		t.Fatal(err)
	}
	if _, bErr := store.ApplyScopeBackfillTx(ctx, map[string][]ScopeUpdate{
		session: {{ID: "v2-2", SessionID: session, NewScope: "bonjoski/demo"}},
	}); bErr == nil {
		t.Fatalf("expected ApplyScopeBackfillTx to fail closed on already-tampered session")
	}
}

func TestSQLiteMaintain_ConsolidationSQLGuardProtectsTier012(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tier_guard.db")
	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	old := time.Now().UTC().Add(-60 * 24 * time.Hour)
	for _, tc := range []struct {
		id   string
		tier string
	}{
		{"t0", authz.TierName0Sovereign},
		{"t1", authz.TierName1Architecture},
		{"t2", authz.TierName2MentorCapsule},
	} {
		if err := store.Store(ctx, &brain.MemoryNode{
			ID:            tc.id,
			SessionID:     "default",
			Scope:         "bonjoski/demo",
			Category:      "git_commit",
			Content:       "protected " + tc.tier,
			Provenance:    brain.ProvenanceLocalWorkspace,
			AuthorityTier: tc.tier,
			CreatedAt:     old,
			UpdatedAt:     old,
		}); err != nil {
			t.Fatal(err)
		}
		old = old.Add(time.Second)
	}

	// QueryConsolidatableCommits must return 0 rows.
	cands, err := QueryConsolidatableCommits(ctx, store.db, time.Now().UTC().Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("expected 0 consolidatable commits for TIER_0/1/2 nodes, got %d", len(cands))
	}

	// Direct ApplyCommitConsolidationCluster attempt against TIER_0/1/2 IDs must refuse without superseding.
	summary := &brain.MemoryNode{
		ID:            "sum-fail",
		SessionID:     "default",
		Scope:         "bonjoski/demo",
		Category:      "learning",
		Content:       "should roll back",
		Provenance:    brain.ProvenanceLocalWorkspace,
		AuthorityTier: "TIER_3_DERIVED",
		Derived:       true,
	}
	if _, err := store.ApplyCommitConsolidationCluster(ctx, summary, []string{"t0", "t1", "t2"}, "test", "ref", "tester", "consolidator"); err == nil {
		t.Fatalf("expected ApplyCommitConsolidationCluster to reject TIER_0/1/2 targets")
	}

	for _, id := range []string{"t0", "t1", "t2"} {
		n, gErr := store.GetByID(ctx, id)
		if gErr != nil || n.LifecycleStatus != string(authz.StatusActive) {
			t.Fatalf("node %s mutated or missing: %+v (err=%v)", id, n, gErr)
		}
	}
	if _, gErr := store.GetByID(ctx, "sum-fail"); gErr == nil {
		t.Fatalf("expected rolled-back summary node sum-fail not to persist")
	}
}
