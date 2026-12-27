package sqlite

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/pqc"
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

func TestSQLiteMaintain_SealLegacyUnhashedHappyAndAdversarial(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy_seal.db")
	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	session := "legacy-repo"
	now := time.Now().UTC().Add(-72 * time.Hour)

	// Seed 2 contiguous leading pre-v1 unhashed rows (hash='', prev_hash='').
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES
		  ('unh-1', ?, 'knowledge-base', 'legacy doc 1', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', ''),
		  ('unh-2', ?, 'knowledge-base', 'legacy doc 2', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', '')
	`, session, now.UnixNano(), now.UnixNano(),
		session, now.Add(time.Second).UnixNano(), now.Add(time.Second).UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	// Followed by an intact v2 chain starting from legacyGenesisHash.
	h1 := computeNodeHashScoped(legacyGenesisHash, "v2-1", session, "", "git_commit", "v2 commit 1", now.Add(2*time.Second).UnixNano())
	h2 := computeNodeHashScoped(h1, "v2-2", session, "", "git_commit", "v2 commit 2", now.Add(3*time.Second).UnixNano())
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES
		  ('v2-1', ?, 'git_commit', 'v2 commit 1', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, ''),
		  ('v2-2', ?, 'git_commit', 'v2 commit 2', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
	`, session, now.Add(2*time.Second).UnixNano(), now.Add(2*time.Second).UnixNano(), legacyGenesisHash, h1,
		session, now.Add(3*time.Second).UnixNano(), now.Add(3*time.Second).UnixNano(), h1, h2)
	if err != nil {
		t.Fatal(err)
	}

	// Manually anchor MERKLE_EPOCH_V3 over the v2 head (mimicking pre-v0.15 migration of the live vault).
	err = store.RunWriteTx(ctx, func(tx *sql.Tx) error {
		_, aErr := store.createMerkleEpochV3AnchorTx(tx, session, "v2-2", h2, now.Add(3*time.Second).UnixNano())
		return aErr
	})
	if err != nil {
		t.Fatalf("createMerkleEpochV3AnchorTx: %v", err)
	}
	// Append a v3 node after the anchor.
	if err := store.Store(ctx, &brain.MemoryNode{
		ID:         "v3-1",
		SessionID:  session,
		Category:   "git_commit",
		Content:    "v3 commit 3",
		Provenance: brain.ProvenanceLocalWorkspace,
		Scope:      "",
		CreatedAt:  now.Add(4 * time.Second),
		UpdatedAt:  now.Add(4 * time.Second),
	}); err != nil {
		t.Fatalf("Store v3-1: %v", err)
	}

	// VerifySessionChain MUST still fail closed before sealing (HIGH-R2-2 invariant unchanged).
	if ok, _, badID, vErr := store.VerifySessionChain(ctx, session); ok || vErr == nil || badID != "unh-1" {
		t.Fatalf("expected VerifySessionChain to reject unhashed leading row before sealing, got ok=%v bad=%q err=%v", ok, badID, vErr)
	}

	// Dry-run preview must report 1 session / 2 rows with zero writes.
	pSess, pRows, previews, err := PreviewLegacyUnhashed(ctx, store.db, dbPath)
	if err != nil || pSess != 1 || pRows != 2 || len(previews) != 1 || !previews[0].HasV3Anchor {
		t.Fatalf("unexpected PreviewLegacyUnhashed: sess=%d rows=%d previews=%+v err=%v", pSess, pRows, previews, err)
	}
	var stillEmpty int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM memory_nodes WHERE session_id = ? AND hash = ''`, session).Scan(&stillEmpty); err != nil || stillEmpty != 2 {
		t.Fatalf("expected preview to perform 0 writes, got empty=%d err=%v", stillEmpty, err)
	}

	// Apply sealing.
	sSess, sRows, _, err := store.SealLegacyUnhashedTx(ctx)
	if err != nil || sSess != 1 || sRows != 2 {
		t.Fatalf("SealLegacyUnhashedTx failed: sess=%d rows=%d err=%v", sSess, sRows, err)
	}
	if ok, cnt, badID, vErr := store.VerifySessionChain(ctx, session); !ok || vErr != nil || cnt != 5 {
		t.Fatalf("VerifySessionChain after SealLegacyUnhashedTx failed: ok=%v cnt=%d bad=%q err=%v", ok, cnt, badID, vErr)
	}

	// Backfill scope on previously unhashed row must now succeed cleanly.
	if _, err := store.ApplyScopeBackfillTx(ctx, map[string][]ScopeUpdate{
		session: {{ID: "unh-1", SessionID: session, NewScope: "bonjoski"}},
	}); err != nil {
		t.Fatalf("ApplyScopeBackfillTx after seal failed: %v", err)
	}
	if ok, cnt, badID, vErr := store.VerifySessionChain(ctx, session); !ok || vErr != nil || cnt != 5 {
		t.Fatalf("VerifySessionChain after post-seal backfill failed: ok=%v cnt=%d bad=%q err=%v", ok, cnt, badID, vErr)
	}

	// Adversarial 1: Interior unhashed row injected after hashed row MUST fail closed (0 mutations).
	badIntSess := "bad-interior"
	if err := store.Store(ctx, &brain.MemoryNode{
		ID: "bi-1", SessionID: badIntSess, Category: "git_commit", Content: "first",
		Provenance: brain.ProvenanceLocalWorkspace, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES ('bi-int', ?, 'note', 'injected interior', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', '')
	`, badIntSess, now.Add(time.Second).UnixNano(), now.Add(time.Second).UnixNano()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := store.SealLegacyUnhashedTx(ctx); err == nil {
		t.Fatalf("expected SealLegacyUnhashedTx to reject interior unhashed row")
	}
	var biHash string
	if err := store.db.QueryRow(`SELECT hash FROM memory_nodes WHERE id = 'bi-int'`).Scan(&biHash); err != nil || biHash != "" {
		t.Fatalf("expected 0 mutations on rejected interior row, got hash=%q err=%v", biHash, err)
	}
	_, _ = store.db.Exec(`DELETE FROM memory_nodes WHERE session_id = ?`, badIntSess)

	// Adversarial 2: Pure-v3 session (PrevV2HeadNodeID == "") with backdated unhashed row MUST fail closed.
	pureV3 := "pure-v3-sess"
	if err := store.Store(ctx, &brain.MemoryNode{
		ID: "pv3-1", SessionID: pureV3, Category: "git_commit", Content: "pure v3",
		Provenance: brain.ProvenanceLocalWorkspace, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES ('pv3-backdated', ?, 'note', 'backdated injection', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', '')
	`, pureV3, now.Add(-time.Hour).UnixNano(), now.Add(-time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := store.SealLegacyUnhashedTx(ctx); err == nil {
		t.Fatalf("expected SealLegacyUnhashedTx to reject unhashed row in pure-v3 session")
	}
	_, _ = store.db.Exec(`DELETE FROM memory_nodes WHERE session_id = ?`, pureV3)

	// Adversarial 3: Tampered v3 tail in a session with leading unhashed rows MUST fail closed (0 mutations).
	badTail := "bad-tail-sess"
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES ('bt-unh', ?, 'knowledge-base', 'legacy', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', '')
	`, badTail, now.UnixNano(), now.UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	btH := computeNodeHashScoped(legacyGenesisHash, "bt-v2", badTail, "", "git_commit", "legit", now.Add(time.Second).UnixNano())
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES ('bt-v2', ?, 'git_commit', 'TAMPERED', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
	`, badTail, now.Add(time.Second).UnixNano(), now.Add(time.Second).UnixNano(), legacyGenesisHash, btH)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := store.SealLegacyUnhashedTx(ctx); err == nil {
		t.Fatalf("expected SealLegacyUnhashedTx to reject tampered tail")
	}
	var btUnhHash string
	if err := store.db.QueryRow(`SELECT hash FROM memory_nodes WHERE id = 'bt-unh'`).Scan(&btUnhHash); err != nil || btUnhHash != "" {
		t.Fatalf("expected 0 mutations on tampered tail rejection, got hash=%q err=%v", btUnhHash, err)
	}
}

func TestSQLiteMaintain_SealLegacyUnhashedEdgeCases(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Add(-72 * time.Hour)

	// 1. Multi-session atomic rollback: Session A valid, Session B tampered -> 0 mutations across both.
	t.Run("multi-session-rollback", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "rollback.db")
		store, err := NewSQLiteStore(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()

		hA := computeNodeHashScoped(legacyGenesisHash, "a-v2", "sess-a", "", "git_commit", "ok", now.Add(time.Second).UnixNano())
		_, err = store.db.Exec(`
			INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
			VALUES
			  ('a-unh', 'sess-a', 'knowledge-base', 'legacy a', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', ''),
			  ('a-v2',  'sess-a', 'git_commit',     'ok',       'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, ''),
			  ('b-unh', 'sess-b', 'knowledge-base', 'legacy b', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', ''),
			  ('b-v2',  'sess-b', 'git_commit',     'TAMPERED', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
		`, now.UnixNano(), now.UnixNano(),
			now.Add(time.Second).UnixNano(), now.Add(time.Second).UnixNano(), legacyGenesisHash, hA,
			now.UnixNano(), now.UnixNano(),
			now.Add(time.Second).UnixNano(), now.Add(time.Second).UnixNano(), legacyGenesisHash, "deadbeef")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := store.SealLegacyUnhashedTx(ctx); err == nil {
			t.Fatalf("expected SealLegacyUnhashedTx to fail when sess-b is tampered")
		}
		var aHash string
		if err := store.db.QueryRow(`SELECT hash FROM memory_nodes WHERE id = 'a-unh'`).Scan(&aHash); err != nil || aHash != "" {
			t.Fatalf("expected sess-a rolled back cleanly, got hash=%q err=%v", aHash, err)
		}
	})

	// 2. Half-hashed row must fail closed with 0 mutations.
	t.Run("half-hashed-row", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "half.db")
		store, err := NewSQLiteStore(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()

		_, err = store.db.Exec(`
			INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
			VALUES
			  ('hh-unh',  'sess-hh', 'knowledge-base', 'legacy', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', ''),
			  ('hh-half', 'sess-hh', 'git_commit',     'half',   'TRUST_LOCAL_WORKSPACE', ?, ?, ?, '', '')
		`, now.UnixNano(), now.UnixNano(),
			now.Add(time.Second).UnixNano(), now.Add(time.Second).UnixNano(), legacyGenesisHash)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := PreviewLegacyUnhashed(ctx, store.db, dbPath); err == nil {
			t.Fatalf("expected PreviewLegacyUnhashed to reject half-hashed row")
		}
		if _, _, _, err := store.SealLegacyUnhashedTx(ctx); err == nil {
			t.Fatalf("expected SealLegacyUnhashedTx to reject half-hashed row")
		}
	})

	// 3. Dry-run and apply diskPub parity: bad key permissions (0644) and missing disk key on anchored vault.
	t.Run("disk-key-parity", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "keyparity.db")
		store, err := NewSQLiteStore(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()

		h1 := computeNodeHashScoped(legacyGenesisHash, "kp-v2", "sess-kp", "", "git_commit", "ok", now.Add(time.Second).UnixNano())
		_, err = store.db.Exec(`
			INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
			VALUES
			  ('kp-unh', 'sess-kp', 'knowledge-base', 'legacy', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', ''),
			  ('kp-v2',  'sess-kp', 'git_commit',     'ok',     'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
		`, now.UnixNano(), now.UnixNano(),
			now.Add(time.Second).UnixNano(), now.Add(time.Second).UnixNano(), legacyGenesisHash, h1)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RunWriteTx(ctx, func(tx *sql.Tx) error {
			_, aErr := store.createMerkleEpochV3AnchorTx(tx, "sess-kp", "kp-v2", h1, now.Add(time.Second).UnixNano())
			return aErr
		}); err != nil {
			t.Fatal(err)
		}

		keyPath := filepath.Join(dir, merkleEpochKeyFilename)
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := PreviewLegacyUnhashed(ctx, store.db, dbPath); err == nil {
			t.Fatalf("expected PreviewLegacyUnhashed to fail on 0644 epoch key")
		}
		if _, _, _, err := store.SealLegacyUnhashedTx(ctx); err == nil {
			t.Fatalf("expected SealLegacyUnhashedTx to fail on 0644 epoch key")
		}

		// Delete key file and meta pubkey: both PreviewLegacyUnhashed and SealLegacyUnhashedTx must fail closed without recreating key.
		if err := os.Remove(keyPath); err != nil {
			t.Fatal(err)
		}
		if _, err := store.db.Exec(`DELETE FROM vault_metadata WHERE key = ?`, metaEpochPubKeyKey); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := PreviewLegacyUnhashed(ctx, store.db, dbPath); err == nil {
			t.Fatalf("expected PreviewLegacyUnhashed to fail when disk key is missing on anchored vault")
		}
		if _, _, _, err := store.SealLegacyUnhashedTx(ctx); err == nil {
			t.Fatalf("expected SealLegacyUnhashedTx to fail when disk key is missing on anchored vault")
		}
		if _, statErr := os.Lstat(keyPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected missing epoch key NOT to be recreated, statErr=%v", statErr)
		}
	})

	// 4. COPPERMIND_CNSA2_STRICT=1 must reject unanchored legacy sessions in both dry-run and apply with 0 mutations.
	t.Run("cnsa2-strict-unanchored", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "strict.db")
		store, err := NewSQLiteStore(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()

		_, err = store.db.Exec(`
			INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
			VALUES ('st-unh', 'sess-st', 'knowledge-base', 'legacy', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', '')
		`, now.UnixNano(), now.UnixNano())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(pqc.CNSA2StrictEnv, "1")
		if _, _, _, err := PreviewLegacyUnhashed(ctx, store.db, dbPath); err == nil {
			t.Fatalf("expected PreviewLegacyUnhashed to reject unanchored session under %s=1", pqc.CNSA2StrictEnv)
		}
		if _, _, _, err := store.SealLegacyUnhashedTx(ctx); err == nil {
			t.Fatalf("expected SealLegacyUnhashedTx to reject unanchored session under %s=1", pqc.CNSA2StrictEnv)
		}
		var stHash string
		if err := store.db.QueryRow(`SELECT hash FROM memory_nodes WHERE id = 'st-unh'`).Scan(&stHash); err != nil || stHash != "" {
			t.Fatalf("expected 0 mutations under strict mode, got hash=%q err=%v", stHash, err)
		}
	})
}
