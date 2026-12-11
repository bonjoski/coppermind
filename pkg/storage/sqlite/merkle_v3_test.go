package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/pqc"
)

func TestMerkleEpochV3_NonDestructiveV2MigrationAndAntiRollback(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vault.db")

	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	session := "legacy-v2-session"

	// 1. Seed two authentic historical v1/v2 SHA-256 rows directly (simulating pre-v0.13.0 vault).
	t1 := time.Now().Add(-10 * time.Minute).UnixNano()
	t2 := t1 + 1000
	h1 := computeNodeHashScoped(legacyGenesisHash, "v2-node-1", session, "", "architecture", "legacy global record", t1)
	h2 := computeNodeHashScoped(h1, "v2-node-2", session, "bonjoski/coppermind", "architecture", "legacy scoped record", t2)

	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES
			('v2-node-1', ?, 'architecture', 'legacy global record', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, ''),
			('v2-node-2', ?, 'architecture', 'legacy scoped record', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, 'bonjoski/coppermind')
	`, session, t1, t1, legacyGenesisHash, h1, session, t2, t2, h1, h2)
	if err != nil {
		t.Fatalf("seed legacy v2 rows: %v", err)
	}

	// Historical v2 chain verifies intact before migration.
	intact, count, badID, err := store.VerifySessionChain(ctx, session)
	if err != nil || !intact || count != 2 || badID != "" {
		t.Fatalf("pre-migration v2 verify failed: intact=%v count=%d bad=%q err=%v", intact, count, badID, err)
	}

	// Under COPPERMIND_CNSA2_STRICT=1, unmigrated v2-only chain is rejected fail-closed.
	t.Setenv(pqc.CNSA2StrictEnv, "1")
	if ok, _, _, sErr := store.VerifySessionChain(ctx, session); ok || sErr == nil {
		t.Fatalf("expected unmigrated v2 chain to fail under %s=1", pqc.CNSA2StrictEnv)
	}
	t.Setenv(pqc.CNSA2StrictEnv, "")

	// 2. Append a new node via Store(): automatically inserts ML-DSA-87 signed MERKLE_EPOCH_V3 anchor
	// without mutating v2-node-1 or v2-node-2!
	node3 := &brain.MemoryNode{
		ID:         "v3-node-3",
		SessionID:  session,
		Scope:      "bonjoski/coppermind",
		Category:   "architecture",
		Content:    "post-quantum CNSA 2.0 record",
		Provenance: brain.ProvenanceLocalWorkspace,
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	if err := store.Store(ctx, node3); err != nil {
		t.Fatalf("store v3 node: %v", err)
	}
	if len(node3.Hash) != 128 {
		t.Fatalf("expected 128-hex SHA-512 v3 hash, got len=%d (%q)", len(node3.Hash), node3.Hash)
	}

	// Verify historical v2 rows were NOT rewritten.
	var storedH1, storedH2 string
	_ = store.db.QueryRow("SELECT hash FROM memory_nodes WHERE id = 'v2-node-1'").Scan(&storedH1)
	_ = store.db.QueryRow("SELECT hash FROM memory_nodes WHERE id = 'v2-node-2'").Scan(&storedH2)
	if storedH1 != h1 || storedH2 != h2 {
		t.Fatalf("historical v2 hashes were mutated! h1=%s h2=%s", storedH1, storedH2)
	}

	// Verify signed anchor exists and entire mixed v2+v3 chain verifies intact (even under strict mode!).
	anchor, err := store.GetMerkleEpoch(ctx, session)
	if err != nil || anchor == nil {
		t.Fatalf("expected MERKLE_EPOCH_V3 anchor, got anchor=%v err=%v", anchor, err)
	}
	if anchor.PrevV2HeadNodeID != "v2-node-2" || anchor.PrevV2HeadHash != h2 {
		t.Fatalf("anchor bound wrong v2 head: %+v", anchor)
	}
	t.Setenv(pqc.CNSA2StrictEnv, "1")
	intact, count, badID, err = store.VerifySessionChain(ctx, session)
	if err != nil || !intact || count != 3 || badID != "" {
		t.Fatalf("mixed v2->v3 chain verify failed: intact=%v count=%d bad=%q err=%v", intact, count, badID, err)
	}

	// 3. Adversarial Test A: Tampering with a historical v2 row before the anchor fails closed.
	_, _ = store.db.Exec("UPDATE memory_nodes SET content = 'tampered v2 history' WHERE id = 'v2-node-1'")
	if ok, _, bad, vErr := store.VerifySessionChain(ctx, session); ok || vErr == nil || bad != "v2-node-1" {
		t.Fatalf("expected v2 tamper detection, got ok=%v bad=%q err=%v", ok, bad, vErr)
	}
	_, _ = store.db.Exec("UPDATE memory_nodes SET content = 'legacy global record' WHERE id = 'v2-node-1'")

	// 4. Adversarial Test B: Replaying a forged v2 (64-hex) row after MERKLE_EPOCH_V3 fails closed.
	t4 := node3.CreatedAt.UnixNano() + 1000
	forgedV2Hash := computeNodeHashScoped(node3.Hash, "v2-rollback-4", session, "", "architecture", "rollback", t4)
	_, _ = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES ('v2-rollback-4', ?, 'architecture', 'rollback', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
	`, session, t4, t4, node3.Hash, forgedV2Hash)
	if ok, _, bad, vErr := store.VerifySessionChain(ctx, session); ok || vErr == nil || bad != "v2-rollback-4" {
		t.Fatalf("expected epoch rollback rejection, got ok=%v bad=%q err=%v", ok, bad, vErr)
	}
	_, _ = store.db.Exec("DELETE FROM memory_nodes WHERE id = 'v2-rollback-4'")

	// 5. Adversarial Test C: Forging/corrupting the ML-DSA-87 signature on merkle_epochs fails closed.
	origSig := anchor.Signature
	badSig := "00" + origSig[2:]
	if strings.HasPrefix(origSig, "00") {
		badSig = "ff" + origSig[2:]
	}
	_, _ = store.db.Exec("UPDATE merkle_epochs SET signature = ? WHERE session_id = ?", badSig, session)
	if ok, _, _, vErr := store.VerifySessionChain(ctx, session); ok || vErr == nil {
		t.Fatalf("expected forged anchor signature rejection, got ok=%v err=%v", ok, vErr)
	}
	_, _ = store.db.Exec("UPDATE merkle_epochs SET signature = ? WHERE session_id = ?", origSig, session)

	// 6. Adversarial Test D: Deleting the merkle_epochs row (rollback attack) fails closed.
	_, _ = store.db.Exec("DELETE FROM merkle_epochs WHERE session_id = ?", session)
	if ok, _, _, vErr := store.VerifySessionChain(ctx, session); ok || vErr == nil {
		t.Fatalf("expected deleted anchor rollback rejection, got ok=%v err=%v", ok, vErr)
	}
}

func TestMerkleEpochV3_ProactiveMigrateSession(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vault.db")
	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	session := "proactive-migrate"
	t1 := time.Now().Add(-5 * time.Minute).UnixNano()
	h1 := computeNodeHashScoped(legacyGenesisHash, "old-1", session, "", "architecture", "old fact", t1)
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES ('old-1', ?, 'architecture', 'old fact', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
	`, session, t1, t1, legacyGenesisHash, h1)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}

	anchor, err := store.MigrateSessionToEpochV3(ctx, session)
	if err != nil || anchor == nil {
		t.Fatalf("MigrateSessionToEpochV3: anchor=%v err=%v", anchor, err)
	}
	// Subsequent write chains cleanly off the proactive anchor!
	n2 := &brain.MemoryNode{
		ID:         "new-2",
		SessionID:  session,
		Category:   "architecture",
		Content:    "new v3 fact",
		Provenance: brain.ProvenanceLocalWorkspace,
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	if err := store.Store(ctx, n2); err != nil {
		t.Fatalf("store after proactive migrate: %v", err)
	}
	if n2.PrevHash != anchor.AnchorHash {
		t.Fatalf("expected n2.PrevHash == anchor.AnchorHash, got %s != %s", n2.PrevHash, anchor.AnchorHash)
	}
	if ok, cnt, bad, vErr := store.VerifySessionChain(ctx, session); !ok || vErr != nil || cnt != 2 {
		t.Fatalf("verify after proactive migrate failed: ok=%v cnt=%d bad=%q err=%v", ok, cnt, bad, vErr)
	}
}

func TestMerkleEpochV3_AdversarialUnhashedInjectionDiskKeyTamperAndDeleteRecovery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vault.db")
	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	session := "hardened-session"
	n1 := &brain.MemoryNode{
		ID:         "n1",
		SessionID:  session,
		Category:   "architecture",
		Content:    "initial v3 record",
		Provenance: brain.ProvenanceLocalWorkspace,
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	if err := store.Store(ctx, n1); err != nil {
		t.Fatalf("store n1: %v", err)
	}

	// HIGH-3: Unhashed row injection (prev_hash='' and hash='') after MERKLE_EPOCH_V3 MUST fail closed.
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, authority_tier)
		VALUES ('inj-empty', ?, 'sovereign_invariant', 'poisoned unhashed rule', 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', 'TIER_0_SOVEREIGN')
	`, session, time.Now().Add(time.Minute).UnixNano(), time.Now().UnixNano())
	if err != nil {
		t.Fatalf("insert injected unhashed row: %v", err)
	}
	if ok, _, bad, vErr := store.VerifySessionChain(ctx, session); ok || vErr == nil || bad != "inj-empty" {
		t.Fatalf("HIGH-3 FAIL: unhashed row injection was not rejected: ok=%v bad=%q err=%v", ok, bad, vErr)
	}
	_, _ = store.db.Exec(`DELETE FROM memory_nodes WHERE id = 'inj-empty'`)

	// HIGH-4: Tampering permissions on .merkle_epoch_mldsa87.key (0644) MUST fail VerifySessionChain closed.
	keyPath := filepath.Join(dir, merkleEpochKeyFilename)
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if ok, _, _, vErr := store.VerifySessionChain(ctx, session); ok || vErr == nil {
		t.Fatalf("HIGH-4 FAIL: insecure 0644 disk epoch key was swallowed instead of failing closed")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("restore 0600: %v", err)
	}
	if ok, _, _, vErr := store.VerifySessionChain(ctx, session); !ok || vErr != nil {
		t.Fatalf("expected verify to succeed after restoring 0600 perms: ok=%v err=%v", ok, vErr)
	}

	// HIGH-7: Legitimate Delete removing the anchored v2 head / emptying session MUST NOT brick future writes.
	purgeSession := "purge-v2-session"
	t1 := time.Now().Add(-time.Hour).UnixNano()
	h1 := computeNodeHashScoped(legacyGenesisHash, "old-exp-1", purgeSession, "", "architecture", "expiring", t1)
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES ('old-exp-1', ?, 'architecture', 'expiring', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
	`, purgeSession, t1, t1, legacyGenesisHash, h1)
	if err != nil {
		t.Fatalf("seed purgeSession: %v", err)
	}
	if _, err := store.MigrateSessionToEpochV3(ctx, purgeSession); err != nil {
		t.Fatalf("MigrateSessionToEpochV3: %v", err)
	}
	if err := store.Delete(ctx, "old-exp-1"); err != nil {
		t.Fatalf("Delete old-exp-1: %v", err)
	}
	nAfter := &brain.MemoryNode{
		ID:         "after-purge-2",
		SessionID:  purgeSession,
		Category:   "architecture",
		Content:    "fresh v3 record after purge",
		Provenance: brain.ProvenanceLocalWorkspace,
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	if err := store.Store(ctx, nAfter); err != nil {
		t.Fatalf("HIGH-7 FAIL: Store after Delete/PurgeExpired bricked session: %v", err)
	}
	if ok, cnt, bad, vErr := store.VerifySessionChain(ctx, purgeSession); !ok || vErr != nil || cnt != 1 {
		t.Fatalf("verify after purge+rewrite failed: ok=%v cnt=%d bad=%q err=%v", ok, cnt, bad, vErr)
	}

	// HIGH-R2-1: Mutable index:myrepo session with legacy v2 chunks [c1, c2] -> append v3 chunk c3 ->
	// DeleteIndexedChunks(["c2"]) (pruning the anchored v2 head while v3 chunk c3 remains!) ->
	// append v3 chunk c4 MUST NOT strip merkle_epochs or brick the session!
	idxSess := "index:myrepo"
	it1 := time.Now().Add(-2 * time.Hour).UnixNano()
	it2 := it1 + 1000
	ih1 := computeNodeHashScoped(legacyGenesisHash, "c1", idxSess, "", "code_chunk", "file A v1", it1)
	ih2 := computeNodeHashScoped(ih1, "c2", idxSess, "", "code_chunk", "file B v1", it2)
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES
			('c1', ?, 'code_chunk', 'file A v1', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, ''),
			('c2', ?, 'code_chunk', 'file B v1', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
	`, idxSess, it1, it1, legacyGenesisHash, ih1, idxSess, it2, it2, ih1, ih2)
	if err != nil {
		t.Fatalf("seed index:myrepo v2 chunks: %v", err)
	}
	if err := store.Store(ctx, &brain.MemoryNode{
		ID: "c3", SessionID: idxSess, Category: "code_chunk", Content: "file A v2",
		Provenance: brain.ProvenanceLocalWorkspace, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("store c3: %v", err)
	}
	if err := store.DeleteIndexedChunks(ctx, []string{"c2"}); err != nil {
		t.Fatalf("DeleteIndexedChunks c2: %v", err)
	}
	if err := store.Store(ctx, &brain.MemoryNode{
		ID: "c4", SessionID: idxSess, Category: "code_chunk", Content: "file B v2",
		Provenance: brain.ProvenanceLocalWorkspace, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("HIGH-R2-1 FAIL: Store c4 after pruning anchored v2 chunk c2 bricked index session: %v", err)
	}

	// HIGH-R2-2: Backdated unhashed row injection (created_at=1 < anchor.PrevV2HeadCreated) into a
	// migrated v2->v3 session in default mode (COPPERMIND_CNSA2_STRICT unset) MUST fail closed.
	t.Setenv(pqc.CNSA2StrictEnv, "")
	migSess := "migrated-backdate-test"
	mt1 := time.Now().Add(-30 * time.Minute).UnixNano()
	mh1 := computeNodeHashScoped(legacyGenesisHash, "mv2-1", migSess, "", "architecture", "legacy row", mt1)
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, scope)
		VALUES ('mv2-1', ?, 'architecture', 'legacy row', 'TRUST_LOCAL_WORKSPACE', ?, ?, ?, ?, '')
	`, migSess, mt1, mt1, legacyGenesisHash, mh1)
	if err != nil {
		t.Fatalf("seed migrated-backdate-test: %v", err)
	}
	if err := store.Store(ctx, &brain.MemoryNode{
		ID: "mv3-2", SessionID: migSess, Category: "architecture", Content: "v3 row",
		Provenance: brain.ProvenanceLocalWorkspace, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("store mv3-2: %v", err)
	}
	// Inject backdated unhashed TIER_0_SOVEREIGN row at created_at=1 (before mv2-1).
	_, err = store.db.Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, authority_tier)
		VALUES ('inj-backdated', ?, 'sovereign_invariant', 'backdated poison', 'TRUST_LOCAL_WORKSPACE', 1, 1, '', '', 'TIER_0_SOVEREIGN')
	`, migSess)
	if err != nil {
		t.Fatalf("insert backdated unhashed row: %v", err)
	}
	if ok, _, bad, vErr := store.VerifySessionChain(ctx, migSess); ok || vErr == nil || bad != "inj-backdated" {
		t.Fatalf("HIGH-R2-2 FAIL: backdated unhashed row injection bypassed VerifySessionChain: ok=%v bad=%q err=%v", ok, bad, vErr)
	}
}
