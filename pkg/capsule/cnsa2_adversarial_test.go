package capsule

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestCNSA2_MentorDualVerifyAndStrictGate(t *testing.T) {
	cards := []MentorCard{
		{
			ID:              "cnsa2-01-test",
			Domain:          "crypto",
			Triggers:        []string{"mldsa87", "pqc"},
			Title:           "Use ML-DSA-87 for sovereign artifacts",
			DeterministicEq: "Post-quantum signatures protect long-lived receipts.",
			SecureDefault:   "Sign capsules with Go 1.27 crypto/mldsa ML-DSA-87.",
			WhyOneLiner:     "Defends against harvest-now-forge-later threats.",
		},
	}

	// 1. Legacy SHA-256 merkle root capsule (pre-v0.13.0) succeeds in transition mode, fails closed in strict mode.
	legacyManifest := &MentorCapsuleManifest{
		SchemaVersion: MentorSchemaVersion,
		Name:          "legacy-sha256-pack",
		Version:       "1.0.0",
		Author:        "tester",
		CreatedAt:     time.Now().UTC(),
		AuthorityTier: TierMentorCapsule,
		MerkleRoot:    computeLegacySHA256MentorMerkleRoot(cards),
		Cards:         cards,
	}
	if prov, err := VerifyMentorManifest(legacyManifest, MentorImportOptions{AllowUnsigned: true}); err != nil || prov != ProvenanceUnverifiedDraft {
		t.Fatalf("expected legacy SHA-256 unsigned draft to pass transition mode, got prov=%q err=%v", prov, err)
	}
	if _, err := VerifyMentorManifest(legacyManifest, MentorImportOptions{AllowUnsigned: true, CNSA2Strict: true}); !errors.Is(err, ErrMentorMerkleMismatch) {
		t.Fatalf("expected ErrMentorMerkleMismatch for legacy SHA-256 under CNSA2Strict, got %v", err)
	}

	// 2. ML-DSA-87 signed capsule passes under CNSA2Strict=true and rejects downgrade signatures.
	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	pqcManifest := &MentorCapsuleManifest{
		SchemaVersion: MentorSchemaVersion,
		Name:          "cnsa2-pack",
		Version:       "1.0.0",
		Author:        "tester",
		CreatedAt:     time.Now().UTC(),
		AuthorityTier: TierMentorCapsule,
		Cards:         cards,
	}
	if err := SignMentorManifest(pqcManifest, priv); err != nil {
		t.Fatalf("SignMentorManifest: %v", err)
	}
	if pqcManifest.SignatureAlg != pqc.AlgMLDSA87 || len(pqcManifest.MerkleRoot) != 128 {
		t.Fatalf("expected ML-DSA-87 + 128-hex SHA-512 merkle_root, got alg=%q rootLen=%d", pqcManifest.SignatureAlg, len(pqcManifest.MerkleRoot))
	}

	pinned := pqc.VerifyingKey{MLDSA87: priv.PublicKey()}
	prov, err := VerifyMentorManifest(pqcManifest, MentorImportOptions{
		RequiredPubKey: pinned,
		CNSA2Strict:    true,
	})
	if err != nil || prov != ProvenanceVerifiedSigned {
		t.Fatalf("strict ML-DSA-87 verify failed: prov=%q err=%v", prov, err)
	}

	// Downgrade attempt: truncate signature to 64-byte Ed25519 length against pinned ML-DSA-87 key.
	downgraded := *pqcManifest
	downgraded.Signature = pqcManifest.Signature[:128]
	if _, err := VerifyMentorManifest(&downgraded, MentorImportOptions{RequiredPubKey: pinned}); !errors.Is(err, ErrMentorSignatureFailed) {
		t.Fatalf("expected ErrMentorSignatureFailed on downgraded signature length, got %v", err)
	}
}

func TestLoadMLDSA87PrivateKey_RefusesInsecurePermissions(t *testing.T) {
	dir := t.TempDir()
	kp, err := GenerateMLDSA87Keypair(dir, false)
	if err != nil {
		t.Fatalf("GenerateMLDSA87Keypair: %v", err)
	}
	if _, err := LoadMLDSA87PrivateKey(kp.PrivateKeyPath); err != nil {
		t.Fatalf("expected valid 0600 ML-DSA-87 key to load, got %v", err)
	}
	if err := os.Chmod(kp.PrivateKeyPath, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := LoadMLDSA87PrivateKey(kp.PrivateKeyPath); !errors.Is(err, ErrInvalidKeyFormat) {
		t.Fatalf("expected insecure 0644 key file to be refused, got %v", err)
	}
	// Symlink refusal
	symPath := filepath.Join(dir, "sym.key")
	_ = os.Chmod(kp.PrivateKeyPath, 0o600)
	if err := os.Symlink(kp.PrivateKeyPath, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := LoadMLDSA87PrivateKey(symPath); !errors.Is(err, ErrKeySymlinkRejected) {
		t.Fatalf("expected ErrKeySymlinkRejected, got %v", err)
	}
}

func TestCNSA2_CrossMachineSnapshotImportResealsMerkleV3Anchors(t *testing.T) {
	ctx := context.Background()
	dirA := t.TempDir()
	dirB := t.TempDir()

	// Machine A writes a v3 record into "default" and exports a signed snapshot.
	dbA := filepath.Join(dirA, "coppermind.db")
	storeA, err := sqlite.NewSQLiteStore(dbA)
	if err != nil {
		t.Fatalf("storeA: %v", err)
	}
	mgrA := brain.NewManager(storeA, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	if _, err := mgrA.Remember(ctx, brain.RememberRequest{
		SessionID:  "default",
		Category:   "architecture",
		Content:    "Machine A invariant sealed under MERKLE_EPOCH_V3.",
		Provenance: brain.ProvenanceLocalWorkspace,
	}); err != nil {
		t.Fatalf("mgrA Remember: %v", err)
	}
	mgrA.Close()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	capPath := filepath.Join(t.TempDir(), "snap.capsule")
	if _, err := ExportCapsule(ctx, dbA, capPath, priv); err != nil {
		t.Fatalf("ExportCapsule: %v", err)
	}

	// Machine B imports into a brand-new dir (and then creates a new session s2).
	dbB := filepath.Join(dirB, "coppermind.db")
	if _, err := ImportCapsuleWithOptions(ctx, capPath, dbB, ImportOptions{
		RequiredPubKey: pqc.VerifyingKey{MLDSA87: priv.PublicKey()},
		CNSA2Strict:    true,
	}); err != nil {
		t.Fatalf("ImportCapsuleWithOptions: %v", err)
	}

	storeB, err := sqlite.NewSQLiteStore(dbB)
	if err != nil {
		t.Fatalf("storeB: %v", err)
	}
	defer storeB.Close()
	mgrB := brain.NewManager(storeB, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	if _, err := mgrB.Remember(ctx, brain.RememberRequest{
		SessionID:  "session-b",
		Category:   "decision",
		Content:    "Machine B new session after cross-machine import.",
		Provenance: brain.ProvenanceLocalWorkspace,
	}); err != nil {
		t.Fatalf("mgrB Remember: %v", err)
	}

	// BOTH the imported session ("default") AND the new session ("session-b") MUST verify intact!
	if ok, cnt, bad, vErr := storeB.VerifySessionChain(ctx, "default"); !ok || vErr != nil || cnt != 1 {
		t.Fatalf("HIGH-1 FAIL: imported default session failed verify: ok=%v cnt=%d bad=%q err=%v", ok, cnt, bad, vErr)
	}
	if ok, cnt, bad, vErr := storeB.VerifySessionChain(ctx, "session-b"); !ok || vErr != nil || cnt != 1 {
		t.Fatalf("HIGH-1 FAIL: new session-b failed verify after import: ok=%v cnt=%d bad=%q err=%v", ok, cnt, bad, vErr)
	}
}

func TestCNSA2_MergeCartridgeCrossUpgradeDedup(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	content := "Sovereign upgrade invariant: deduplication must survive SHA-256 to SHA-512 migration."
	// Source vault exports a v0.13.0 SHA-512 cartridge.
	srcStore, err := sqlite.NewSQLiteStore(filepath.Join(tmp, "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer srcStore.Close()
	srcMgr := brain.NewManager(srcStore, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer srcMgr.Close()
	if _, err := srcMgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "src",
		Category:   "architecture",
		Content:    content,
		Provenance: brain.ProvenanceLocalWorkspace,
	}); err != nil {
		t.Fatal(err)
	}

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	capPath := filepath.Join(tmp, "v13.capsule")
	if _, err := ExportCartridge(ctx, srcStore, capPath, CartridgeExportOptions{
		Name:       "v13-pack",
		PrivateKey: priv,
	}); err != nil {
		t.Fatalf("ExportCartridge: %v", err)
	}

	// Destination vault simulates an upgraded v0.12.2 DB whose existing row still has a 64-hex SHA-256 content_sha256.
	dstStore, err := sqlite.NewSQLiteStore(filepath.Join(tmp, "dst.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dstStore.Close()
	dstMgr := brain.NewManager(dstStore, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer dstMgr.Close()

	// cbom:ignore-non-crypto reason="test fixture simulating pre-v0.13.0 vault row with legacy 64-hex content_sha256"
	legacySum := sha256.Sum256([]byte(content))
	legacyHex := hex.EncodeToString(legacySum[:])
	if _, err := dstStore.DB().Exec(`
		INSERT INTO memory_nodes (id, session_id, category, content, provenance, created_at, updated_at, prev_hash, hash, content_sha256)
		VALUES ('legacy-row-1', 'dst', 'architecture', ?, 'TRUST_LOCAL_WORKSPACE', ?, ?, '', '', ?)
	`, content, time.Now().UnixNano(), time.Now().UnixNano(), legacyHex); err != nil {
		t.Fatalf("seed legacy dst row: %v", err)
	}

	res, err := MergeCartridge(ctx, dstMgr, capPath, CartridgeMergeOptions{
		RequiredPubKey: pqc.VerifyingKey{MLDSA87: priv.PublicKey()},
	})
	if err != nil {
		t.Fatalf("MergeCartridge: %v", err)
	}
	if res.ImportedCount != 0 || res.DeduplicatedSkip != 1 {
		t.Fatalf("HIGH-6 FAIL: expected v0.13.0 SHA-512 cartridge to deduplicate against legacy 64-hex vault row, got %+v", res)
	}
}
