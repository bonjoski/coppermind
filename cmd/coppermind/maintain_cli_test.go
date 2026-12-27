package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/maintain"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestCLI_Maintain_NonTTYExit2_DryRunZeroWrites_LockContention_MerklePass(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	dataDir := filepath.Join(home, ".coppermind")
	vaultDir := filepath.Join(dataDir, "projects", "default")
	if err := os.MkdirAll(vaultDir, 0700); err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	env := map[string]string{
		"HOME":               home,
		"COPPERMIND_PROFILE": "local",
	}

	// Seed vault with default anchor + unscoped commit + old aged commit.
	dbPath := filepath.Join(vaultDir, "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	t0 := time.Now().UTC().Add(-40 * 24 * time.Hour)
	seedNode := func(n *brain.MemoryNode) {
		t.Helper()
		vec, vErr := mgr.Embedder().Embed(context.Background(), n.Content)
		if vErr != nil {
			t.Fatal(vErr)
		}
		n.Vector = vec
		n.EmbeddingModel = mgr.EmbedderModelName()
		n.EmbeddingDim = len(vec)
		n.UpdatedAt = n.CreatedAt
		if err := store.Store(context.Background(), n); err != nil {
			t.Fatal(err)
		}
	}
	seedNode(&brain.MemoryNode{
		ID:            "cli-anchor",
		SessionID:     "default",
		Scope:         "bonjoski/demo",
		Category:      "decision",
		Content:       "Anchor architectural decision",
		Provenance:    brain.ProvenanceLocalWorkspace,
		AuthorityTier: authz.TierName1Architecture,
		CreatedAt:     t0,
	})
	seedNode(&brain.MemoryNode{
		ID:            "cli-old-commit",
		SessionID:     "demo",
		Scope:         "",
		Category:      "git_commit",
		Content:       "Git commit 9999 on main: old untouched commit",
		Provenance:    brain.ProvenanceLocalWorkspace,
		AuthorityTier: authz.TierName3Episodic,
		CreatedAt:     t0.Add(time.Minute),
		Metadata:      map[string]string{"git_repo": "demo", "git_branch": "main", "git_commit": strings.Repeat("9", 40)},
	})
	_ = mgr.Close()
	_ = store.Close()

	// 1. Non-TTY without --dry-run or --yes MUST exit 2 (CONFIRMATION_REQUIRED).
	noConfirm := runCLI(t, bin, cwd, env, "", "maintain", "--data-dir", dataDir, "--backfill-scopes")
	if noConfirm.exitCode != ExitUsage {
		t.Fatalf("non-TTY maintain without --dry-run/--yes exited %d (want %d); stdout=%q stderr=%q",
			noConfirm.exitCode, ExitUsage, noConfirm.stdout, noConfirm.stderr)
	}
	if noConfirm.stdout != "" {
		t.Errorf("expected empty STDOUT on non-TTY exit 2, got %q", noConfirm.stdout)
	}

	// 2. --dry-run in non-TTY exits 0 and performs 0 DB writes.
	beforeBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeHash := sha256.Sum256(beforeBytes)

	dryRes := runCLI(t, bin, cwd, env, "", "maintain", "--data-dir", dataDir, "--dry-run", "--json")
	if dryRes.exitCode != ExitOK {
		t.Fatalf("maintain --dry-run --json exited %d: stderr=%q", dryRes.exitCode, dryRes.stderr)
	}
	var dryRep maintain.Report
	if err := json.Unmarshal([]byte(dryRes.stdout), &dryRep); err != nil {
		t.Fatalf("parse dry-run JSON: %v\n%s", err, dryRes.stdout)
	}
	if !dryRep.DryRun || dryRep.ScopesUpdated != 1 {
		t.Fatalf("unexpected CLI dry-run report: %+v", dryRep)
	}
	afterBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(afterBytes) != beforeHash {
		t.Fatalf("maintain --dry-run modified DB bytes")
	}

	// 3. .maintain.lock contention causes CLI maintain --yes to fail fast (non-zero exit).
	lock, err := maintain.AcquireLock(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	lockRes := runCLI(t, bin, cwd, env, "", "maintain", "--data-dir", dataDir, "--yes", "--json")
	_ = lock.Release()
	if lockRes.exitCode == ExitOK {
		t.Fatalf("expected maintain --yes to fail fast while .maintain.lock is held, got exit 0")
	}

	// 4. maintain --yes executes backfill + consolidation and doctor Pillar 12 reports PASS.
	applyRes := runCLI(t, bin, cwd, env, "", "maintain", "--data-dir", dataDir, "--yes", "--json")
	if applyRes.exitCode != ExitOK {
		t.Fatalf("maintain --yes --json exited %d: stdout=%q stderr=%q", applyRes.exitCode, applyRes.stdout, applyRes.stderr)
	}
	var applyRep maintain.Report
	if err := json.Unmarshal([]byte(applyRes.stdout), &applyRep); err != nil {
		t.Fatalf("parse apply JSON: %v\n%s", err, applyRes.stdout)
	}
	if applyRep.DryRun || applyRep.ScopesUpdated != 1 || applyRep.CommitsConsolidated != 1 || !applyRep.MerkleIntact {
		t.Fatalf("unexpected apply report: %+v", applyRep)
	}

	docRes := runCLI(t, bin, cwd, env, "", "doctor", "--data-dir", dataDir, "--json")
	if docRes.exitCode != ExitOK {
		t.Fatalf("doctor --json exited %d: stderr=%q", docRes.exitCode, docRes.stderr)
	}
	if !strings.Contains(docRes.stdout, "12. Merkle Chain Integrity") || !strings.Contains(docRes.stdout, `"status": "PASS"`) {
		t.Fatalf("expected doctor Pillar 12 PASS in output:\n%s", docRes.stdout)
	}

	// 5. Invalid --commit-ttl fails with exit 2.
	badTTL := runCLI(t, bin, cwd, env, "", "maintain", "--data-dir", dataDir, "--dry-run", "--commit-ttl", "bogus")
	if badTTL.exitCode != ExitUsage {
		t.Fatalf("expected exit 2 on invalid --commit-ttl, got %d", badTTL.exitCode)
	}
}
