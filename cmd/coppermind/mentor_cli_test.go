package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestCLI_MentorDistillAndBriefSDKs(t *testing.T) {
	bin := getTestBinary(t)
	tmpHome := t.TempDir()
	dataDir := filepath.Join(tmpHome, ".coppermind")
	projDir := filepath.Join(dataDir, "projects", "demo")
	if err := os.MkdirAll(projDir, 0700); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(projDir, "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()
	for _, item := range []struct {
		dh      string
		content string
	}{
		{"cli-pt-1", "[HIGH] security-architect: CWE-22 path traversal missing os.OpenRoot in a.go"},
		{"cli-pt-2", "[CRITICAL] red-team: CWE-22 zip slip path traversal missing os.OpenRoot in b.go"},
	} {
		if _, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "demo",
			Scope:      "bonjoski/demo",
			Category:   "observation",
			Content:    item.content,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "resolved",
			DedupHash:  item.dh,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = mgr.Close()
	_ = store.Close()

	env := map[string]string{
		"HOME":               tmpHome,
		"COPPERMIND_OFFLINE": "1",
		"COPPERMIND_PROFILE": "local",
	}

	// Reject --min-occurrences 1 and non-distilled capsule name with exit 2.
	badMin := runCLI(t, bin, tmpHome, env, "", "mentor", "distill", "--data-dir", dataDir, "--project", "demo", "--min-occurrences", "1", "--json")
	if badMin.exitCode != ExitUsage {
		t.Fatalf("expected exit %d for --min-occurrences 1, got %d stderr=%q", ExitUsage, badMin.exitCode, badMin.stderr)
	}
	badCap := runCLI(t, bin, tmpHome, env, "", "mentor", "distill", "--data-dir", dataDir, "--project", "demo", "--capsule-name", "signed-pack", "--json")
	if badCap.exitCode != ExitUsage {
		t.Fatalf("expected exit %d for invalid capsule-name, got %d stderr=%q", ExitUsage, badCap.exitCode, badCap.stderr)
	}

	// Dry-run succeeds without persisting.
	dry := runCLI(t, bin, tmpHome, env, "", "mentor", "distill", "--data-dir", dataDir, "--project", "demo", "--dry-run", "--json")
	if dry.exitCode != 0 {
		t.Fatalf("mentor distill --dry-run failed: exit=%d stderr=%q stdout=%q", dry.exitCode, dry.stderr, dry.stdout)
	}
	var dryRep lenses.DistillMentorsReport
	if err := json.Unmarshal([]byte(dry.stdout), &dryRep); err != nil {
		t.Fatalf("unmarshal dry report: %v\n%s", err, dry.stdout)
	}
	if dryRep.Persisted || dryRep.DistilledCount != 1 {
		t.Fatalf("unexpected dry report: %+v", dryRep)
	}

	// Persist succeeds.
	run := runCLI(t, bin, tmpHome, env, "", "mentor", "distill", "--data-dir", dataDir, "--project", "demo", "--json")
	if run.exitCode != 0 {
		t.Fatalf("mentor distill failed: exit=%d stderr=%q stdout=%q", run.exitCode, run.stderr, run.stdout)
	}
	var rep lenses.DistillMentorsReport
	if err := json.Unmarshal([]byte(run.stdout), &rep); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, run.stdout)
	}
	if !rep.Persisted || rep.AuthorityTier != capsule.TierMentorCapsule || !rep.Derived || rep.CapsuleName != lenses.DistilledMentorCapsuleName {
		t.Fatalf("unexpected persist report: %+v", rep)
	}

	// brief --sdks surfaces Slot 4 ## Guardrails.
	br := runCLI(t, bin, tmpHome, env, "", "brief", "--data-dir", dataDir, "--project", "demo", "--scope", "bonjoski/demo", "--sdks", "go,openroot,filepath")
	if br.exitCode != 0 {
		t.Fatalf("brief --sdks failed: exit=%d stderr=%q", br.exitCode, br.stderr)
	}
	if !strings.Contains(br.stdout, "## Guardrails") || !strings.Contains(br.stdout, lenses.DistilledMentorCapsuleName) {
		t.Fatalf("expected ## Guardrails with distilled card, got:\n%s", br.stdout)
	}

	// recall --lens mentor must enforce sibling scope isolation.
	recSib := runCLI(t, bin, tmpHome, env, "", "recall", "--data-dir", dataDir, "--project", "demo", "--lens", "mentor", "--scope", "bonjoski/other-repo", "--scope-mode", "ancestors", "--json", "openroot filepath traversal go")
	if recSib.exitCode != 0 {
		t.Fatalf("recall --lens mentor sibling failed: exit=%d stderr=%q", recSib.exitCode, recSib.stderr)
	}
	if strings.Contains(recSib.stdout, lenses.DistilledMentorCapsuleName) {
		t.Fatalf("sibling scope leaked bonjoski/demo distilled card via CLI recall --lens mentor:\n%s", recSib.stdout)
	}
}
