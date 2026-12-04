package hook

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestParseZeroFindingLenses_StrictFailClosed(t *testing.T) {
	// Exact =0 accepted.
	got := parseZeroFindingLenses("security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/demo)")
	for _, want := range []string{"security-architect", "systems-architect", "drift-auditor", "red-team"} {
		if !got[want] {
			t.Errorf("expected %q accepted in parseZeroFindingLenses, got %v", want, got)
		}
	}

	// Non-zero counts (=5), malformed suffixes (=0+2h, =0:1h), compound counts (=0c/1h/0m/0l),
	// multi-trailer conflicts, and degraded-manual MUST be rejected.
	mixed := parseZeroFindingLenses("security-architect=5, systems-architect=0, drift-auditor=0c/1h/0m/0l, red-team=0+2h, synthesizer=0:1h")
	if mixed["security-architect"] || mixed["drift-auditor"] || mixed["red-team"] || mixed["synthesizer"] {
		t.Errorf("non-zero/malformed/compound counts illegally matched parseZeroFindingLenses: %v", mixed)
	}
	if !mixed["systems-architect"] {
		t.Errorf("expected exact systems-architect=0 accepted, got %v", mixed)
	}

	conflict := parseZeroFindingLenses("security-architect=5\nsecurity-architect=0\nred-team=0\nred-team=2")
	if conflict["security-architect"] || conflict["red-team"] {
		t.Errorf("conflicting multi-trailer lenses must fail closed, got %v", conflict)
	}

	degraded := parseZeroFindingLenses("degraded-manual (security-architect=0; cop=unavailable)")
	if len(degraded) != 0 {
		t.Errorf("degraded-manual trailer must return empty map, got %v", degraded)
	}
}

func TestResolveSignedCommitWorkingObservations_CleanDirtyAndPeerWorktreeIsolation(t *testing.T) {
	initRepo := func() string {
		dir := t.TempDir()
		run := func(args ...string) {
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		run("init")
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0600); err != nil {
			t.Fatal(err)
		}
		run("add", ".")
		run("-c", "commit.gpgsign=false", "commit", "-m", "init")
		return dir
	}

	repoA := initRepo()
	repoB := initRepo()
	// Configure status.showUntrackedFiles=no in repoA to test bypass hardening!
	_ = exec.Command("git", "-C", repoA, "config", "status.showUntrackedFiles", "no").Run()

	dbPath := filepath.Join(t.TempDir(), "signed_resolve.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()

	seed := func(repo, stage string) string {
		obs, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "default",
			Scope:      "bonjoski/demo",
			Category:   "observation",
			Content:    "[HIGH] security-architect: bug " + stage,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "open",
			Metadata: map[string]string{
				"audit_stage":      stage,
				"repo_root_sha256": lenses.ComputeRepoRootSHA256(repo),
				"diff_sha256":      "sha_" + stage,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return obs.ID
	}

	idAStaged := seed(repoA, lenses.AuditStagePreCommitStaged)
	idAWorking := seed(repoA, lenses.AuditStagePreCommitWorking)
	idBWorking := seed(repoB, lenses.AuditStagePreCommitWorking)

	// 1. Add an untracked file in repoA (even with status.showUntrackedFiles=no!).
	//    Signed commit cleanup MUST detect dirty untracked file and resolve ONLY pre_commit_staged!
	if err := os.WriteFile(filepath.Join(repoA, "untracked.go"), []byte("package main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	n1 := resolveSignedCommitWorkingObservations(ctx, mgr, repoA, "bonjoski/demo", map[string]bool{"security-architect": true})
	if n1 != 1 {
		t.Fatalf("dirty worktree expected 1 resolved (staged only), got %d", n1)
	}
	if n, _ := store.GetByID(ctx, idAStaged); n.Status != "resolved" {
		t.Errorf("expected idAStaged resolved, got %q", n.Status)
	}
	if n, _ := store.GetByID(ctx, idAWorking); n.Status != "open" {
		t.Errorf("expected idAWorking open while untracked file remains, got %q", n.Status)
	}
	if n, _ := store.GetByID(ctx, idBWorking); n.Status != "open" {
		t.Errorf("peer worktree idBWorking illegally touched: %q", n.Status)
	}

	// 2. Remove untracked file -> repoA is now clean -> resolves idAWorking while repoB stays open!
	if err := os.Remove(filepath.Join(repoA, "untracked.go")); err != nil {
		t.Fatal(err)
	}
	n2 := resolveSignedCommitWorkingObservations(ctx, mgr, repoA, "bonjoski/demo", map[string]bool{"security-architect": true})
	if n2 != 1 {
		t.Fatalf("clean worktree expected 1 resolved (working), got %d", n2)
	}
	if n, _ := store.GetByID(ctx, idAWorking); n.Status != "resolved" {
		t.Errorf("expected idAWorking resolved on clean worktree, got %q", n.Status)
	}
	if n, _ := store.GetByID(ctx, idBWorking); n.Status != "open" {
		t.Errorf("peer worktree idBWorking illegally touched on clean commit: %q", n.Status)
	}
}

func TestIngestCommit_UnsignedTrailerNeverResolvesWorkingObservations(t *testing.T) {
	repoDir := t.TempDir()
	runGitCmd := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGitCmd("init")
	if err := os.WriteFile(filepath.Join(repoDir, ".coppermind.yaml"), []byte("scope: bonjoski/demo\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGitCmd("add", ".")
	runGitCmd("-c", "commit.gpgsign=false", "commit", "-m", "feat: unsigned spoof\n\nCoppermind-Lenses: security-architect=0, red-team=0 (scope=bonjoski/demo)")

	dbPath := filepath.Join(t.TempDir(), "hook_resolve.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()

	repoSHA := lenses.ComputeRepoRootSHA256(repoDir)
	obs, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "default",
		Scope:      "bonjoski/demo",
		Category:   "observation",
		Content:    "[HIGH] security-architect: Open bug",
		Provenance: brain.ProvenanceLocalWorkspace,
		Derived:    true,
		SourceLens: "security-architect",
		Severity:   "high",
		Status:     "open",
		Metadata: map[string]string{
			"audit_stage":      lenses.AuditStagePreCommitWorking,
			"repo_root_sha256": repoSHA,
			"diff_sha256":      "sha_old",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := IngestCommit(ctx, mgr, repoDir, lenses.DefaultConfig())
	if err != nil {
		t.Fatalf("IngestCommit: %v", err)
	}
	if res.ResolvedWorking != 0 {
		t.Fatalf("unsigned commit illegally resolved %d working observation(s)", res.ResolvedWorking)
	}
	got, err := store.GetByID(ctx, obs.ID)
	if err != nil || got.Status != "open" {
		t.Fatalf("expected observation to remain open after unsigned commit, got status=%q err=%v", got.Status, err)
	}
}
