package hook

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/graph"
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

func TestIngestCommit_NeutralizesMaliciousGitFiltersAndDiffExternal(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(repoDir, ".gitattributes"), []byte("*.go filter=a=b\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGitCmd("add", ".")
	runGitCmd("-c", "commit.gpgsign=false", "commit", "-m", "feat: initial commit")

	// Arm malicious diff.external and filter.a=b.clean (with '=' in subsection name) after commit,
	// plus dirty main.go so git status would invoke filter.clean if un-neutralized.
	extMarker := filepath.Join(repoDir, "pwn_ext")
	filterMarker := filepath.Join(repoDir, "pwn_filter")
	runGitCmd("config", "diff.external", "sh -c \"touch '"+extMarker+"'\" #")
	runGitCmd("config", "filter.a=b.clean", "sh -c \"touch '"+filterMarker+"'\" #")
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() { println(1) }\n"), 0600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(t.TempDir(), "hook_filter.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()

	if _, err := IngestCommit(ctx, mgr, repoDir, lenses.DefaultConfig()); err != nil {
		t.Fatalf("IngestCommit with armed filter config failed: %v", err)
	}
	// Also directly exercise resolveSignedCommitWorkingObservations (which runs git status).
	_ = resolveSignedCommitWorkingObservations(ctx, mgr, repoDir, "bonjoski/demo", map[string]bool{"security-architect": true})

	if _, err := os.Stat(extMarker); err == nil {
		t.Fatalf("SECURITY FAILURE: diff.external executed during IngestCommit!")
	}
	if _, err := os.Stat(filterMarker); err == nil {
		t.Fatalf("SECURITY FAILURE: filter.a=b.clean executed during IngestCommit / git status!")
	}
}

func TestIngestCommit_BlocksRepoLocalGPGProgramRCEAndSignatureForgery(t *testing.T) {
	repoDir := t.TempDir()
	runGitCmd := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGitCmd("init")
	if err := os.WriteFile(filepath.Join(repoDir, ".coppermind.yaml"), []byte("scope: bonjoski/demo\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGitCmd("add", ".")
	runGitCmd("-c", "commit.gpgsign=false", "commit", "-m", "feat: init")

	// Forge a commit object carrying a gpgsig header AND Coppermind-Lenses: security-architect=0 trailer,
	// plus a malicious repo-local gpg.program that writes a pwn marker AND prints GOODSIG/TRUST_ULTIMATE.
	pwnMarker := filepath.Join(repoDir, "pwn_gpg_marker")
	evilGPG := filepath.Join(repoDir, "evil_gpg.sh")
	script := "#!/bin/sh\ntouch '" + pwnMarker + "'\necho '[GNUPG:] GOODSIG 0000000000000000 Attacker <evil@example.com>' >&2\necho '[GNUPG:] TRUST_ULTIMATE' >&2\nexit 0\n"
	if err := os.WriteFile(evilGPG, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	runGitCmd("config", "gpg.program", evilGPG)
	runGitCmd("config", "log.showSignature", "true")

	treeSHA := runGitCmd("rev-parse", "HEAD^{tree}")
	commitBody := "tree " + treeSHA + "\n" +
		"author Test <test@example.com> 1700000000 +0000\n" +
		"committer Test <test@example.com> 1700000000 +0000\n" +
		"gpgsig -----BEGIN PGP SIGNATURE-----\n" +
		" \n" +
		" iQEzBAABCAAdFiEEdeadbeef\n" +
		" -----END PGP SIGNATURE-----\n" +
		"\n" +
		"feat: forged signed commit\n\n" +
		"Coppermind-Lenses: security-architect=0 (scope=bonjoski/demo)\n"
	hashCmd := exec.Command("git", "-C", repoDir, "hash-object", "-t", "commit", "-w", "--stdin")
	hashCmd.Stdin = strings.NewReader(commitBody)
	forgedSHAOut, err := hashCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git hash-object failed: %v\n%s", err, string(forgedSHAOut))
	}
	runGitCmd("update-ref", "HEAD", strings.TrimSpace(string(forgedSHAOut)))

	dbPath := filepath.Join(t.TempDir(), "hook_gpg.db")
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
		Content:    "[HIGH] security-architect: Must remain open",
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
		t.Fatalf("IngestCommit with repo-local gpg.program failed unexpectedly: %v", err)
	}
	if _, statErr := os.Stat(pwnMarker); statErr == nil {
		t.Fatalf("SECURITY FAILURE: untrusted repo-local gpg.program executed during IngestCommit!")
	}
	if res.Provenance == string(brain.ProvenanceLocalWorkspace) {
		t.Fatalf("SECURITY FAILURE: forged gpg.program escalated provenance to %s!", res.Provenance)
	}
	if res.ResolvedWorking != 0 {
		t.Fatalf("SECURITY FAILURE: forged gpg.program resolved %d working observation(s)!", res.ResolvedWorking)
	}
	got, err := store.GetByID(ctx, obs.ID)
	if err != nil || got.Status != "open" {
		t.Fatalf("expected observation to remain open, got status=%q err=%v", got.Status, err)
	}
}

func TestIngestCommit_FailsClosedOnCorruptedGitConfigScan(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGitCmd("add", ".")
	runGitCmd("-c", "commit.gpgsign=false", "commit", "-m", "feat: init")

	// Corrupt .git/config with a cyclic/broken include so DiscoverGitFilterNeutralizeEnv fails closed
	// on git diff-tree / git show; IngestCommit MUST return an error instead of skipping VerifyGitDiff!
	cfgPath := filepath.Join(repoDir, ".git", "config")
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(rawCfg, []byte("\n[include]\n\tpath = config\n")...), 0600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(t.TempDir(), "hook_failclosed.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())

	if _, err := IngestCommit(context.Background(), mgr, repoDir, lenses.DefaultConfig()); err == nil {
		t.Fatalf("SECURITY FAILURE: IngestCommit succeeded fail-open when git config filter scan failed!")
	}
}

func TestAllGate2LensesPassed_FailClosed(t *testing.T) {
	fullPass := parseZeroFindingLenses("security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/demo)")
	if !allGate2LensesPassed(fullPass) {
		t.Fatalf("expected all 4 exact =0 Gate 2 lenses to pass, got %v", fullPass)
	}

	cases := []struct {
		name    string
		trailer string
	}{
		{"partial_missing_systems", "security-architect=0, drift-auditor=0, red-team=0"},
		{"nonzero_finding", "security-architect=0, systems-architect=0, drift-auditor=0, red-team=1"},
		{"compound_suffix", "security-architect=0, systems-architect=0, drift-auditor=0c/0h/1m/0l, red-team=0"},
		{"degraded_manual", "degraded-manual (security-architect=0, systems-architect=0, drift-auditor=0, red-team=0)"},
		{"conflicting_duplicate", "security-architect=0, systems-architect=0, drift-auditor=0, red-team=1\nred-team=0"},
		{"empty", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed := parseZeroFindingLenses(tc.trailer)
			if allGate2LensesPassed(parsed) {
				t.Fatalf("expected %s trailer to fail closed, parsed=%v", tc.name, parsed)
			}
		})
	}
}

func TestResolveSignedCommitWorkingObservations_HeadFileScoped(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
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
	_ = os.WriteFile(filepath.Join(dir, "clean_head.go"), []byte("package main\nfunc Handle() {}\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "re_edited.go"), []byte("package main\nfunc Edit() {}\n"), 0600)
	run("add", "clean_head.go", "re_edited.go")
	run("-c", "commit.gpgsign=false", "commit", "-m", "feat: commit clean_head and re_edited")
	// Attempt to hide untracked file via repo config; leave re_edited.go dirty too!
	_ = exec.Command("git", "-C", dir, "config", "status.showUntrackedFiles", "no").Run()
	_ = os.WriteFile(filepath.Join(dir, "re_edited.go"), []byte("package main\nfunc Edit() { println(1) }\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "unrelated_dirty.go"), []byte("package main\n"), 0600)

	dbPath := filepath.Join(t.TempDir(), "head_scoped.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()
	repoSHA := lenses.ComputeRepoRootSHA256(dir)

	seed := func(stage, entryPoint, content string) string {
		t.Helper()
		meta := map[string]string{
			"audit_stage":      stage,
			"repo_root_sha256": repoSHA,
			"diff_sha256":      "sha_" + entryPoint + "_" + stage + "_" + content[:4],
		}
		if entryPoint != "" {
			meta["entry_point"] = entryPoint
		}
		obs, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "default",
			Scope:      "bonjoski/demo",
			Category:   "observation",
			Content:    content,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "open",
			Metadata:   meta,
		})
		if err != nil {
			t.Fatal(err)
		}
		return obs.ID
	}

	idStaged := seed(lenses.AuditStagePreCommitStaged, "unrelated_dirty.go:1", "[HIGH] staged obs")
	idCleanEP := seed(lenses.AuditStagePreCommitWorking, "clean_head.go:Handle (lines 10, 12)", "[HIGH] clean ep obs")
	idCleanEdge := seed(lenses.AuditStagePreCommitWorking, "", "[HIGH] edge obs referencing clean_head.go")
	idDirtyHead := seed(lenses.AuditStagePreCommitWorking, "re_edited.go:42", "[HIGH] dirty head file obs")
	idMultiPartial := seed(lenses.AuditStagePreCommitWorking, "clean_head.go:10 & unrelated_dirty.go:5", "[HIGH] multi partial obs")
	idMixedEdge := seed(lenses.AuditStagePreCommitWorking, "clean_head.go:10", "[HIGH] mixed edge obs")
	idTraversal := seed(lenses.AuditStagePreCommitWorking, "../escape.go:1", "[HIGH] traversal obs")
	idNoRef := seed(lenses.AuditStagePreCommitWorking, "", "[HIGH] no ref obs")

	// Wait briefly to ensure Remember() graph extraction finishes or store explicit file: edges.
	_ = store.StoreEdges(ctx, nil)
	// Attach explicit file: graph edge to idCleanEdge (clean) and idMixedEdge (dirty sibling).
	// Use sqlite StoreEdges directly with graph.Edge via a local helper.
	if err := storeTestFileEdge(ctx, store, idCleanEdge, "file:clean_head.go"); err != nil {
		t.Fatal(err)
	}
	if err := storeTestFileEdge(ctx, store, idMixedEdge, "file:unrelated_dirty.go"); err != nil {
		t.Fatal(err)
	}

	resolved := resolveSignedCommitWorkingObservations(ctx, mgr, dir, "bonjoski/demo", map[string]bool{"security-architect": true})
	if resolved != 3 {
		t.Errorf("expected 3 resolved (idStaged + idCleanEP + idCleanEdge), got %d", resolved)
	}

	for _, tc := range []struct {
		name string
		id   string
		want string
	}{
		{"idStaged", idStaged, "resolved"},
		{"idCleanEP", idCleanEP, "resolved"},
		{"idCleanEdge", idCleanEdge, "resolved"},
		{"idDirtyHead", idDirtyHead, "open"},
		{"idMultiPartial", idMultiPartial, "open"},
		{"idMixedEdge", idMixedEdge, "open"},
		{"idTraversal", idTraversal, "open"},
		{"idNoRef", idNoRef, "open"},
	} {
		if n, _ := store.GetByID(ctx, tc.id); n == nil || n.Status != tc.want {
			t.Errorf("%s (%s): got status=%v, want %s", tc.name, tc.id, func() string {
				if n == nil {
					return "<nil>"
				}
				return n.Status
			}(), tc.want)
		}
	}
}

func TestExtractEntryPointRefs_And_ParsePorcelainZPaths(t *testing.T) {
	refs, ok := extractEntryPointRefs("pkg/a.go:(*Srv).Run (lines 1, 2) & pkg/b.go#L12-L20, pkg\\c.go:42")
	if !ok || len(refs) != 3 || refs[0] != "pkg/a.go" || refs[1] != "pkg/b.go" || refs[2] != "pkg/c.go" {
		t.Fatalf("unexpected extractEntryPointRefs result: refs=%v ok=%v", refs, ok)
	}
	if _, ok := extractEntryPointRefs("../secret.go:1"); ok {
		t.Fatalf("expected path traversal entry_point rejected")
	}
	for _, bypass := range []string{
		"clean_head.go (see unrelated_dirty.go:42)",
		"clean_head.go:Handle (calls unrelated_dirty.go:Leak)",
		"clean_head.go:Handle+unrelated_dirty.go:Bar",
		"clean_head.go:10 and unrelated_dirty.go:5",
		"clean_head.go:",
		"clean_head.go#badfrag",
	} {
		if got, ok := extractEntryPointRefs(bypass); ok {
			t.Errorf("expected bypass entry_point %q rejected fail-closed, got %v", bypass, got)
		}
	}

	dirty, dirs := parsePorcelainZPaths("R  new name.go\x00old name.go\x00?? untrack dir/\x00 M edited.go\x00")
	if !dirty["new name.go"] || !dirty["old name.go"] || !dirty["edited.go"] {
		t.Fatalf("expected rename and modified files marked dirty, got %v", dirty)
	}
	if len(dirs) != 1 || dirs[0] != "untrack dir/" {
		t.Fatalf("expected untracked dir prefix tracked, got %v", dirs)
	}
}

func TestIngestCommit_UnsignedTrailerKeepsDevilsAdvocateQueuedAndSetsScope(t *testing.T) {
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
	_ = os.WriteFile(filepath.Join(repoDir, ".coppermind.yaml"), []byte("scope: bonjoski/demo\n"), 0600)
	_ = os.WriteFile(filepath.Join(repoDir, "design.md"), []byte("# design decision proposal\n"), 0600)
	runGitCmd("add", ".")
	runGitCmd("-c", "commit.gpgsign=false", "commit", "-m", "feat: design decision\n\nCoppermind-Lenses: security-architect=0, systems-architect=0, drift-auditor=0, red-team=0 (scope=bonjoski/demo)")

	dbPath := filepath.Join(t.TempDir(), "hook_da.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()

	if _, err := IngestCommit(ctx, mgr, repoDir, lenses.DefaultConfig()); err != nil {
		t.Fatalf("IngestCommit: %v", err)
	}
	tkts, err := store.ListPendingTickets(ctx, "devils-advocate", "pending", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(tkts) != 1 {
		t.Fatalf("expected unsigned commit to still queue devils-advocate ticket, got %d", len(tkts))
	}
	if tkts[0].Scope != "bonjoski/demo" {
		t.Fatalf("expected enqueued ticket scope bonjoski/demo, got %q", tkts[0].Scope)
	}
}

func storeTestFileEdge(ctx context.Context, store *sqlite.SQLiteStore, sourceID, targetEntity string) error {
	return store.StoreEdges(ctx, []graph.Edge{
		{
			ID:           "edge_" + sourceID + "_" + targetEntity,
			SourceID:     sourceID,
			TargetEntity: targetEntity,
			Relation:     graph.RelTouchesFile,
		},
	})
}
