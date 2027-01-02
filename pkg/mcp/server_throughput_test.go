package mcp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestGetManagerForProjectReusesWarmDefaultProject(t *testing.T) {
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "default_github.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	warmMgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = warmMgr.Close() }()
	srv := NewServer(warmMgr, &bytes.Buffer{})
	srv.projectMgr = project.NewManager(filepath.Join(baseDir, "projects"))
	srv.SetDefaultProject("github")
	srv.SetProjectStoreOpener(func(dbPath string) (brain.MemoryStore, error) {
		return sqlite.NewSQLiteStore(dbPath)
	})

	// Exact matching defaultProject and empty project reuse the warm manager pointer;
	// case-mismatched names do NOT alias on case-sensitive filesystems.
	for _, reqProj := range []string{"", "github", "  github  "} {
		got, cleanup, err := srv.getManagerForProject(reqProj)
		if err != nil {
			t.Fatalf("getManagerForProject(%q) failed: %v", reqProj, err)
		}
		if got != warmMgr {
			cleanup()
			t.Fatalf("getManagerForProject(%q) opened a new manager instead of reusing warm defaultProject manager", reqProj)
		}
		cleanup()
	}

	// Distinct projects (including explicit "default" when defaultProject="github") must open isolated managers.
	for _, otherProj := range []string{"personal", "default", "GitHub"} {
		otherMgr, cleanup, err := srv.getManagerForProject(otherProj)
		if err != nil {
			t.Fatalf("getManagerForProject(%q) failed: %v", otherProj, err)
		}
		if otherMgr == warmMgr {
			cleanup()
			t.Fatalf("expected distinct project %q to open isolated manager, not reuse 'github' manager", otherProj)
		}
		cleanup()
	}
}

func TestCallLensSubmitRespectsExplicitDefaultProjectWhenServerDefaultsToGitHub(t *testing.T) {
	baseDir := t.TempDir()
	ghStore, err := sqlite.NewSQLiteStore(filepath.Join(baseDir, "github.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore(github): %v", err)
	}
	defer ghStore.Close()

	ghMgr := brain.NewManager(ghStore, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = ghMgr.Close() }()
	srv := NewServer(ghMgr, &bytes.Buffer{})
	srv.projectMgr = project.NewManager(filepath.Join(baseDir, "projects"))
	srv.SetDefaultProject("github")
	srv.SetProjectStoreOpener(func(dbPath string) (brain.MemoryStore, error) {
		return sqlite.NewSQLiteStore(dbPath)
	})

	ctx := context.Background()
	bundle, err := srv.prepareLensBundle(ctx, lensPrepareInput{
		Lens:    "drift-auditor",
		Project: "default",
		Content: "func example() {}",
		Force:   true,
	}, nil)
	if err != nil {
		t.Fatalf("prepareLensBundle(project=default) failed: %v", err)
	}

	// Submit WITHOUT repeating project: must route to "default" vault, NOT contaminate "github" vault.
	submitArgs := `{"eval_token":"` + bundle.EvalToken + `","findings_json":{"findings":[{"severity":"low","category":"hygiene","entry_point":"a.go:example","summary":"isolated default finding","evidence":"line 1","poc":"static check"}],"checked_surfaces":["a.go:example verified"]}}`
	if _, err := srv.callLensSubmit(ctx, []byte(submitArgs), nil); err != nil {
		t.Fatalf("callLensSubmit failed: %v", err)
	}

	ghObs, err := ghMgr.ListObservations(ctx, "", "", "open", "", 10)
	if err != nil {
		t.Fatalf("ghMgr.ListObservations: %v", err)
	}
	if len(ghObs) != 0 {
		t.Fatalf("cross-vault leak: expected 0 observations in github vault, got %d", len(ghObs))
	}

	defMgr, cleanup, err := srv.getManagerForProject("default")
	if err != nil {
		t.Fatalf("getManagerForProject(default): %v", err)
	}
	defer cleanup()
	defObs, err := defMgr.ListObservations(ctx, "", "", "open", "", 10)
	if err != nil {
		t.Fatalf("defMgr.ListObservations: %v", err)
	}
	if len(defObs) != 1 {
		t.Fatalf("expected 1 observation in isolated default vault, got %d", len(defObs))
	}
}

func TestPresetGate2AndDeltaRoundCircuitBreaker(t *testing.T) {
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "mcp_gate2.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = mgr.Close() }()
	srv := NewServer(mgr, &bytes.Buffer{})
	srv.SetDefaultProject("github")

	// Create a clean temporary git repo with one dirty Go file.
	repoDir := filepath.Join(baseDir, "repo")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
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
	runGit("init")
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	runGit("add", "main.go")
	runGit("commit", "--no-gpg-sign", "-m", "init")
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nimport \"os/exec\"\nfunc main() { _ = exec.Command(\"id\").Run() }\n"), 0644); err != nil {
		t.Fatalf("update main.go: %v", err)
	}

	ctx := context.Background()

	// Fail-closed mutual exclusivity and unknown preset checks.
	for _, bad := range []lensPrepareInput{
		{Preset: "gate2", Lens: "red-team", RepoPath: repoDir},
		{Preset: "gate2", Lenses: []string{"red-team", "drift-auditor"}, RepoPath: repoDir},
		{Preset: "gate2", FromInbox: true},
		{Preset: "unknown-preset", RepoPath: repoDir},
	} {
		if _, err := srv.prepareLensBundle(ctx, bad, nil); err == nil {
			t.Fatalf("expected error for invalid preset input %+v", bad)
		}
	}

	// Round 1 -> Round 2 -> Round 3 monotonic circuit breaker progression via since_eval_token.
	b1, err := srv.prepareLensBundle(ctx, lensPrepareInput{
		Preset:   "gate2",
		RepoPath: repoDir,
		DiffMode: "working",
		Scope:    "bonjoski/coppermind",
		Force:    true,
	}, nil)
	if err != nil {
		t.Fatalf("Round 1 prepare failed: %v", err)
	}
	if len(b1.Lenses) != 4 || b1.RoundNumber != 1 || b1.CircuitBreakerTriggered {
		t.Fatalf("Round 1 unexpected bundle: lenses=%v rnd=%d cb=%v", b1.Lenses, b1.RoundNumber, b1.CircuitBreakerTriggered)
	}

	b2, err := srv.prepareLensBundle(ctx, lensPrepareInput{
		Preset:         "gate2",
		RepoPath:       repoDir,
		DiffMode:       "working",
		Scope:          "bonjoski/coppermind",
		SinceEvalToken: b1.EvalToken,
		Force:          true,
	}, nil)
	if err != nil {
		t.Fatalf("Round 2 prepare failed: %v", err)
	}
	if b2.RoundNumber != 2 || b2.CircuitBreakerTriggered {
		t.Fatalf("Round 2 unexpected: rnd=%d cb=%v", b2.RoundNumber, b2.CircuitBreakerTriggered)
	}

	b3, err := srv.prepareLensBundle(ctx, lensPrepareInput{
		Preset:         "gate2",
		RepoPath:       repoDir,
		DiffMode:       "working",
		Scope:          "bonjoski/coppermind",
		SinceEvalToken: b2.EvalToken,
		Force:          true,
	}, nil)
	if err != nil {
		t.Fatalf("Round 3 prepare failed: %v", err)
	}
	if b3.RoundNumber != 3 || !b3.CircuitBreakerTriggered || !strings.Contains(b3.UserPrompt, `<circuit_breaker round="3">`) {
		t.Fatalf("Round 3 expected circuit breaker active, got rnd=%d cb=%v warnings=%v", b3.RoundNumber, b3.CircuitBreakerTriggered, b3.Warnings)
	}
}

func TestGetManagerForProjectNilOpenerReturnsError(t *testing.T) {
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "default.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = mgr.Close() }()
	srv := NewServer(mgr, &bytes.Buffer{})
	srv.projectMgr = project.NewManager(filepath.Join(baseDir, "projects"))
	srv.SetDefaultProject("github")

	if _, cleanup, err := srv.getManagerForProject("personal"); err == nil {
		cleanup()
		t.Fatal("expected non-nil error when switching project vault with nil projectStoreOpener")
	} else if !errors.Is(err, ErrProjectStoreOpenerNotConfigured) {
		t.Fatalf("expected ErrProjectStoreOpenerNotConfigured, got: %v", err)
	}
}

func TestGetManagerForProjectNilOpenerNotRetryable(t *testing.T) {
	err := ErrProjectStoreOpenerNotConfigured
	res := classifyCoppermindError("coppermind_recall", err)
	if res == nil || !res.IsError {
		t.Fatalf("expected error ToolCallResult, got %+v", res)
	}
	sc, ok := res.StructuredContent.(FixForwardError)
	if !ok {
		t.Fatalf("expected StructuredContent FixForwardError, got %T", res.StructuredContent)
	}
	if sc.Retryable {
		t.Fatalf("expected non-retryable StructuredContent, got %+v", sc)
	}
	if sc.Code != "COPPERMIND_STORE_OPENER_MISSING" {
		t.Fatalf("expected COPPERMIND_STORE_OPENER_MISSING code, got %+v", sc)
	}
}

func TestGetManagerForProjectNilStoreFromOpenerReturnsError(t *testing.T) {
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "default.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = mgr.Close() }()
	srv := NewServer(mgr, &bytes.Buffer{})
	srv.projectMgr = project.NewManager(filepath.Join(baseDir, "projects"))
	srv.SetDefaultProject("github")
	srv.SetProjectStoreOpener(func(string) (brain.MemoryStore, error) {
		return nil, nil
	})

	if _, cleanup, err := srv.getManagerForProject("personal"); err == nil {
		cleanup()
		t.Fatal("expected non-nil error when opener returns nil store")
	} else if !strings.Contains(err.Error(), "nil store") {
		t.Fatalf("unexpected error message: %v", err)
	}
}
