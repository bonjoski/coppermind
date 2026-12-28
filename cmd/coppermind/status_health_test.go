package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestCLI_StatusTestHealth_ZeroBaselineReadOnlyAndIsolation(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	env := map[string]string{
		"HOME":                home,
		"COPPERMIND_DATA_DIR": home,
		"NO_COLOR":            "1",
	}

	// 1. Uninitialized HOME: status --test-health --json creates 0 DB files and reports unavailable cleanly.
	uninitRes := runCLI(t, bin, t.TempDir(), env, "", "status", "--test-health", "--json")
	if uninitRes.exitCode != 0 || uninitRes.stderr != "" {
		t.Fatalf("uninit status --test-health --json failed: exit=%d stderr=%q stdout=%q", uninitRes.exitCode, uninitRes.stderr, uninitRes.stdout)
	}
	var uninitPayload struct {
		DBPath     string                        `json:"db_path"`
		TestHealth *coverage.TestHealthScorecard `json:"test_health"`
	}
	if err := json.Unmarshal([]byte(uninitRes.stdout), &uninitPayload); err != nil {
		t.Fatalf("unmarshal uninit status: %v\nout=%s", err, uninitRes.stdout)
	}
	if _, statErr := os.Stat(uninitPayload.DBPath); !os.IsNotExist(statErr) {
		t.Fatalf("read-only status --test-health created DB file %q", uninitPayload.DBPath)
	}
	if uninitPayload.TestHealth == nil ||
		uninitPayload.TestHealth.OverallCoverageDeltaStatus != coverage.MetricStatusUnavailable ||
		uninitPayload.TestHealth.ConversionRateStatus != coverage.MetricStatusUnavailable ||
		uninitPayload.TestHealth.RecurrenceRateStatus != coverage.MetricStatusUnavailable ||
		uninitPayload.TestHealth.DiffLineTrendStatus != coverage.MetricStatusUnavailable {
		t.Fatalf("expected unavailable scorecard on uninitialized vault, got %+v", uninitPayload.TestHealth)
	}

	// 2. Seed repo with baseline + second snapshot + resolved observations + sibling isolation.
	repoDir := filepath.Join(t.TempDir(), "demo-repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGitCLI(t, repoDir, "init")
	runGitCLI(t, repoDir, "config", "user.name", "Health CLI")
	runGitCLI(t, repoDir, "config", "user.email", "health@example.com")
	_ = os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module github.com/bonjoski/healthdemo\n\ngo 1.25.0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, ".coppermind.yaml"), []byte("scope: bonjoski/healthdemo\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "pkg", "a.go"), []byte("package pkg\n\nfunc A() int {\n\treturn 1\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "pkg", "a_test.go"), []byte("package pkg\nimport \"testing\"\nfunc TestA(t *testing.T) { _ = A() }\n"), 0o600)
	runGitCLI(t, repoDir, "add", "-A")
	runGitCLI(t, repoDir, "commit", "--no-gpg-sign", "-m", "baseline")

	cov1 := filepath.Join(t.TempDir(), "c1.out")
	_ = os.WriteFile(cov1, []byte("mode: set\ngithub.com/bonjoski/healthdemo/pkg/a.go:3.14,4.10 1 1\ngithub.com/bonjoski/healthdemo/pkg/a.go:6.1,7.2 1 0\n"), 0o600)
	ing1 := runCLI(t, bin, repoDir, env, "", "coverage", "ingest", "--project", "healthproj", "--profile", cov1, "--baseline", "--json")
	if ing1.exitCode != 0 {
		t.Fatalf("ingest baseline failed: exit=%d stderr=%s", ing1.exitCode, ing1.stderr)
	}

	_ = os.WriteFile(filepath.Join(repoDir, "pkg", "fuzz_test.go"), []byte("package pkg\nimport (\n\t\"errors\"\n\t\"testing\"\n)\nfunc FuzzA(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, b []byte) { t.Parallel(); _ = errors.Is(nil, nil) })\n}\n"), 0o600)
	runGitCLI(t, repoDir, "add", "-A")
	runGitCLI(t, repoDir, "commit", "--no-gpg-sign", "-m", "add fuzz")

	cov2 := filepath.Join(t.TempDir(), "c2.out")
	_ = os.WriteFile(cov2, []byte("mode: set\ngithub.com/bonjoski/healthdemo/pkg/a.go:3.14,5.2 1 1\n"), 0o600)
	ing2 := runCLI(t, bin, repoDir, env, "", "coverage", "ingest", "--project", "healthproj", "--profile", cov2, "--base-ref", "HEAD~1", "--json")
	if ing2.exitCode != 0 {
		t.Fatalf("ingest commit 2 failed: exit=%d stderr=%s", ing2.exitCode, ing2.stderr)
	}

	// Seed observations & proof directly into the project DB.
	dbPath := filepath.Join(home, "projects", "healthproj", "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()
	obs, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "s1",
		Scope:      "bonjoski/healthdemo",
		Category:   "observation",
		Content:    "[HIGH] security-architect: CWE-22 path traversal",
		Provenance: brain.ProvenanceLocalWorkspace,
		Derived:    true,
		SourceLens: "security-architect",
		Severity:   "high",
		Status:     "resolved",
		DedupHash:  "hd-1",
		Metadata:   map[string]string{"entry_point": "pkg/a.go:A", "diff_sha256": "d1"},
	})
	if err != nil {
		t.Fatalf("Remember demo obs: %v", err)
	}
	if _, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "s1",
		Scope:      "bonjoski/other-repo",
		Category:   "observation",
		Content:    "[CRITICAL] red-team: CWE-798 sibling secret",
		Provenance: brain.ProvenanceLocalWorkspace,
		Derived:    true,
		SourceLens: "red-team",
		Severity:   "critical",
		Status:     "resolved",
		DedupHash:  "sib-1",
		Metadata:   map[string]string{"entry_point": "pkg/sib.go:S", "diff_sha256": "ds1"},
	}); err != nil {
		t.Fatalf("Remember sibling obs: %v", err)
	}
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{
		ObservationID:  obs.ID,
		Scope:          "bonjoski/healthdemo",
		RepoRootSHA256: lenses.ComputeRepoRootSHA256(repoDir),
		TestRef:        "pkg/fuzz_test.go:FuzzA",
		Status:         lenses.TestProofStatusVerified,
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}}); err != nil {
		t.Fatalf("UpsertTestProofs: %v", err)
	}
	_ = mgr.Close()

	// Verify status --test-health --json works even on 0400 read-only DB.
	if err := os.Chmod(dbPath, 0o400); err != nil {
		t.Fatalf("chmod 0400: %v", err)
	}
	defer func() { _ = os.Chmod(dbPath, 0o600) }()

	stRes := runCLI(t, bin, repoDir, env, "", "status", "--project", "healthproj", "--test-health", "--json")
	if stRes.exitCode != 0 {
		t.Fatalf("status --test-health --json on 0400 DB failed: exit=%d stderr=%s stdout=%s", stRes.exitCode, stRes.stderr, stRes.stdout)
	}
	var stPayload struct {
		Scope      string                        `json:"scope"`
		TestHealth *coverage.TestHealthScorecard `json:"test_health"`
	}
	if err := json.Unmarshal([]byte(stRes.stdout), &stPayload); err != nil {
		t.Fatalf("unmarshal status --test-health: %v\nout=%s", err, stRes.stdout)
	}
	th := stPayload.TestHealth
	if th == nil || th.Scope != "bonjoski/healthdemo" ||
		th.ResolvedCritHighCount != 1 || th.VerifiedProofCount != 1 ||
		th.ConversionRatePct == nil || *th.ConversionRatePct != 100.0 ||
		!th.HasExplicitBaseline || th.OverallCoverageDeltaPct == nil || *th.OverallCoverageDeltaPct != 50.0 ||
		th.AdversarialTestMix.AdversarialAddedSinceBase == nil || *th.AdversarialTestMix.AdversarialAddedSinceBase != 1 {
		t.Fatalf("unexpected status --test-health scorecard: %+v", th)
	}

	// Text output smoke check.
	txtRes := runCLI(t, bin, repoDir, env, "", "status", "--project", "healthproj", "--test-health")
	if txtRes.exitCode != 0 ||
		!strings.Contains(txtRes.stdout, "Test-Maturity Scorecard") ||
		!strings.Contains(txtRes.stdout, "Finding-to-Test Conversion Rate") ||
		!strings.Contains(txtRes.stdout, "+50.00 pp") {
		t.Fatalf("unexpected text output: exit=%d out=%s err=%s", txtRes.exitCode, txtRes.stdout, txtRes.stderr)
	}

	// Cross-scope isolation: querying --scope bonjoski/other-repo from repoDir CWD must NOT leak repoDir test files or healthdemo baseline.
	sibRes := runCLI(t, bin, repoDir, env, "", "status", "--project", "healthproj", "--scope", "bonjoski/other-repo", "--test-health", "--json")
	if sibRes.exitCode != 0 {
		t.Fatalf("sibling status --test-health failed: exit=%d stderr=%s", sibRes.exitCode, sibRes.stderr)
	}
	var sibPayload struct {
		TestHealth *coverage.TestHealthScorecard `json:"test_health"`
	}
	if err := json.Unmarshal([]byte(sibRes.stdout), &sibPayload); err != nil {
		t.Fatalf("unmarshal sibling: %v", err)
	}
	sib := sibPayload.TestHealth
	if sib == nil || sib.Scope != "bonjoski/other-repo" ||
		sib.ResolvedCritHighCount != 1 || sib.MissingProofCount != 1 ||
		sib.HasExplicitBaseline || sib.OverallCoverageDeltaStatus != coverage.MetricStatusUnavailable ||
		sib.AdversarialTestMix.Status != coverage.MetricStatusUnavailable {
		t.Fatalf("sibling scope leaked baseline or CWD test files: %+v", sib)
	}

	// COPPERMIND_SCOPE env override from repoDir CWD must also NOT bind repoDir test files onto bonjoski/other-repo.
	envWithForeignScope := map[string]string{
		"HOME":                home,
		"COPPERMIND_DATA_DIR": home,
		"COPPERMIND_SCOPE":    "bonjoski/other-repo",
		"NO_COLOR":            "1",
	}
	envRes := runCLI(t, bin, repoDir, envWithForeignScope, "", "status", "--project", "healthproj", "--test-health", "--json")
	if envRes.exitCode != 0 {
		t.Fatalf("env COPPERMIND_SCOPE status --test-health failed: exit=%d stderr=%s", envRes.exitCode, envRes.stderr)
	}
	var envPayload struct {
		TestHealth *coverage.TestHealthScorecard `json:"test_health"`
	}
	if err := json.Unmarshal([]byte(envRes.stdout), &envPayload); err != nil {
		t.Fatalf("unmarshal env payload: %v", err)
	}
	if envPayload.TestHealth == nil || envPayload.TestHealth.Scope != "bonjoski/other-repo" ||
		envPayload.TestHealth.AdversarialTestMix.Status != coverage.MetricStatusUnavailable {
		t.Fatalf("COPPERMIND_SCOPE env leaked CWD test files: %+v", envPayload.TestHealth)
	}
}
