package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/coverage"
)

func TestCLI_CoverageIngestAndDiff(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	env := map[string]string{
		"HOME":                home,
		"COPPERMIND_DATA_DIR": home,
		"NO_COLOR":            "1",
	}

	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGitCLI(t, repoDir, "init")
	runGitCLI(t, repoDir, "config", "user.name", "CLI Test")
	runGitCLI(t, repoDir, "config", "user.email", "cli@example.com")
	_ = os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module github.com/bonjoski/clitest\n\ngo 1.25.0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "pkg", "a.go"), []byte("package pkg\n\nfunc F() int {\n\treturn 1\n}\n"), 0o600)
	runGitCLI(t, repoDir, "add", "-A")
	runGitCLI(t, repoDir, "commit", "--no-gpg-sign", "-m", "init")

	covPath := filepath.Join(t.TempDir(), "cover.out")
	_ = os.WriteFile(covPath, []byte("mode: set\ngithub.com/bonjoski/clitest/pkg/a.go:3.14,5.2 1 1\n"), 0o600)

	// 1. Ingest baseline.
	res1 := runCLI(t, bin, repoDir, env, "",
		"coverage", "ingest", "--profile", covPath, "--scope", "bonjoski/clitest", "--baseline", "--json")
	if res1.exitCode != 0 {
		t.Fatalf("coverage ingest baseline failed: exit=%d stderr=%q stdout=%q", res1.exitCode, res1.stderr, res1.stdout)
	}
	var ing1 coverage.IngestResult
	if err := json.Unmarshal([]byte(res1.stdout), &ing1); err != nil {
		t.Fatalf("unmarshal ingest1: %v\n%s", err, res1.stdout)
	}
	if !ing1.HasExplicitBaseline || ing1.Snapshot.TotalLinePct != 100.0 {
		t.Fatalf("unexpected ingest1: %+v", ing1)
	}

	// 2. Duplicate --baseline fails with ExitPolicyBlocked (10).
	dupRes := runCLI(t, bin, repoDir, env, "",
		"coverage", "ingest", "--profile", covPath, "--scope", "bonjoski/clitest", "--baseline", "--json")
	if dupRes.exitCode != ExitPolicyBlocked {
		t.Fatalf("expected ExitPolicyBlocked (%d) on duplicate baseline, got %d stderr=%q", ExitPolicyBlocked, dupRes.exitCode, dupRes.stderr)
	}

	// 3. --reset-baseline without --confirm fails with ExitUsage (2).
	noConfirm := runCLI(t, bin, repoDir, env, "",
		"coverage", "ingest", "--profile", covPath, "--scope", "bonjoski/clitest", "--baseline", "--reset-baseline", "--json")
	if noConfirm.exitCode != ExitUsage {
		t.Fatalf("expected ExitUsage (%d) without --confirm, got %d", ExitUsage, noConfirm.exitCode)
	}

	// 4. Doc-only commit produces diff_line_pct: null (not 0).
	_ = os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# Docs\n"), 0o600)
	runGitCLI(t, repoDir, "add", "-A")
	runGitCLI(t, repoDir, "commit", "--no-gpg-sign", "-m", "docs")

	res2 := runCLI(t, bin, repoDir, env, "",
		"coverage", "ingest", "--profile", covPath, "--scope", "bonjoski/clitest", "--base-ref", "HEAD~1", "--json")
	if res2.exitCode != 0 {
		t.Fatalf("coverage ingest doc-only failed: exit=%d stderr=%q", res2.exitCode, res2.stderr)
	}
	if !strings.Contains(res2.stdout, `"diff_line_pct": null`) {
		t.Fatalf("expected diff_line_pct: null in JSON output, got:\n%s", res2.stdout)
	}

	// 5. coverage diff --json returns summary.
	diffRes := runCLI(t, bin, repoDir, env, "",
		"coverage", "diff", "--scope", "bonjoski/clitest", "--json")
	if diffRes.exitCode != 0 {
		t.Fatalf("coverage diff failed: exit=%d stderr=%q", diffRes.exitCode, diffRes.stderr)
	}
	var sum coverage.CoverageSummary
	if err := json.Unmarshal([]byte(diffRes.stdout), &sum); err != nil {
		t.Fatalf("unmarshal coverage diff: %v\n%s", err, diffRes.stdout)
	}
	if sum.SnapshotsCount != 2 || sum.Latest == nil || sum.Latest.DiffLinePct != nil {
		t.Fatalf("unexpected coverage diff summary: %+v", sum)
	}

	// 6. Malicious LCOV traversal rejected with ExitPolicyBlocked (10).
	evilLCOV := filepath.Join(t.TempDir(), "evil.info")
	_ = os.WriteFile(evilLCOV, []byte("SF:../../etc/passwd\nDA:1,1\nend_of_record\n"), 0o600)
	evilRes := runCLI(t, bin, repoDir, env, "",
		"coverage", "ingest", "--profile", evilLCOV, "--scope", "bonjoski/clitest", "--json")
	if evilRes.exitCode != ExitPolicyBlocked {
		t.Fatalf("expected ExitPolicyBlocked (%d) on LCOV traversal, got %d stderr=%q", ExitPolicyBlocked, evilRes.exitCode, evilRes.stderr)
	}

	// 7. Symlinked profile rejected with ExitPolicyBlocked (10).
	symCov := filepath.Join(t.TempDir(), "sym_cover.out")
	if err := os.Symlink(covPath, symCov); err != nil {
		t.Fatalf("symlink cov: %v", err)
	}
	symRes := runCLI(t, bin, repoDir, env, "",
		"coverage", "ingest", "--profile", symCov, "--scope", "bonjoski/clitest", "--json")
	if symRes.exitCode != ExitPolicyBlocked {
		t.Fatalf("expected ExitPolicyBlocked (%d) on symlinked profile, got %d stderr=%q", ExitPolicyBlocked, symRes.exitCode, symRes.stderr)
	}
}

func runGitCLI(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}
