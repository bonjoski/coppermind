package coverage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestParseGoCoverProfile_SetCountAtomicAndMerging(t *testing.T) {
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module github.com/bonjoski/sample\n\ngo 1.25.0\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	for _, mode := range []string{"set", "count", "atomic"} {
		profile := "mode: " + mode + "\n" +
			"github.com/bonjoski/sample/pkg/a.go:10.1,12.2 2 0\n" +
			"github.com/bonjoski/sample/pkg/a.go:11.1,11.20 1 3\n" +
			"github.com/bonjoski/sample/pkg/a.go:20.1,21.2 1 1\n" +
			"github.com/other/dep/ignore.go:1.1,2.2 1 1\n"

		parsed, err := ParseProfileReader(strings.NewReader(profile), ParseOptions{
			Format:   FormatAuto,
			RepoRoot: repoDir,
		})
		if err != nil {
			t.Fatalf("mode=%s parse failed: %v", mode, err)
		}
		if parsed.Format != FormatGo {
			t.Fatalf("expected FormatGo, got %s", parsed.Format)
		}
		if len(parsed.Files) != 1 || parsed.Files[0].RelPath != "pkg/a.go" {
			t.Fatalf("unexpected files: %+v", parsed.Files)
		}
		// Instrumented lines: 10(0), 11(max(0,3)=3), 12(0), 20(1), 21(1) => 3/5 hit = 60%
		if parsed.TotalLinesTotal != 5 || parsed.TotalLinesHit != 3 || parsed.TotalLinePct != 60.0 {
			t.Fatalf("mode=%s expected 3/5 (60.0%%), got %d/%d (%.2f%%)",
				mode, parsed.TotalLinesHit, parsed.TotalLinesTotal, parsed.TotalLinePct)
		}
		if got := parsed.Files[0].UncoveredLines; len(got) != 2 || got[0] != 10 || got[1] != 12 {
			t.Fatalf("mode=%s expected uncovered [10,12], got %v", mode, got)
		}
	}
}

func TestParseLCOVProfile_AndAbsCanonicalization(t *testing.T) {
	repoDir := t.TempDir()
	absSrc := filepath.Join(repoDir, "src", "app.ts")
	lcov := strings.Join([]string{
		"TN:unit",
		"SF:" + absSrc,
		"DA:1,1",
		"DA:2,0",
		"DA:3,2,deadbeef",
		"LF:3",
		"LH:2",
		"end_of_record",
		"SF:./src/app.ts",
		"DA:2,5",
		"end_of_record",
		"SF:src/summary_only.py",
		"LF:4",
		"LH:3",
		"end_of_record",
	}, "\n")

	parsed, err := ParseProfileReader(strings.NewReader(lcov), ParseOptions{
		Format:   FormatAuto,
		RepoRoot: repoDir,
	})
	if err != nil {
		t.Fatalf("ParseProfileReader LCOV: %v", err)
	}
	if parsed.Format != FormatLCOV {
		t.Fatalf("expected FormatLCOV, got %s", parsed.Format)
	}
	// src/app.ts merged max-hit => lines 1,2,3 all hit (3/3), src/summary_only.py => 3/4 => total 6/7 = 85.71%
	if parsed.TotalLinesHit != 6 || parsed.TotalLinesTotal != 7 || parsed.TotalLinePct != 85.71 {
		t.Fatalf("expected 6/7 (85.71%%), got %d/%d (%.2f%%)", parsed.TotalLinesHit, parsed.TotalLinesTotal, parsed.TotalLinePct)
	}
}

func TestParseProfile_AdversarialSecurityRejections(t *testing.T) {
	repoDir := t.TempDir()

	// 1. Traversal / absolute / NUL / escaping SF: and Go paths rejected fail-closed.
	badProfiles := []struct {
		name    string
		content string
		wantErr error
	}{
		{"lcov_traversal", "SF:../../etc/passwd\nDA:1,1\nend_of_record\n", ErrUnsafePath},
		{"lcov_backslash_traversal", "SF:..\\..\\etc\\passwd\nDA:1,1\nend_of_record\n", ErrUnsafePath},
		{"lcov_nested_traversal", "SF:src/../../etc/passwd\nDA:1,1\nend_of_record\n", ErrUnsafePath},
		{"lcov_abs_escape", "SF:/etc/passwd\nDA:1,1\nend_of_record\n", ErrUnsafePath},
		{"lcov_nul", "SF:src/a\x00b.ts\nDA:1,1\nend_of_record\n", ErrUnsafePath},
		{"go_abs_path", "mode: set\n/etc/passwd:1.1,2.2 1 1\n", ErrUnsafePath},
		{"go_traversal", "mode: set\ngithub.com/bonjoski/app/../../etc/passwd:1.1,2.2 1 1\n", ErrUnsafePath},
		{"go_huge_line_oom", "mode: set\npkg/a.go:1.1,999999999.1 1 1\n", ErrMalformedProfile},
		{"empty_profile", "   \n\n", ErrUnsupportedFormat},
	}
	for _, tc := range badProfiles {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseProfileReader(strings.NewReader(tc.content), ParseOptions{
				Format:     FormatAuto,
				RepoRoot:   repoDir,
				ModulePath: "github.com/bonjoski/app",
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: expected %v, got %v", tc.name, tc.wantErr, err)
			}
		})
	}

	// 2. Oversized >16 MiB profile rejected fail-closed.
	over := bytes.Repeat([]byte("a"), int(MaxProfileBytes)+1)
	if _, err := ParseProfileReader(bytes.NewReader(over), ParseOptions{Format: FormatAuto}); !errors.Is(err, ErrProfileTooLarge) {
		t.Fatalf("expected ErrProfileTooLarge, got %v", err)
	}

	// 3. >200,000 records rejected fail-closed (test via MaxRecords cap and real >200k).
	var sb strings.Builder
	sb.WriteString("SF:src/big.ts\n")
	for i := 1; i <= MaxProfileRecords+5; i++ {
		sb.WriteString("DA:1,1\n")
	}
	sb.WriteString("end_of_record\n")
	if _, err := ParseProfileReader(strings.NewReader(sb.String()), ParseOptions{Format: FormatLCOV, RepoRoot: repoDir}); !errors.Is(err, ErrTooManyRecords) {
		t.Fatalf("expected ErrTooManyRecords, got %v", err)
	}

	// 4. Symlinked profile file rejected fail-closed.
	realFile := filepath.Join(t.TempDir(), "real.out")
	if err := os.WriteFile(realFile, []byte("mode: set\npkg/a.go:1.1,2.2 1 1\n"), 0o600); err != nil {
		t.Fatalf("write realFile: %v", err)
	}
	symProfile := filepath.Join(repoDir, "cover.out")
	if err := os.Symlink(realFile, symProfile); err != nil {
		t.Fatalf("symlink profile: %v", err)
	}
	if _, err := ParseProfileFile(symProfile, ParseOptions{RepoRoot: repoDir}); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused on symlinked profile, got %v", err)
	}

	// 5. Symlink escape inside repoRoot referenced by LCOV SF: rejected fail-closed.
	outsideDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(outsideDir, "secret.ts"), []byte("export const x = 1;\n"), 0o600)
	symSub := filepath.Join(repoDir, "linked_sub")
	if err := os.Symlink(outsideDir, symSub); err != nil {
		t.Fatalf("symlink subdir: %v", err)
	}
	lcovEscape := "SF:linked_sub/secret.ts\nDA:1,1\nend_of_record\n"
	if _, err := ParseProfileReader(strings.NewReader(lcovEscape), ParseOptions{Format: FormatLCOV, RepoRoot: repoDir}); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused on symlink component inside repoRoot, got %v", err)
	}

	// 6. Overlapping huge block CPU DoS rejected fail-closed (ErrTooManyRecords).
	overlapDoS := "mode: set\n" + strings.Repeat("pkg/a.go:1.1,500000.1 1 0\n", 5)
	if _, err := ParseProfileReader(strings.NewReader(overlapDoS), ParseOptions{Format: FormatGo, RepoRoot: repoDir}); !errors.Is(err, ErrTooManyRecords) {
		t.Fatalf("expected ErrTooManyRecords on overlapping block DoS, got %v", err)
	}

	// 7. LCOV fallback LF overflow rejected fail-closed.
	lcovOverflow := "SF:src/a.ts\nLF:999999999999999999\nLH:1\nend_of_record\n"
	if _, err := ParseProfileReader(strings.NewReader(lcovOverflow), ParseOptions{Format: FormatLCOV, RepoRoot: repoDir}); !errors.Is(err, ErrMalformedProfile) {
		t.Fatalf("expected ErrMalformedProfile on LCOV LF overflow, got %v", err)
	}

	// 8. Single-segment main.go is not dropped when ModulePath is set, and control chars are rejected.
	singleSeg, err := ParseProfileReader(strings.NewReader("mode: set\nmain.go:1.1,2.2 1 1\n"), ParseOptions{
		Format:     FormatGo,
		RepoRoot:   repoDir,
		ModulePath: "github.com/bonjoski/app",
	})
	if err != nil || len(singleSeg.Files) != 1 || singleSeg.Files[0].RelPath != "main.go" {
		t.Fatalf("expected main.go preserved, got files=%+v err=%v", singleSeg, err)
	}
	if _, err := ParseProfileReader(strings.NewReader("SF:src/a\x1bb.ts\nDA:1,1\nend_of_record\n"), ParseOptions{Format: FormatLCOV, RepoRoot: repoDir}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on ESC control byte, got %v", err)
	}

	// 9. Flag/range injection in base_ref rejected fail-closed.
	for _, badRef := range []string{"--output=/tmp/pwn", "HEAD..main", "HEAD@{1}", "main;id", ""} {
		if err := ValidateBaseRef(badRef); !errors.Is(err, ErrInvalidBaseRef) {
			t.Fatalf("expected ErrInvalidBaseRef for %q, got %v", badRef, err)
		}
	}
}

func TestParseUnifiedDiffAddedLines_PlusPlusCollisionAndNoCrossWorktreeMixing(t *testing.T) {
	// Adding a literal "++ /dev/null" line inside a hunk must NOT reset curFile/inHunk.
	diffText := strings.Join([]string{
		"diff --git a/pkg/a.go b/pkg/a.go",
		"--- a/pkg/a.go",
		"+++ b/pkg/a.go",
		"@@ -1,0 +10,3 @@",
		"+// header",
		"+++ /dev/null",
		"+return 42",
	}, "\n")
	added := ParseUnifiedDiffAddedLines(diffText)
	got := added["pkg/a.go"]
	if len(got) != 3 || got[0] != 10 || got[1] != 11 || got[2] != 12 {
		t.Fatalf("expected lines [10 11 12] despite +++ /dev/null content, got %v", got)
	}

	// Cross-worktree delta isolation in GetSummary.
	dbPath := filepath.Join(t.TempDir(), "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	_, _ = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope: "bonjoski/demo", RepoRootSHA256: "wt-a", CommitSHA: "c1", Format: "go",
		IsBaseline: true, TotalLinesHit: 90, TotalLinesTotal: 100, TotalLinePct: 90.0,
	}, storage.CoverageUpsertOptions{})
	_, _ = store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope: "bonjoski/demo", RepoRootSHA256: "wt-b", CommitSHA: "c2", Format: "go",
		IsBaseline: true, TotalLinesHit: 40, TotalLinesTotal: 100, TotalLinePct: 40.0,
	}, storage.CoverageUpsertOptions{})

	sum, err := GetSummary(ctx, store, SummaryOptions{
		Scope:     "bonjoski/demo",
		ScopeMode: scope.ModeSubtree,
	})
	if err != nil {
		t.Fatalf("GetSummary: %v", err)
	}
	for _, snap := range sum.Recent {
		if snap.DeltaVsPrevPct != nil || snap.DeltaVsBasePct != nil {
			t.Fatalf("expected nil cross-worktree deltas for %s, got prev=%v base=%v",
				snap.RepoRootSHA256, snap.DeltaVsPrevPct, snap.DeltaVsBasePct)
		}
	}
}

func TestIngestFile_GitDiffLineCoverage_AndDocOnlyNull(t *testing.T) {
	repoDir := initTempGitRepo(t)
	dbPath := filepath.Join(t.TempDir(), "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	// Commit 1: baseline code file (lines 1-6).
	writeRepoFile(t, repoDir, "go.mod", "module github.com/bonjoski/demo\n\ngo 1.25.0\n")
	writeRepoFile(t, repoDir, "pkg/calc.go", "package pkg\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n")
	gitCommitAll(t, repoDir, "init")

	cov1Path := filepath.Join(t.TempDir(), "cover1.out")
	if err := os.WriteFile(cov1Path, []byte("mode: set\ngithub.com/bonjoski/demo/pkg/calc.go:3.24,5.2 1 1\n"), 0o600); err != nil {
		t.Fatalf("write cov1: %v", err)
	}

	ctx := context.Background()
	res1, err := IngestFile(ctx, store, cov1Path, IngestOptions{
		Scope:      "bonjoski/demo",
		RepoRoot:   repoDir,
		IsBaseline: true,
	})
	if err != nil {
		t.Fatalf("IngestFile baseline: %v", err)
	}
	if !res1.HasExplicitBaseline || res1.Snapshot.DeltaVsPrevPct != nil || res1.Snapshot.DeltaVsBasePct != nil {
		t.Fatalf("unexpected baseline deltas: %+v", res1)
	}

	// Commit 2: add Sub (lines 7-12) where line 8..10 are executable, line 8 is covered and line 11..12 are uncovered.
	writeRepoFile(t, repoDir, "pkg/calc.go", strings.Join([]string{
		"package pkg",
		"",
		"func Add(a, b int) int {",
		"\treturn a + b",
		"}",
		"",
		"// comment added",
		"func Sub(a, b int) int {",
		"\tif a < b {",
		"\t\treturn 0",
		"\t}",
		"\treturn a - b",
		"}",
	}, "\n")+"\n")
	gitCommitAll(t, repoDir, "add sub")

	// Profile instruments lines 3..5 (hit), 8..10 (uncovered=0), 12 (hit=1); line 7 is a comment (not instrumented).
	cov2Path := filepath.Join(t.TempDir(), "cover2.out")
	cov2 := strings.Join([]string{
		"mode: set",
		"github.com/bonjoski/demo/pkg/calc.go:3.24,5.2 1 1",
		"github.com/bonjoski/demo/pkg/calc.go:8.24,10.10 2 0",
		"github.com/bonjoski/demo/pkg/calc.go:12.2,12.14 1 1",
	}, "\n") + "\n"
	if err := os.WriteFile(cov2Path, []byte(cov2), 0o600); err != nil {
		t.Fatalf("write cov2: %v", err)
	}

	res2, err := IngestFile(ctx, store, cov2Path, IngestOptions{
		Scope:    "bonjoski/demo",
		RepoRoot: repoDir,
		BaseRef:  "HEAD~1",
	})
	if err != nil {
		t.Fatalf("IngestFile commit 2: %v", err)
	}
	// Total instrumented lines in cov2: 3,4,5 (hit), 8,9,10 (miss), 12 (hit) = 4/7 = 57.14%
	// Baseline was 3/3 = 100.0% -> DeltaVsBasePct = -42.86
	if res2.Snapshot.TotalLinesHit != 4 || res2.Snapshot.TotalLinesTotal != 7 || res2.Snapshot.TotalLinePct != 57.14 {
		t.Fatalf("expected 4/7 (57.14%%), got %d/%d (%.2f%%)",
			res2.Snapshot.TotalLinesHit, res2.Snapshot.TotalLinesTotal, res2.Snapshot.TotalLinePct)
	}
	if res2.Snapshot.DeltaVsBasePct == nil || *res2.Snapshot.DeltaVsBasePct != -42.86 {
		t.Fatalf("expected DeltaVsBasePct=-42.86, got %v", res2.Snapshot.DeltaVsBasePct)
	}
	// Added lines in HEAD~1..HEAD are 7..13. Line 7 (comment) & 11 & 13 are not in LineHits;
	// instrumented added lines are 8,9,10 (miss) and 12 (hit) => 1/4 = 25.0%.
	if res2.Snapshot.DiffLinesTotal != 4 || res2.Snapshot.DiffLinesCovered != 1 || res2.Snapshot.DiffLinePct == nil || *res2.Snapshot.DiffLinePct != 25.0 {
		t.Fatalf("expected diff 1/4 (25.0%%), got %d/%d (%v)",
			res2.Snapshot.DiffLinesCovered, res2.Snapshot.DiffLinesTotal, res2.Snapshot.DiffLinePct)
	}

	// Commit 3: doc-only change -> DiffLinePct MUST be nil (null), NOT 0%.
	writeRepoFile(t, repoDir, "README.md", "# Demo Docs\nUpdated docs only.\n")
	gitCommitAll(t, repoDir, "docs only")

	res3, err := IngestFile(ctx, store, cov2Path, IngestOptions{
		Scope:    "bonjoski/demo",
		RepoRoot: repoDir,
		BaseRef:  "HEAD~1",
	})
	if err != nil {
		t.Fatalf("IngestFile doc-only commit: %v", err)
	}
	if res3.Snapshot.DiffLinesTotal != 0 || res3.Snapshot.DiffLinesCovered != 0 || res3.Snapshot.DiffLinePct != nil {
		t.Fatalf("doc-only diff must report DiffLinesTotal=0 and DiffLinePct=nil, got total=%d cov=%d pct=%v",
			res3.Snapshot.DiffLinesTotal, res3.Snapshot.DiffLinesCovered, res3.Snapshot.DiffLinePct)
	}

	// Immutable baseline check via service layer.
	_, err = IngestFile(ctx, store, cov2Path, IngestOptions{
		Scope:      "bonjoski/demo",
		RepoRoot:   repoDir,
		IsBaseline: true,
	})
	if !errors.Is(err, storage.ErrBaselineImmutable) {
		t.Fatalf("expected ErrBaselineImmutable, got %v", err)
	}
}

func isUnsafeFuzzedRelPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\x00') || strings.ContainsRune(p, '\\') {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func FuzzParseProfileReader(f *testing.F) {
	f.Add([]byte("mode: set\npkg/a.go:1.1,2.2 1 1\n"))
	f.Add([]byte("SF:src/a.ts\nDA:1,1\nend_of_record\n"))
	f.Add([]byte("SF:../../etc/passwd\nDA:1,1\nend_of_record\n"))
	f.Add([]byte("mode: count\n/etc/passwd:1.1,99999999.1 1 1\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseProfileReader(bytes.NewReader(data), ParseOptions{
			Format:     FormatAuto,
			ModulePath: "github.com/bonjoski/fuzz",
		})
		if err != nil || parsed == nil {
			return
		}
		for _, fc := range parsed.Files {
			if isUnsafeFuzzedRelPath(fc.RelPath) {
				t.Fatalf("unsafe rel_path accepted: %q", fc.RelPath)
			}
		}
	})
}

func FuzzParseUnifiedDiffAddedLines(f *testing.F) {
	f.Add("diff --git a/a.go b/a.go\n+++ b/a.go\n@@ -1,0 +1,2 @@\n+line1\n+line2\n")
	f.Add("diff --git a/x b/x\n+++ b/../../etc/passwd\n@@ -0,0 +1 @@\n+pwn\n")
	f.Fuzz(func(t *testing.T, diffText string) {
		res := ParseUnifiedDiffAddedLines(diffText)
		for p := range res {
			if isUnsafeFuzzedRelPath(p) {
				t.Fatalf("unsafe diff path accepted: %q", p)
			}
		}
	})
}

func initTempGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init")
	runGit(t, dir, "config", "user.name", "Coppermind Test")
	runGit(t, dir, "config", "user.email", "test@example.com")
	return dir
}

func writeRepoFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func gitCommitAll(t *testing.T, dir, msg string) {
	t.Helper()
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "--no-gpg-sign", "-m", msg)
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}
