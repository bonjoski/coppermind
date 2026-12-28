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

func TestCLI_TestsGaps_JSONTextAndScopeIsolation(t *testing.T) {
	bin := getTestBinary(t)
	dataDir := t.TempDir()
	repoDir := t.TempDir()
	env := map[string]string{
		"HOME":                dataDir,
		"COPPERMIND_DATA_DIR": dataDir,
		"COPPERMIND_PROJECT":  "gapproj",
		"NO_COLOR":            "1",
	}

	dbDir := filepath.Join(dataDir, "projects", "gapproj")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	store, err := sqlite.NewSQLiteStore(filepath.Join(dbDir, "coppermind.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()

	seed := func(sc, ep, msg, dh string) {
		t.Helper()
		if _, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "s1",
			Scope:      sc,
			Category:   "observation",
			Content:    msg,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "resolved",
			DedupHash:  dh,
			Metadata:   map[string]string{"entry_point": ep},
		}); err != nil {
			t.Fatalf("Remember(%s): %v", dh, err)
		}
	}
	seed("bonjoski/demo", "pkg/fs/open.go:Open", "[HIGH] security-architect: CWE-22 path traversal via os.Open #1", "g1")
	seed("bonjoski/demo", "pkg/fs/open.go:Open", "[HIGH] security-architect: CWE-22 path traversal via os.Open #2", "g2")
	seed("bonjoski/other-repo", "pkg/sib/db.go:Query", "[HIGH] security-architect: CWE-89 SQL injection sibling #1", "s1")
	seed("bonjoski/other-repo", "pkg/sib/db.go:Query", "[HIGH] security-architect: CWE-89 SQL injection sibling #2", "s2")

	repoSHA := lenses.ComputeRepoRootSHA256(repoDir)
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/demo",
		RepoRootSHA256:  repoSHA,
		CommitSHA:       "head1",
		Format:          "go",
		TotalLinesHit:   40,
		TotalLinesTotal: 100,
		TotalLinePct:    40.0,
		CreatedAt:       time.Now().UTC(),
		Files: []storage.CoverageFileMetricRecord{
			{RelPath: "pkg/fs/open.go", LinesHit: 20, LinesTotal: 100},
			{RelPath: "pkg/ok/clean.go", LinesHit: 90, LinesTotal: 100},
		},
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("UpsertCoverageSnapshot: %v", err)
	}
	_ = mgr.Close()

	res := runCLI(t, bin, repoDir, env, "", "tests", "gaps", "--data-dir", dataDir, "--project", "gapproj", "--scope", "bonjoski/demo", "--repo", repoDir, "--json")
	if res.exitCode != 0 {
		t.Fatalf("tests gaps --json failed: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	var rep coverage.TestGapsReport
	if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
		t.Fatalf("invalid tests gaps JSON: %v\nout=%s", err, res.stdout)
	}
	if len(rep.Gaps) != 1 || rep.Gaps[0].PatternKey != "path-traversal" || rep.Gaps[0].Scope != "bonjoski/demo" {
		t.Fatalf("unexpected gaps report (sibling leak or missing path-traversal): %+v", rep)
	}

	txtRes := runCLI(t, bin, repoDir, env, "", "tests", "gaps", "--data-dir", dataDir, "--project", "gapproj", "--scope", "bonjoski/demo", "--repo", repoDir)
	if txtRes.exitCode != 0 || !strings.Contains(txtRes.stdout, "path-traversal") || strings.Contains(txtRes.stdout, "sql-injection") {
		t.Fatalf("unexpected tests gaps text output: exit=%d out=%s err=%s", txtRes.exitCode, txtRes.stdout, txtRes.stderr)
	}

	badLim := runCLI(t, bin, repoDir, env, "", "tests", "gaps", "--data-dir", dataDir, "--limit", "999", "--json")
	if badLim.exitCode != ExitUsage {
		t.Fatalf("expected ExitUsage for --limit 999, got %d (%s)", badLim.exitCode, badLim.stderr)
	}
}

func TestCLI_TestsGaps_ForeignScopeDoesNotBindCWDRepo(t *testing.T) {
	bin := getTestBinary(t)
	dataDir := t.TempDir()
	// Run from inside coppermind's own git repo (cwd has pkg/version/version.go + version_test.go).
	cwd := filepath.Join("..", "..")
	env := map[string]string{
		"HOME":                dataDir,
		"COPPERMIND_DATA_DIR": dataDir,
		"COPPERMIND_PROJECT":  "foreignproj",
		"NO_COLOR":            "1",
	}

	dbDir := filepath.Join(dataDir, "projects", "foreignproj")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	store, err := sqlite.NewSQLiteStore(filepath.Join(dbDir, "coppermind.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()

	for i, dh := range []string{"f1", "f2"} {
		if _, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "s1",
			Scope:      "bonjoski/other-repo",
			Category:   "observation",
			Content:    "[HIGH] security-architect: CWE-22 path traversal #" + string(rune('a'+i)),
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "resolved",
			DedupHash:  dh,
			Metadata:   map[string]string{"entry_point": "pkg/version/version.go:Load"},
		}); err != nil {
			t.Fatalf("Remember: %v", err)
		}
	}
	if _, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:           "bonjoski/other-repo",
		RepoRootSHA256:  "foreign-repo-sha-not-cwd",
		CommitSHA:       "abc999",
		Format:          "go",
		TotalLinesHit:   30,
		TotalLinesTotal: 100,
		TotalLinePct:    30.0,
		CreatedAt:       time.Now().UTC(),
		Files: []storage.CoverageFileMetricRecord{
			{RelPath: "pkg/version/version.go", LinesHit: 30, LinesTotal: 100},
		},
	}, storage.CoverageUpsertOptions{}); err != nil {
		t.Fatalf("UpsertCoverageSnapshot: %v", err)
	}
	_ = mgr.Close()

	res := runCLI(t, bin, cwd, env, "", "tests", "gaps", "--data-dir", dataDir, "--project", "foreignproj", "--scope", "bonjoski/other-repo", "--json")
	if res.exitCode != 0 {
		t.Fatalf("tests gaps --scope foreign failed: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	var rep coverage.TestGapsReport
	if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
		t.Fatalf("unmarshal: %v\nout=%s", err, res.stdout)
	}
	if !rep.CoverageAvailable || len(rep.Gaps) != 1 {
		t.Fatalf("expected foreign coverage snapshot preserved (not filtered by cwd repoSHA), got %+v", rep)
	}
	if len(rep.Gaps[0].ObservedTraits) > 0 {
		t.Fatalf("cwd paired test traits leaked onto foreign --scope without --repo: %+v", rep.Gaps[0].ObservedTraits)
	}
}
