package lenses

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestExtractLensRecallQueryBoundedAndUTF8Safe(t *testing.T) {
	var diff strings.Builder
	diff.WriteString("diff --git a/pkg/storage/sqlite/sqlite.go b/pkg/storage/sqlite/sqlite.go\n")
	diff.WriteString("+++ b/pkg/storage/sqlite/sqlite.go\n")
	diff.WriteString("@@ -1679,10 +1679,40 @@ func sanitizeFTS5Query(q string) string {\n")
	diff.WriteString("+func sanitizeFTS5Query(q string) string {\n")
	for diff.Len() < 24576 {
		diff.WriteString("+ // multi-byte UTF-8 boundary check: 日本語テスト🔥 token_" + fmt.Sprintf("%d", diff.Len()) + "\n")
	}

	node := &brain.MemoryNode{
		Scope:   "bonjoski/coppermind",
		Content: diff.String(),
		Metadata: map[string]string{
			"changed_files_json": `["pkg/storage/sqlite/sqlite.go","pkg/lenses/batch.go"]`,
		},
	}

	q := extractLensRecallQuery(node, MaxLensRecallQueryChars)
	if q == "" {
		t.Fatal("expected non-empty recall query")
	}
	if len(q) > MaxLensRecallQueryChars {
		t.Fatalf("recall query exceeded %d bytes: got %d", MaxLensRecallQueryChars, len(q))
	}
	if !utf8.ValidString(q) {
		t.Fatalf("recall query is not valid UTF-8: %q", q)
	}
	if !strings.Contains(q, "sqlite") || !strings.Contains(q, "sanitizeFTS5Query") {
		t.Fatalf("expected filename and symbol header in recall query, got %q", q)
	}
}

func TestPrepareBatch24KiBDiffLatencyFast(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "lens_perf.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	ctx := context.Background()
	for i := 0; i < 60; i++ {
		_, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID: "default",
			Category:  "architecture",
			Scope:     "bonjoski/coppermind",
			Content:   fmt.Sprintf("Architecture invariant %d for SQLite WAL and MCP lens safety", i),
		})
		if err != nil {
			t.Fatalf("Remember(%d): %v", i, err)
		}
	}

	cfg := DefaultConfig()
	ev, err := NewDefaultHostEvaluator(mgr, "github", cfg)
	if err != nil {
		t.Fatalf("NewDefaultHostEvaluator: %v", err)
	}

	var bigDiff strings.Builder
	bigDiff.WriteString("diff --git a/pkg/lenses/batch.go b/pkg/lenses/batch.go\n+++ b/pkg/lenses/batch.go\n")
	for bigDiff.Len() < 24000 {
		bigDiff.WriteString(fmt.Sprintf("+func checkGuard_%04d(path string) error { return exec.Command(\"git\", path).Run() }\n", bigDiff.Len()))
	}

	var batch []*LensConfig
	for _, name := range []string{"security-architect", "systems-architect", "drift-auditor", "red-team"} {
		lc, ok := cfg.GetLens(name)
		if !ok {
			t.Fatalf("missing default lens %q", name)
		}
		batch = append(batch, lc)
	}

	start := time.Now()
	bundle, err := ev.PrepareBatchWithOptions(ctx, mgr, "github", batch, &brain.MemoryNode{
		Scope:   "bonjoski/coppermind",
		Content: bigDiff.String(),
		Metadata: map[string]string{
			"input_kind":         "git_diff",
			"diff_mode":          "working",
			"changed_files_json": `["pkg/lenses/batch.go"]`,
		},
	}, true, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("PrepareBatchWithOptions failed: %v", err)
	}
	if bundle == nil || bundle.EvalToken == "" {
		t.Fatal("expected valid prepared bundle with eval_token")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("PrepareBatchWithOptions on 24 KiB diff took %v (expected <2s)", elapsed)
	}
}
