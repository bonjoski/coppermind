package sqlite

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bonjoski/coppermind/pkg/brain"
)

func TestSanitizeFTS5QueryBoundsAndPrioritizesTokens(t *testing.T) {
	// Build an adversarial 24 KiB diff-like payload with single-char tokens, numeric noise,
	// duplicates, multi-byte UTF-8 right across the 4096-byte boundary, and 1,000+ words.
	var sb strings.Builder
	sb.WriteString("a b c 1 2 3 999999 ")
	sb.WriteString("go db ")
	for i := 0; i < 600; i++ {
		sb.WriteString(fmt.Sprintf("tok%03d identifier_symbol_%03d ", i, i))
	}
	// Inject multi-byte runes around and past MaxFTS5InputBytes.
	sb.WriteString(strings.Repeat("日本語テスト🔥", 200))

	q := sanitizeFTS5Query(sb.String())
	if q == "" {
		t.Fatal("expected non-empty sanitized FTS5 query")
	}
	if !utf8.ValidString(q) {
		t.Fatalf("sanitized FTS5 query produced invalid UTF-8: %q", q)
	}
	terms := strings.Split(q, " OR ")
	if len(terms) > MaxFTS5QueryTerms {
		t.Fatalf("expected at most %d FTS5 terms, got %d: %s", MaxFTS5QueryTerms, len(terms), q)
	}
	for _, term := range terms {
		trimmed := strings.TrimSuffix(term, "*")
		trimmed = strings.Trim(trimmed, `"`)
		if len([]rune(trimmed)) < 2 {
			t.Fatalf("unexpected 1-char term in FTS5 query: %q", term)
		}
		if len([]rune(trimmed)) == 2 && strings.HasSuffix(term, "*") {
			t.Fatalf("2-char term must not use prefix wildcard: %q", term)
		}
	}

	// Numeric-only queries (e.g., exit codes / HTTP status codes) should still be preserved.
	numQ := sanitizeFTS5Query("exit 126 404")
	if !strings.Contains(numQ, `"exit"*`) || strings.Contains(numQ, `"126"`) {
		t.Fatalf("expected letter tokens to take priority over numeric noise, got %q", numQ)
	}
	pureNumQ := sanitizeFTS5Query("126 404 9")
	if pureNumQ != `"126"* OR "404"*` {
		t.Fatalf("expected pure-numeric >=2-char tokens preserved, got %q", pureNumQ)
	}

	// Short 2-char token gets exact match (no wildcard) while >=3-char gets prefix wildcard.
	shortQ := sanitizeFTS5Query("db WAL")
	if shortQ != `"db" OR "wal"*` {
		t.Fatalf("unexpected short/long wildcard formatting: got %q", shortQ)
	}
}

func TestRecallHybrid24KiBDiffCompletesFast(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fts_perf.db")
	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	vec := make([]float32, 16)
	vec[0] = 1.0
	for i := 0; i < 200; i++ {
		err := store.Store(ctx, &brain.MemoryNode{
			ID:        fmt.Sprintf("mem_perf_%03d", i),
			SessionID: "default",
			Category:  "architecture",
			Scope:     "bonjoski/coppermind",
			Content:   fmt.Sprintf("Invariant %d covering sanitizeFTS5Query WAL confinement and MCP batching.", i),
			Vector:    vec,
			CreatedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("Store(%d): %v", i, err)
		}
	}

	// Construct a 24 KiB raw git diff query that previously caused a 3,500-term wildcard storm.
	var diff strings.Builder
	for diff.Len() < 24576 {
		diff.WriteString("+func handleDeltaLineageCheck(a int, b string, c bool) error { return fmt.Errorf(\"err %d %s\", a, b) }\n")
	}

	start := time.Now()
	results, err := store.RecallHybrid(ctx, diff.String(), vec, brain.MemoryFilter{
		Scope: "bonjoski/coppermind",
		Limit: 5,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RecallHybrid failed: %v", err)
	}
	if len(results) == 0 {
		t.Fatal("expected non-empty RecallHybrid results")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("RecallHybrid on 24 KiB diff took too long: %v (expected <2s)", elapsed)
	}

	// Concurrency pool-deadlock regression: 24 simultaneous hybrid recalls (> MaxOpenConns=16)
	// must complete cleanly without deadlocking getNodeByID inside an open FTS5 cursor.
	var wg sync.WaitGroup
	errCh := make(chan error, 24)
	concStart := time.Now()
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, rErr := store.RecallHybrid(ctx, "sanitizeFTS5Query WAL confinement", vec, brain.MemoryFilter{
				Scope: "bonjoski/coppermind",
				Limit: 5,
			})
			if rErr != nil {
				errCh <- rErr
				return
			}
			if len(res) == 0 {
				errCh <- fmt.Errorf("expected non-empty concurrent hybrid recall result")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for rErr := range errCh {
		t.Fatalf("concurrent RecallHybrid error: %v", rErr)
	}
	if time.Since(concStart) > 4*time.Second {
		t.Fatalf("24 concurrent RecallHybrid calls took too long (possible pool starvation): %v", time.Since(concStart))
	}
}
