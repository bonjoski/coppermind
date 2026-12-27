package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/router"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestCognitiveWorker_ReflectionPipeline(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "worker_test.db")

	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("failed to init store: %v", err)
	}
	defer store.Close()

	embedder := embedding.NewLocalHashEmbedder(128)
	sp := scratchpad.NewMemoryScratchpad()
	mgr := brain.NewManager(store, embedder, sp)

	broker := queue.NewEmbeddedBroker(32)
	defer broker.Close()

	rtr := router.NewLiteLLMRouter("http://127.0.0.1:54321/v1", "") // offline fallback

	cw := NewCognitiveWorker(broker, mgr, rtr)
	if err := cw.Start(ctx); err != nil {
		t.Fatalf("failed to start worker: %v", err)
	}
	defer cw.Stop()

	// Seed session with some episodic memories
	sessionID := "sess-worker-alpha"
	_, err = mgr.Remember(ctx, brain.RememberRequest{
		SessionID: sessionID,
		Category:  "architecture",
		Content:   "Always use Pure-Go SQLite in WAL mode with single-writer worker",
	})
	if err != nil {
		t.Fatalf("failed to store memory: %v", err)
	}

	_, err = mgr.Remember(ctx, brain.RememberRequest{
		SessionID: sessionID,
		Category:  "convention",
		Content:   "Sign all git commits with GPG key",
	})
	if err != nil {
		t.Fatalf("failed to store memory: %v", err)
	}

	// Dispatch background reflection task via broker
	task := &queue.TaskEnvelope{
		SessionID: sessionID,
		Type:      queue.TaskDeepReflect,
	}
	if err := broker.Publish(ctx, "tasks.reflection", task); err != nil {
		t.Fatalf("failed to publish task: %v", err)
	}

	// Allow worker goroutine to process
	var reflectionResults []*brain.SearchResult
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		reflectionResults, _ = mgr.Recall(ctx, brain.RecallRequest{
			SessionID: sessionID,
			Category:  "reflection",
			Query:     "reflection invariants",
			Limit:     1,
			MinScore:  0.0,
		})
		if len(reflectionResults) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	if len(reflectionResults) == 0 {
		t.Fatalf("worker failed to synthesize and store reflection within deadline")
	}

	content := reflectionResults[0].Node.Content
	if !strings.Contains(content, "Autonomous Reflection") {
		t.Errorf("expected autonomous reflection header, got: %s", content)
	}
	if !strings.Contains(content, "Always use Pure-Go SQLite in WAL mode") {
		t.Errorf("expected synthesized invariant, got: %s", content)
	}

	metrics := cw.Metrics()
	if metrics.TasksProcessed != 1 {
		t.Errorf("expected 1 task processed, got %d", metrics.TasksProcessed)
	}

	// Test TaskExtractDecisions
	decTask := &queue.TaskEnvelope{
		SessionID: sessionID,
		Type:      queue.TaskExtractDecisions,
	}
	if err := broker.Publish(ctx, "tasks.decisions", decTask); err != nil {
		t.Fatalf("failed to publish decision task: %v", err)
	}

	var decResults []*brain.SearchResult
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		decResults, _ = mgr.Recall(ctx, brain.RecallRequest{
			SessionID: sessionID,
			Category:  "decision",
			Query:     "decision",
			Limit:     1,
			MinScore:  0.0,
		})
		if len(decResults) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(decResults) == 0 {
		t.Fatalf("worker failed to extract decisions within deadline")
	}

	// Test TaskDefragMemory
	defragTask := &queue.TaskEnvelope{
		SessionID: sessionID,
		Type:      queue.TaskDefragMemory,
	}
	if err := broker.Publish(ctx, "tasks.defrag", defragTask); err != nil {
		t.Fatalf("failed to publish defrag task: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if val, ok := sp.Get(ctx, "last_defrag_time"); ok && val != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if val, ok := sp.Get(ctx, "last_defrag_time"); !ok || val == "" {
		t.Fatalf("expected last_defrag_time to be populated by defrag task")
	}

	// Test TaskIndexGitTree
	codeFile := filepath.Join(tmpDir, "sample.go")
	_ = os.WriteFile(codeFile, []byte("package sample\n\nfunc Helper() string { return \"indexed_successfully\" }\n"), 0644)

	indexTask := &queue.TaskEnvelope{
		SessionID: sessionID,
		Type:      queue.TaskIndexGitTree,
		Payload: map[string]interface{}{
			"dir": tmpDir,
		},
	}
	if err := broker.Publish(ctx, "tasks.index", indexTask); err != nil {
		t.Fatalf("failed to publish index task: %v", err)
	}

	var indexResults []*brain.SearchResult
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		indexResults, _ = mgr.Recall(ctx, brain.RecallRequest{
			Category: "code",
			Query:    "indexed_successfully",
			Limit:    1,
			MinScore: 0.0,
		})
		if len(indexResults) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(indexResults) == 0 {
		t.Fatalf("worker failed to index git tree within deadline")
	}
}

func TestCognitiveWorker_AggregatesRedactsAndPersistsFailures(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "worker_fail.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	broker := queue.NewEmbeddedBroker(16)
	defer broker.Close()
	rtr := router.NewLiteLLMRouter("http://127.0.0.1:54321/v1", "")

	cw := NewCognitiveWorker(broker, mgr, rtr)
	// Trigger two uninitialized-lens failures and one error containing a synthetic credential.
	_ = cw.processTask(ctx, &queue.TaskEnvelope{ID: "t1", Type: queue.TaskReflectLens})
	_ = cw.processTask(ctx, &queue.TaskEnvelope{ID: "t2", Type: queue.TaskReflectLens})
	_ = cw.processTask(ctx, &queue.TaskEnvelope{ID: "t3", Type: queue.TaskType("bad_secret_sk-proj-1234567890abcdef1234567890abcdef")})

	m := cw.Metrics()
	if m.TasksFailed != 3 || len(m.Failures) != 2 {
		t.Fatalf("expected 3 failed tasks across 2 reasons, got failed=%d failures=%+v", m.TasksFailed, m.Failures)
	}
	if m.Failures[0].Reason != "lens_engine_uninitialized" || m.Failures[0].Count != 2 {
		t.Fatalf("unexpected top failure: %+v", m.Failures[0])
	}
	if strings.Contains(m.Failures[1].LastError, "sk-proj-1234567890") || m.Failures[1].TaskType != "unknown" {
		t.Fatalf("secret leaked or unallowlisted task_type persisted in worker failure summary: %+v", m.Failures[1])
	}

	rawMeta, err := store.GetVaultMetadata(ctx, FailureStatsMetadataKey)
	if err != nil || rawMeta == "" {
		t.Fatalf("expected persisted worker failure metadata, got raw=%q err=%v", rawMeta, err)
	}
	if strings.Contains(rawMeta, "sk-proj-1234567890") {
		t.Fatalf("secret leaked into vault_metadata: %s", rawMeta)
	}

	// Verify a fresh worker instance loads and accumulates persisted counts.
	cw2 := NewCognitiveWorker(broker, mgr, rtr)
	_ = cw2.processTask(ctx, &queue.TaskEnvelope{ID: "t4", Type: queue.TaskReflectLens})
	m2 := cw2.Metrics()
	if m2.Failures[0].Reason != "lens_engine_uninitialized" || m2.Failures[0].Count != 3 {
		t.Fatalf("expected accumulated count=3 across restart, got %+v", m2.Failures)
	}

	// Verify cancelled caller ctx does NOT wipe pre-existing persisted failure stats.
	cw3 := NewCognitiveWorker(broker, mgr, rtr)
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	_ = cw3.processTask(cancelCtx, &queue.TaskEnvelope{ID: "t5", Type: queue.TaskReflectLens})
	m3 := cw3.Metrics()
	if m3.Failures[0].Count != 4 {
		t.Fatalf("expected cancelled ctx to preserve and increment persisted count to 4, got %+v", m3.Failures)
	}

	// Verify concurrent failures serialize cleanly without stale count regression.
	cwConc := NewCognitiveWorker(broker, mgr, rtr)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = cwConc.processTask(ctx, &queue.TaskEnvelope{ID: "c", Type: queue.TaskReflectLens})
		}(i)
	}
	wg.Wait()
	persistedAfterConc, _ := store.GetVaultMetadata(ctx, FailureStatsMetadataKey)
	dec := DecodeFailureSummaries(persistedAfterConc)
	if len(dec) == 0 || dec[0].Count != 12 {
		t.Fatalf("expected persisted count=12 after 8 concurrent failures (4+8), got %+v", dec)
	}

	// Verify DecodeFailureSummaries strips ANSI/control chars, allowlists task_type, and caps size.
	poisoned := `[{"reason":"x\u001b[2J","task_type":"custom_bad","count":9,"last_error":"boom\u001b[31mFAKE\u0007\u0008","last_at":"2026-12-26T12:00:00Z"}]`
	clean := DecodeFailureSummaries(poisoned)
	if len(clean) != 1 || clean[0].TaskType != "unknown" || strings.ContainsAny(clean[0].LastError, "\x1b\x07\x08") || strings.Contains(clean[0].Reason, "\x1b") {
		t.Fatalf("DecodeFailureSummaries failed to sanitize poisoned entry: %+v", clean)
	}
	if oversized := DecodeFailureSummaries(`"` + strings.Repeat("a", maxFailureStatsJSONBytes+1) + `"`); oversized != nil {
		t.Fatalf("expected oversized failure stats JSON rejected")
	}
}
