package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/indexer"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/router"
	"github.com/bonjoski/coppermind/pkg/security"
	"github.com/bonjoski/coppermind/pkg/storage"
)

const (
	// FailureStatsMetadataKey stores aggregated worker failure summaries in vault_metadata.
	FailureStatsMetadataKey  = "worker_failure_stats_json"
	maxTrackedFailureKeys    = 32
	maxFailureErrorRunes     = 160
	maxFailureStatsJSONBytes = 64 * 1024
)

// FailureSummary aggregates background task worker failures by normalized reason.
type FailureSummary struct {
	Reason    string    `json:"reason"`
	TaskType  string    `json:"task_type,omitempty"`
	Count     uint64    `json:"count"`
	LastError string    `json:"last_error"`
	LastAt    time.Time `json:"last_at"`
}

// WorkerMetrics tracks background execution health and volume.
type WorkerMetrics struct {
	TasksProcessed uint64
	TasksFailed    uint64
	LastTaskTime   time.Time
	Failures       []FailureSummary
}

// CognitiveWorker orchestrates asynchronous background reflection and maintenance.
type CognitiveWorker struct {
	broker         queue.Broker
	manager        *brain.Manager
	router         router.ModelRouter
	lensEngine     *lenses.Engine
	metrics        WorkerMetrics
	failures         map[string]*FailureSummary
	failuresLoaded   bool
	persistGen       uint64
	lastPersistedGen uint64
	persistMu        sync.Mutex
	mu               sync.RWMutex
	wg             sync.WaitGroup
	stopCh         chan struct{}
	cancelFunc     context.CancelFunc
}

// NewCognitiveWorker instantiates a new worker.
func NewCognitiveWorker(broker queue.Broker, manager *brain.Manager, modelRouter router.ModelRouter) *CognitiveWorker {
	return &CognitiveWorker{
		broker:   broker,
		manager:  manager,
		router:   modelRouter,
		failures: make(map[string]*FailureSummary),
		stopCh:   make(chan struct{}),
	}
}

// SetLensEngine sets the optional lenses engine on the worker.
func (w *CognitiveWorker) SetLensEngine(le *lenses.Engine) {
	w.lensEngine = le
}

// Start registers subscriptions on the message broker and processes incoming tasks.
func (w *CognitiveWorker) Start(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	w.cancelFunc = cancel

	// Subscribe to all cognitive tasks
	err := w.broker.Subscribe(ctx, "#", func(taskCtx context.Context, task *queue.TaskEnvelope) error {
		return w.processTask(taskCtx, task)
	})
	if err != nil {
		return fmt.Errorf("failed to register worker subscription: %w", err)
	}

	return nil
}

func (w *CognitiveWorker) processTask(ctx context.Context, task *queue.TaskEnvelope) error {
	w.wg.Add(1)
	defer w.wg.Done()

	w.mu.Lock()
	w.metrics.LastTaskTime = time.Now()
	w.mu.Unlock()

	var err error
	switch task.Type {
	case queue.TaskSummarizeSession, queue.TaskDeepReflect:
		err = w.handleReflection(ctx, task)
	case queue.TaskExtractDecisions:
		err = w.handleExtractDecisions(ctx, task)
	case queue.TaskIndexGitTree:
		err = w.handleIndexGitTree(ctx, task)
	case queue.TaskDefragMemory:
		err = w.handleDefrag(ctx)
	case queue.TaskReflectLens:
		err = w.handleReflectLens(ctx, task)
	default:
		err = fmt.Errorf("unsupported task type: %s", task.Type)
	}

	if err != nil {
		atomic.AddUint64(&w.metrics.TasksFailed, 1)
		w.recordFailure(ctx, task.Type, err)
		return err
	}

	atomic.AddUint64(&w.metrics.TasksProcessed, 1)
	return nil
}

func (w *CognitiveWorker) handleReflectLens(ctx context.Context, task *queue.TaskEnvelope) error {
	if w.lensEngine == nil {
		return fmt.Errorf("lens engine is not initialized on worker")
	}
	lensName := "all"
	var crossVault bool
	if task.Payload != nil {
		if l, ok := task.Payload["lens"].(string); ok && l != "" {
			lensName = l
		}
		crossVault, _ = task.Payload["cross_vault"].(bool)
	}
	_, err := w.lensEngine.Reflect(ctx, lenses.ReflectRequest{
		Lens:       lensName,
		SessionID:  task.SessionID,
		CrossVault: crossVault,
	})
	return err
}

func (w *CognitiveWorker) handleReflection(ctx context.Context, task *queue.TaskEnvelope) error {
	sessionID := task.SessionID
	if sessionID == "" {
		sessionID = "default"
	}

	// Fetch episodic memories for this session
	// The store allows retrieving chronological memories
	// Using the recall method with session filter
	results, err := w.manager.Recall(ctx, brain.RecallRequest{
		SessionID: sessionID,
		Query:     "architecture invariant convention decision",
		Limit:     25,
		MinScore:  0.0,
	})
	if err != nil {
		return fmt.Errorf("failed to recall memories for reflection: %w", err)
	}

	var nodes []*brain.MemoryNode
	for _, r := range results {
		nodes = append(nodes, r.Node)
	}

	// Generate autonomous reflection
	reflection, err := w.router.Reflect(ctx, sessionID, nodes)
	if err != nil {
		return fmt.Errorf("reflection engine failed: %w", err)
	}

	category := "reflection"
	if task.Type == queue.TaskSummarizeSession {
		category = "summary"
	}

	// Persist the synthesized reflection
	_, err = w.manager.Remember(ctx, brain.RememberRequest{
		SessionID:  sessionID,
		Category:   category,
		Content:    reflection,
		Provenance: brain.ProvenanceLocalWorkspace,
		Metadata: map[string]string{
			"task_id":     task.ID,
			"synthesized": "true",
		},
	})
	return err
}

func (w *CognitiveWorker) handleExtractDecisions(ctx context.Context, task *queue.TaskEnvelope) error {
	sessionID := task.SessionID
	if sessionID == "" {
		sessionID = "default"
	}

	results, err := w.manager.Recall(ctx, brain.RecallRequest{
		SessionID: sessionID,
		Query:     "decision decided ADR choose implement architectural",
		Limit:     25,
		MinScore:  0.0,
	})
	if err != nil {
		return fmt.Errorf("failed to recall memories for decision extraction: %w", err)
	}

	var nodes []*brain.MemoryNode
	for _, r := range results {
		nodes = append(nodes, r.Node)
	}

	if len(nodes) == 0 {
		return nil
	}

	distilled, err := w.router.DistillDecisions(ctx, sessionID, nodes)
	if err != nil {
		return fmt.Errorf("failed to distill decisions: %w", err)
	}

	_, err = w.manager.Remember(ctx, brain.RememberRequest{
		SessionID:  sessionID,
		Category:   "decision",
		Content:    distilled,
		Provenance: brain.ProvenanceLocalWorkspace,
		Metadata: map[string]string{
			"task_id":     task.ID,
			"synthesized": "true",
		},
	})
	return err
}

func (w *CognitiveWorker) handleDefrag(ctx context.Context) error {
	// 1. Purge expired memories across vaults
	_, _ = w.manager.PurgeExpired(ctx)

	// 2. Perform passive WAL checkpoint and vacuum
	_ = w.manager.Vacuum(ctx)

	// 3. Update scratchpad with defrag timestamp
	sp := w.manager.Scratchpad()
	if sp != nil {
		_ = sp.Set(ctx, "last_defrag_time", time.Now().Format(time.RFC3339), 0)
	}

	return nil
}

func (w *CognitiveWorker) handleIndexGitTree(ctx context.Context, task *queue.TaskEnvelope) error {
	dir := "."
	if task.Payload != nil {
		if d, ok := task.Payload["dir"].(string); ok && d != "" {
			dir = d
		}
	}
	_, err := indexer.IndexDirectory(ctx, w.manager, dir, indexer.IndexOptions{})
	return err
}

// Metrics returns current worker telemetry.
func (w *CognitiveWorker) Metrics() WorkerMetrics {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return WorkerMetrics{
		TasksProcessed: atomic.LoadUint64(&w.metrics.TasksProcessed),
		TasksFailed:    atomic.LoadUint64(&w.metrics.TasksFailed),
		LastTaskTime:   w.metrics.LastTaskTime,
		Failures:       sortedFailureSummaries(w.failures),
	}
}

func (w *CognitiveWorker) recordFailure(ctx context.Context, taskType queue.TaskType, err error) {
	reason := classifyFailureReason(taskType, err)
	safeTaskType := sanitizeTaskType(taskType)
	redactedErr := redactWorkerError(err)
	now := time.Now().UTC()

	var metaStore storage.MetadataStore
	if w.manager != nil && w.manager.Store() != nil {
		metaStore, _ = w.manager.Store().(storage.MetadataStore)
	}

	// Ensure persisted failure stats are loaded OUTSIDE w.mu using a non-cancelled timeout context.
	// Latch failuresLoaded=true ONLY on successful read so transient errors or cancelled caller ctx
	// never wipe historical counts from vault_metadata.
	loadedOK := metaStore == nil
	if metaStore != nil {
		w.mu.RLock()
		alreadyLoaded := w.failuresLoaded
		w.mu.RUnlock()
		if !alreadyLoaded {
			w.persistMu.Lock()
			w.mu.RLock()
			alreadyLoaded = w.failuresLoaded
			w.mu.RUnlock()
			if !alreadyLoaded {
				lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				raw, gErr := metaStore.GetVaultMetadata(lctx, FailureStatsMetadataKey)
				cancel()
				if gErr == nil {
					persisted := DecodeFailureSummaries(raw)
					w.mu.Lock()
					if w.failures == nil {
						w.failures = make(map[string]*FailureSummary)
					}
					for _, f := range persisted {
						if f.Reason == "" {
							continue
						}
						if cur := w.failures[f.Reason]; cur != nil {
							cur.Count += f.Count
							if f.LastAt.After(cur.LastAt) {
								cur.LastAt = f.LastAt
								cur.LastError = f.LastError
								cur.TaskType = f.TaskType
							}
						} else {
							fc := f
							w.failures[fc.Reason] = &fc
						}
					}
					w.failuresLoaded = true
					w.mu.Unlock()
					loadedOK = true
				}
			} else {
				loadedOK = true
			}
			w.persistMu.Unlock()
		} else {
			loadedOK = true
		}
	}

	w.mu.Lock()
	if w.failures == nil {
		w.failures = make(map[string]*FailureSummary)
	}
	key := reason
	if _, exists := w.failures[key]; !exists && len(w.failures) >= maxTrackedFailureKeys {
		key = "other"
	}
	entry := w.failures[key]
	if entry == nil {
		entry = &FailureSummary{
			Reason:   key,
			TaskType: safeTaskType,
		}
		w.failures[key] = entry
	}
	entry.TaskType = safeTaskType
	entry.Count++
	entry.LastError = redactedErr
	entry.LastAt = now
	w.persistGen++
	gen := w.persistGen
	snapshot := sortedFailureSummaries(w.failures)
	w.mu.Unlock()

	if metaStore != nil && loadedOK {
		if encoded, mErr := json.Marshal(snapshot); mErr == nil {
			// Serialize writes and drop stale snapshots so concurrent failures never revert DB counts.
			w.persistMu.Lock()
			if gen >= w.lastPersistedGen {
				pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				if sErr := metaStore.SetVaultMetadata(pctx, FailureStatsMetadataKey, string(encoded)); sErr == nil {
					w.lastPersistedGen = gen
				}
				cancel()
			}
			w.persistMu.Unlock()
		}
	}
}

// DecodeFailureSummaries parses persisted worker failure JSON defensively.
func DecodeFailureSummaries(raw string) []FailureSummary {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxFailureStatsJSONBytes {
		return nil
	}
	var items []FailureSummary
	if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
		return nil
	}
	for i := range items {
		items[i].Reason = sanitizeShortText(items[i].Reason, 64)
		items[i].TaskType = sanitizeTaskType(queue.TaskType(items[i].TaskType))
		items[i].LastError = sanitizeShortText(items[i].LastError, maxFailureErrorRunes)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		if !items[i].LastAt.Equal(items[j].LastAt) {
			return items[i].LastAt.After(items[j].LastAt)
		}
		return items[i].Reason < items[j].Reason
	})
	if len(items) > maxTrackedFailureKeys+1 {
		items = items[:maxTrackedFailureKeys+1]
	}
	return items
}

func sortedFailureSummaries(m map[string]*FailureSummary) []FailureSummary {
	if len(m) == 0 {
		return nil
	}
	out := make([]FailureSummary, 0, len(m))
	for _, f := range m {
		if f != nil {
			out = append(out, *f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if !out[i].LastAt.Equal(out[j].LastAt) {
			return out[i].LastAt.After(out[j].LastAt)
		}
		return out[i].Reason < out[j].Reason
	})
	return out
}

func classifyFailureReason(taskType queue.TaskType, err error) string {
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "lens engine is not initialized"):
		return "lens_engine_uninitialized"
	case strings.Contains(lower, "unsupported task type"):
		return "unsupported_task_type"
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "no such host") || strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return fmt.Sprintf("%s:provider_unreachable", nonEmptyTaskType(taskType))
	case strings.Contains(lower, "sqlite_busy") || strings.Contains(lower, "database is locked"):
		return "sqlite_busy"
	case strings.Contains(lower, "failed to recall"):
		return fmt.Sprintf("%s:recall_failed", nonEmptyTaskType(taskType))
	case strings.Contains(lower, "reflection engine failed"):
		return "reflection_failed"
	case strings.Contains(lower, "distill decisions"):
		return "decision_distill_failed"
	case strings.Contains(lower, "quarantine") || strings.Contains(lower, "secret") || strings.Contains(lower, "private key"):
		return fmt.Sprintf("%s:security_blocked", nonEmptyTaskType(taskType))
	default:
		return fmt.Sprintf("%s:error", nonEmptyTaskType(taskType))
	}
}

func sanitizeTaskType(taskType queue.TaskType) string {
	switch taskType {
	case queue.TaskSummarizeSession,
		queue.TaskDeepReflect,
		queue.TaskExtractDecisions,
		queue.TaskIndexGitTree,
		queue.TaskDefragMemory,
		queue.TaskReflectLens:
		return string(taskType)
	default:
		return "unknown"
	}
}

func nonEmptyTaskType(taskType queue.TaskType) string {
	return sanitizeTaskType(taskType)
}

func redactWorkerError(err error) string {
	if err == nil {
		return ""
	}
	return sanitizeShortText(err.Error(), maxFailureErrorRunes)
}

func sanitizeShortText(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	san, err := security.SanitizeMemory(raw)
	text := raw
	if err != nil {
		text = security.RedactionLabel(err)
	} else if san != nil {
		text = san.SanitizedText
	}
	// Strip C0/C1/ANSI control characters before collapsing whitespace so poisoned DB entries
	// cannot inject terminal escape sequences into status/doctor output.
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return text
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return strings.TrimSpace(string(runes[:maxRunes-3])) + "..."
}

// Stop shuts down the worker and waits for active task processing to complete.
func (w *CognitiveWorker) Stop() {
	if w.cancelFunc != nil {
		w.cancelFunc()
	}
	w.wg.Wait()
}
