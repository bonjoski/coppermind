package storage

import (
	"context"
	"errors"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/graph"
	"github.com/bonjoski/coppermind/pkg/scope"
)

// IndexedFileRecord tracks content hashes and stored chunk IDs for incremental codebase & vault sync.
type IndexedFileRecord struct {
	RepoRoot      string    `json:"repo_root"`
	RelPath       string    `json:"rel_path"`
	ContentSHA256 string    `json:"content_sha256"`
	ChunkIDs      []string  `json:"chunk_ids"`
	IndexedAt     time.Time `json:"indexed_at"`
}

// PendingLensTicket represents a pre-filtered commit or artifact awaiting zero-key host lens evaluation.
type PendingLensTicket struct {
	ID           string     `json:"id"`
	LensName     string     `json:"lens_name"`
	CommitSHA    string     `json:"commit_sha,omitempty"`
	MemoryID     string     `json:"memory_id"`
	RepoName     string     `json:"repo_name,omitempty"`
	BranchName   string     `json:"branch_name,omitempty"`
	Summary      string     `json:"summary"`
	Scope        string     `json:"scope,omitempty"`
	MatchedSinks []string   `json:"matched_sinks,omitempty"`
	Status       string     `json:"status"` // pending | completed | dismissed
	CreatedAt    time.Time  `json:"created_at"`
	ResolvedAt   *time.Time `json:"resolved_at,omitempty"`
}

// ReindexStats reports outcomes from a vector re-embedding upgrade pass.
type ReindexStats struct {
	TotalNodes int           `json:"total_nodes"`
	Reindexed  int           `json:"reindexed"`
	Skipped    int           `json:"skipped"`
	ModelName  string        `json:"model_name"`
	Dimension  int           `json:"dimension"`
	Duration   time.Duration `json:"duration"`
}

// VectorCoverage summarizes how many active vault nodes match a given model name.
type VectorCoverage struct {
	TotalNodes    int            `json:"total_nodes"`
	MatchingNodes int            `json:"matching_nodes"`
	ByModel       map[string]int `json:"by_model"`
}

// TimelineFilter scopes chronological memory timeline queries across backends.
type TimelineFilter struct {
	Since     *time.Time
	Repo      string
	Scope     string
	ScopeMode scope.Mode
	Limit     int
}

// ScopeSummary reports memory and architectural invariant counts for a canonical scope.
type ScopeSummary struct {
	Scope          string `json:"scope"`
	Depth          int    `json:"depth"`
	MemoryCount    int    `json:"memory_count"`
	InvariantCount int    `json:"invariant_count"`
}

// CartridgeFilter selects active, non-derived nodes for selective .capsule v2 exports.
type CartridgeFilter struct {
	Repo      string
	Category  string
	Tier      string
	Scope     string
	ScopeMode scope.Mode
	Since     *time.Time
}

// SupersessionAudit is a backend-agnostic supersession audit trail entry.
type SupersessionAudit struct {
	ID             string    `json:"id"`
	SupersedingID  string    `json:"superseding_id"`
	SupersededID   string    `json:"superseded_id"`
	Rationale      string    `json:"rationale"`
	AdvisoryRef    string    `json:"advisory_ref"`
	AuthorIdentity string    `json:"author_identity"`
	AuthorRole     string    `json:"author_role"`
	CreatedAt      time.Time `json:"created_at"`
}

// GraphStore is implemented by both SQLite (Profile A) and PostgreSQL (Profile B) stores.
type GraphStore interface {
	StoreEdges(ctx context.Context, edges []graph.Edge) error
	GetEdgesForNode(ctx context.Context, nodeID string) ([]graph.Edge, error)
	GetNodesByEntity(ctx context.Context, entity string, limit int) ([]*brain.MemoryNode, error)
	ImpactForFile(ctx context.Context, relPath string, limit int) ([]*brain.MemoryNode, error)
	ExpandGraphNeighbors(ctx context.Context, seedIDs []string, maxHops int, filter brain.MemoryFilter) ([]*brain.SearchResult, error)
	GetGraphSubgraph(ctx context.Context, centerID string, maxNodes int, maxEdges int) ([]*brain.MemoryNode, []graph.Edge, error)
}

// IndexedFileStore tracks hash-incremental code and Obsidian/Markdown vault sync manifests.
type IndexedFileStore interface {
	ListIndexedFiles(ctx context.Context, repoRoot string) (map[string]IndexedFileRecord, error)
	UpsertIndexedFile(ctx context.Context, rec IndexedFileRecord) error
	DeleteIndexedChunks(ctx context.Context, chunkIDs []string) error
	PruneIndexedFile(ctx context.Context, repoRoot, relPath string, chunkIDs []string) error
}

// InboxStore manages zero-API-key pending commit lens review tickets.
type InboxStore interface {
	EnqueuePendingTicket(ctx context.Context, ticket PendingLensTicket) error
	ListPendingTickets(ctx context.Context, lensName, status string, limit int) ([]PendingLensTicket, error)
	PeekOldestPendingTicket(ctx context.Context, lensName string) (*PendingLensTicket, error)
	ResolvePendingTicket(ctx context.Context, id, newStatus string) error
	ResolvePendingTicketsByMemory(ctx context.Context, lensName, memoryID string) error
	PrunePendingTickets(ctx context.Context, lensName string, olderThan *time.Time, dryRun bool) (int, error)
}

// ScopedInboxStore extends InboxStore with SQL-level (scope, scopeMode) filtering
// applied strictly BEFORE ORDER BY / LIMIT.
type ScopedInboxStore interface {
	ListPendingTicketsScoped(ctx context.Context, lensName, status, targetScope string, mode scope.Mode, limit int) ([]PendingLensTicket, error)
}

// ScopedObservationStore extends observation listing with SQL-level hierarchical scope filtering
// applied BEFORE ORDER BY / LIMIT.
type ScopedObservationStore interface {
	ListObservationsScoped(ctx context.Context, sessionID, targetScope, lensName, status, minSeverity string, limit int) ([]*brain.MemoryNode, error)
}

// ScopeModeObservationStore extends observation listing with explicit (scope, scopeMode)
// SQL filtering applied strictly BEFORE ORDER BY / LIMIT.
type ScopeModeObservationStore interface {
	ListObservationsByScopeMode(ctx context.Context, sessionID, targetScope string, mode scope.Mode, lensName, status, minSeverity string, limit int) ([]*brain.MemoryNode, error)
}

// MetadataStore provides lightweight key/value persistence in vault_metadata.
type MetadataStore interface {
	GetVaultMetadata(ctx context.Context, key string) (string, error)
	SetVaultMetadata(ctx context.Context, key, value string) error
}

// WorkingResolveFilter scopes automatic pre-commit working-tree observation resolution strictly
// by worktree root digest, scope, audit_stage, lenses, and optional session/diff/ID bounds.
type WorkingResolveFilter struct {
	Scope          string
	RepoRootSHA256 string
	SessionID      string
	Lenses         []string
	AuditStages    []string
	ExcludeDiffSHA string
	AllowedIDs     []string
	RestrictToIDs  bool
}

// WorkingObservationResolver resolves superseded pre-commit working-tree observations and
// supports operator bulk scope resolution with dry-run previews.
type WorkingObservationResolver interface {
	ListWorkingObservations(ctx context.Context, filter WorkingResolveFilter) ([]*brain.MemoryNode, error)
	ResolveWorkingObservations(ctx context.Context, filter WorkingResolveFilter) (int64, error)
	ResolveObservationsByScope(ctx context.Context, targetScope string, before time.Time, dryRun bool) (int64, error)
}

// WorkingObservationProofResolver atomically resolves matching open working observations
// and persists their regression-test proof records inside a single write transaction.
type WorkingObservationProofResolver interface {
	ResolveWorkingObservationsWithProofs(ctx context.Context, filter WorkingResolveFilter, proofs []TestProofRecord) (int64, error)
}

// VectorAdminStore reports embedding coverage and performs micro-batched vector re-indexing.
type VectorAdminStore interface {
	GetVectorCoverage(ctx context.Context, activeModel string) (*VectorCoverage, error)
	ReindexVectors(ctx context.Context, emb brain.Embedder, modelName string, batchSize int, dryRun bool) (*ReindexStats, error)
}

// ExplorerStore powers Brain Explorer v2 timeline, proposals, scopes, and supersession lineage across backends.
type ExplorerStore interface {
	ListTimeline(ctx context.Context, filter TimelineFilter) ([]*brain.MemoryNode, error)
	ListProposals(ctx context.Context, limit int) ([]*brain.MemoryNode, error)
	GetLineage(ctx context.Context, id string) ([]*brain.MemoryNode, []*SupersessionAudit, error)
	ListScopes(ctx context.Context) ([]ScopeSummary, error)
}

// CartridgeStore provides selective filtered exports and SHA-256 dedup sets for .capsule v2 cartridges.
type CartridgeStore interface {
	QueryActiveNodesForCartridge(ctx context.Context, filter CartridgeFilter) ([]*brain.MemoryNode, error)
	ListExistingContentHashes(ctx context.Context) (map[string]bool, error)
}

// ErrBaselineImmutable is returned when attempting to overwrite or demote an immutable
// baseline coverage snapshot without explicit --reset-baseline --confirm flags.
var ErrBaselineImmutable = errors.New("immutable baseline coverage snapshot already exists for (scope, repo_root_sha256); pass --reset-baseline --confirm to replace")

// CoverageFileMetricRecord persists per-file line coverage metrics for a coverage snapshot.
type CoverageFileMetricRecord struct {
	SnapshotID     string `json:"snapshot_id"`
	RelPath        string `json:"rel_path"`
	LinesHit       int    `json:"lines_hit"`
	LinesTotal     int    `json:"lines_total"`
	UncoveredLines []int  `json:"uncovered_lines,omitempty"`
}

// CoverageSnapshotRecord persists a single local Go coverprofile or LCOV coverage snapshot.
type CoverageSnapshotRecord struct {
	ID               string                     `json:"id"`
	Scope            string                     `json:"scope"`
	RepoRootSHA256   string                     `json:"repo_root_sha256"`
	CommitSHA        string                     `json:"commit_sha"`
	BaseRef          string                     `json:"base_ref"`
	Format           string                     `json:"format"`
	IsBaseline       bool                       `json:"is_baseline"`
	TotalLinesHit    int                        `json:"total_lines_hit"`
	TotalLinesTotal  int                        `json:"total_lines_total"`
	TotalLinePct     float64                    `json:"total_line_pct"`
	DiffLinesTotal   int                        `json:"diff_lines_total"`
	DiffLinesCovered int                        `json:"diff_lines_covered"`
	DiffLinePct      *float64                   `json:"diff_line_pct"`
	ContentSHA256    string                     `json:"content_sha256"`
	CreatedAt        time.Time                  `json:"created_at"`
	Files            []CoverageFileMetricRecord `json:"files,omitempty"`
}

// CoverageUpsertOptions controls baseline immutability enforcement during snapshot upserts.
type CoverageUpsertOptions struct {
	ResetBaseline bool
	ConfirmReset  bool
}

// CoverageQueryFilter scopes coverage snapshot queries with hierarchical scope isolation.
type CoverageQueryFilter struct {
	Scope          string
	ScopeMode      scope.Mode
	RepoRootSHA256 string
	BaseRef        string
	Limit          int
}

// CoverageStore persists and queries local coverage snapshots and per-file metrics.
type CoverageStore interface {
	UpsertCoverageSnapshot(ctx context.Context, rec CoverageSnapshotRecord, opts CoverageUpsertOptions) (*CoverageSnapshotRecord, error)
	ListCoverageSnapshots(ctx context.Context, filter CoverageQueryFilter) ([]CoverageSnapshotRecord, error)
	GetBaselineCoverageSnapshot(ctx context.Context, targetScope, repoRootSHA256 string) (*CoverageSnapshotRecord, error)
	GetCoverageFileMetrics(ctx context.Context, snapshotID string) ([]CoverageFileMetricRecord, error)
}

// TestProofRecord persists a deterministic Round-2 regression-test proof or waiver outcome
// linked to a resolved CRITICAL/HIGH finding observation.
type TestProofRecord struct {
	ObservationID  string    `json:"observation_id"`
	Scope          string    `json:"scope"`
	RepoRootSHA256 string    `json:"repo_root_sha256"`
	TestRef        string    `json:"test_ref,omitempty"`
	WaiverReason   string    `json:"waiver_reason,omitempty"`
	Status         string    `json:"status"` // verified|waived|missing|invalid
	Reason         string    `json:"reason,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// TestProofStore persists and queries deterministic regression-test proofs with SQL-level scope isolation.
type TestProofStore interface {
	UpsertTestProofs(ctx context.Context, records []TestProofRecord) error
	ListTestProofs(ctx context.Context, targetScope string, mode scope.Mode, limit int) ([]TestProofRecord, error)
	GetTestProofsByIDs(ctx context.Context, targetScope string, mode scope.Mode, observationIDs []string) ([]TestProofRecord, error)
}
