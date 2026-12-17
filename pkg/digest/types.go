package digest

import (
	"errors"
	"time"

	"github.com/bonjoski/coppermind/pkg/scope"
)

const (
	// MaxDebriefBytes caps debrief JSON file and stdin ingestion at 16 MiB (anti-DoS).
	MaxDebriefBytes int64 = 16 * 1024 * 1024

	// CategorySecurityChainFinding is the canonical Coppermind memory category for ingested Tinmind ChainFindings.
	CategorySecurityChainFinding = "security_chain_finding"

	// DefaultDigestDays is the default 30-day sprint blind-spot aggregation lookback window.
	DefaultDigestDays = 30
	// MinDigestDays is the minimum allowed aggregation lookback window in days.
	MinDigestDays = 1
	// MaxDigestDays is the maximum allowed aggregation lookback window in days.
	MaxDigestDays = 365

	// DefaultMaxBlindSpots caps the number of ranked blind-spot clusters returned by default.
	DefaultMaxBlindSpots = 10
	// MaxSnippetContentBytes caps returned reference snippet content length.
	MaxSnippetContentBytes = 1200
)

var (
	// ErrSymlinkRefused rejects symlinked debrief files or parent directories fail-closed.
	ErrSymlinkRefused = errors.New("digest security violation: symlinked debrief path refused fail-closed")
	// ErrDebriefTooLarge rejects debrief inputs exceeding the 16 MiB cap fail-closed.
	ErrDebriefTooLarge = errors.New("digest security violation: debrief input exceeds 16 MiB size cap")
	// ErrNonRegularFile rejects FIFOs, sockets, devices, and directories fail-closed.
	ErrNonRegularFile = errors.New("digest security violation: debrief path is not a regular file")
	// ErrUnsafePermissions rejects group/world-writable debrief files fail-closed.
	ErrUnsafePermissions = errors.New("digest security violation: debrief file has unsafe group/world write permissions")
	// ErrMalformedDebrief rejects invalid or schema-violating debrief JSON payloads fail-closed.
	ErrMalformedDebrief = errors.New("digest error: malformed debrief JSON payload")
	// ErrInvalidWindowDays rejects out-of-range aggregation day windows fail-closed.
	ErrInvalidWindowDays = errors.New("digest error: days must be between 1 and 365")
)

// ChainFinding mirrors Tinmind's redacted compound chain finding schema (correlate.ChainFinding).
type ChainFinding struct {
	ChainID     string    `json:"chain_id"`
	RuleID      string    `json:"rule_id"`
	CWE         string    `json:"cwe"`
	Severity    string    `json:"severity"`
	SessionID   string    `json:"session_id"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	EvidenceSeq []uint64  `json:"evidence_seq"`
	Files       []string  `json:"files,omitempty"`
	Explanation string    `json:"explanation"`
	Remediation string    `json:"remediation"`
}

// DebriefReport mirrors the redacted JSON output emitted by `tinmind debrief --json`.
type DebriefReport struct {
	SchemaVersion string         `json:"schema_version"`
	Tool          string         `json:"tool"`
	SessionID     string         `json:"session_id"`
	TracePath     string         `json:"trace_path,omitempty"`
	EventCount    int            `json:"event_count"`
	Sources       []string       `json:"sources,omitempty"`
	WindowSeconds int64          `json:"window_seconds"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Findings      []ChainFinding `json:"findings"`
	Clean         bool           `json:"clean"`
}

// IngestOptions configures `coppermind ingest-debrief` persistence and scoping.
type IngestOptions struct {
	SessionID   string // Optional fallback/override when finding.SessionID is empty
	RepoName    string // Optional git_repo metadata tag
	Scope       string // Optional canonical hierarchical scope (e.g. "bonjoski/coppermind")
	MaxBytes    int64  // Defaults to MaxDebriefBytes (16 MiB)
	Deduplicate bool   // Enable near-duplicate deduplication in BrainManager
}

// IngestResult summarizes the outcome of ingesting a Tinmind debrief report.
type IngestResult struct {
	SchemaVersion    string   `json:"schema_version"`
	SessionID        string   `json:"session_id,omitempty"`
	FindingsRead     int      `json:"findings_read"`
	StoredCount      int      `json:"stored_count"`
	SkippedClean     bool     `json:"skipped_clean"`
	QuarantinedCount int      `json:"quarantined_count"`
	RedactedCount    int      `json:"redacted_count"`
	StoredIDs        []string `json:"stored_ids,omitempty"`
	QuarantineNotes  []string `json:"quarantine_notes,omitempty"`
}

// AggregateOptions configures 14-30 day CWE/pattern blind-spot aggregation over ?mode=ro SQLite snapshots.
type AggregateOptions struct {
	Days                int        // Lookback window in days (1..365; default 30)
	Limit               int        // Max ranked clusters to return (default 10)
	Scope               string     // Optional hierarchical scope filter
	ScopeMode           scope.Mode // Scope matching mode (default: ancestors)
	RepoName            string     // Optional git_repo filter
	MaxSnippets         int        // Max own-repo known-good reference snippets per cluster (default 2)
	SkipReferenceLookup bool       // Skip AST snippet lookup if caller only wants raw clusters
	Now                 time.Time  // Optional deterministic clock for testing
}

// ReferenceSnippet represents a sanitized, verified known-good code chunk from the user's own AST-indexed repo.
type ReferenceSnippet struct {
	NodeID    string  `json:"node_id"`
	Repo      string  `json:"repo,omitempty"`
	Path      string  `json:"path"`
	Symbol    string  `json:"symbol,omitempty"`
	ChunkKind string  `json:"chunk_kind,omitempty"`
	StartLine int     `json:"start_line,omitempty"`
	EndLine   int     `json:"end_line,omitempty"`
	Scope     string  `json:"scope,omitempty"`
	Score     float64 `json:"score"`
	Reason    string  `json:"reason"`
	Content   string  `json:"content"`
}

// BlindSpotCluster aggregates recurring security chain findings for a (rule_id, cwe) pair.
type BlindSpotCluster struct {
	RuleID             string             `json:"rule_id"`
	CWE                string             `json:"cwe"`
	Count              int                `json:"count"`
	MaxSeverity        string             `json:"max_severity"`
	Score              float64            `json:"score"`
	Sessions           []string           `json:"sessions,omitempty"`
	Files              []string           `json:"files,omitempty"`
	SampleExplanations []string           `json:"sample_explanations,omitempty"`
	SampleRemediations []string           `json:"sample_remediations,omitempty"`
	FirstSeen          time.Time          `json:"first_seen"`
	LastSeen           time.Time          `json:"last_seen"`
	ReferenceSnippets  []ReferenceSnippet `json:"reference_snippets,omitempty"`
}

// DigestReport contains ranked recurring CWE/pattern blind spots over the requested sprint window.
type DigestReport struct {
	Days          int                `json:"days"`
	WindowStart   time.Time          `json:"window_start"`
	WindowEnd     time.Time          `json:"window_end"`
	Scope         string             `json:"scope,omitempty"`
	RepoName      string             `json:"repo_name,omitempty"`
	ReadOnly      bool               `json:"read_only"`
	TotalFindings int                `json:"total_findings"`
	Clusters      []BlindSpotCluster `json:"clusters"`
}

// LookupOptions configures own-repo known-good AST reference snippet retrieval.
type LookupOptions struct {
	RepoName    string
	Scope       string
	ScopeMode   scope.Mode
	MaxSnippets int
}
