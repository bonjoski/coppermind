package coverage

import (
	"errors"
	"time"

	"github.com/bonjoski/coppermind/pkg/scope"
)

// CoverageFormat identifies a supported local coverage profile format.
type CoverageFormat string

const (
	FormatAuto CoverageFormat = "auto"
	FormatGo   CoverageFormat = "go"   // `go test -coverprofile=cover.out ./...`
	FormatLCOV CoverageFormat = "lcov" // Jest/Vitest/pytest/cargo-llvm-cov/Swift/Gradle LCOV
)

const (
	// MaxProfileBytes caps ingested coverage profiles at 16 MiB fail-closed.
	MaxProfileBytes int64 = 16 * 1024 * 1024
	// MaxProfileRecords caps total non-empty parsed records per profile at 200,000.
	MaxProfileRecords = 200_000
	// MaxUncoveredLinesPerFile bounds persisted uncovered line arrays per file.
	MaxUncoveredLinesPerFile = 256
	// MaxLineNumber bounds parsed line numbers to prevent OOM from crafted ranges.
	MaxLineNumber = 1_000_000
	// MaxTotalInstrumentedLines bounds total tracked line entries per profile parse.
	MaxTotalInstrumentedLines = 2_000_000
	// MaxGoModBytes bounds go.mod reads inside os.OpenRoot.
	MaxGoModBytes int64 = 256 * 1024
)

var (
	ErrSymlinkRefused    = errors.New("coverage security violation: symlink refused fail-closed")
	ErrNonRegularFile    = errors.New("coverage security violation: non-regular file refused fail-closed")
	ErrProfileTooLarge   = errors.New("coverage security violation: profile exceeds 16 MiB limit")
	ErrTooManyRecords    = errors.New("coverage security violation: profile exceeds 200,000 record limit")
	ErrUnsafePath        = errors.New("coverage security violation: unsafe or escaping file path rejected fail-closed")
	ErrMalformedProfile  = errors.New("malformed coverage profile")
	ErrUnsupportedFormat = errors.New("unsupported coverage profile format (expected Go coverprofile or LCOV)")
	ErrInvalidBaseRef    = errors.New("invalid git base_ref")
	ErrDiffTruncated     = errors.New("git diff exceeded 2 MiB cap; diff-line coverage refused fail-closed")
)

// FileCoverage holds per-file coverage metrics and bounded uncovered line numbers.
type FileCoverage struct {
	RelPath         string `json:"rel_path"`
	StatementsHit   int    `json:"statements_hit,omitempty"`
	StatementsTotal int    `json:"statements_total,omitempty"`
	LinesHit        int    `json:"lines_hit"`
	LinesTotal      int    `json:"lines_total"`
	UncoveredLines  []int  `json:"uncovered_lines,omitempty"`
}

// ParsedFile holds full per-line hit counts in memory alongside bounded FileCoverage.
type ParsedFile struct {
	Summary  FileCoverage
	LineHits map[int]int
}

// ParsedProfile is the deterministic in-memory representation of a parsed coverage profile.
type ParsedProfile struct {
	Format          CoverageFormat
	TotalLinesHit   int
	TotalLinesTotal int
	TotalLinePct    float64
	ContentSHA256   string
	Files           []FileCoverage
	FileMap         map[string]*ParsedFile
}

// ParseOptions configures confined profile parsing and path canonicalization.
type ParseOptions struct {
	Format     CoverageFormat
	RepoRoot   string
	ModulePath string
	MaxBytes   int64
	MaxRecords int
}

// CoverageSnapshot represents a persisted or computed coverage snapshot with deltas.
type CoverageSnapshot struct {
	ID               string         `json:"id"`
	Scope            string         `json:"scope"`
	RepoRootSHA256   string         `json:"repo_root_sha256"`
	CommitSHA        string         `json:"commit_sha"`
	BaseRef          string         `json:"base_ref,omitempty"`
	Format           CoverageFormat `json:"format"`
	IsBaseline       bool           `json:"is_baseline"`
	TotalLinesHit    int            `json:"total_lines_hit"`
	TotalLinesTotal  int            `json:"total_lines_total"`
	TotalLinePct     float64        `json:"total_line_pct"`
	DeltaVsPrevPct   *float64       `json:"delta_vs_prev_pct"`
	DeltaVsBasePct   *float64       `json:"delta_vs_base_pct"`
	DiffLinesTotal   int            `json:"diff_lines_total"`
	DiffLinesCovered int            `json:"diff_lines_covered"`
	DiffLinePct      *float64       `json:"diff_line_pct"`
	ContentSHA256    string         `json:"content_sha256,omitempty"`
	Files            []FileCoverage `json:"files,omitempty"`
	CreatedAt        time.Time      `json:"created_at"`
}

// IngestOptions configures local coverage ingestion.
type IngestOptions struct {
	Scope         string
	RepoRoot      string
	CommitSHA     string
	BaseRef       string
	Format        CoverageFormat
	IsBaseline    bool
	ResetBaseline bool
	ConfirmReset  bool
}

// IngestResult summarizes an ingested coverage snapshot and baseline metadata.
type IngestResult struct {
	Snapshot            CoverageSnapshot `json:"snapshot"`
	HasExplicitBaseline bool             `json:"has_explicit_baseline"`
	BaselineCommitSHA   string           `json:"baseline_commit_sha,omitempty"`
	BaselineLinePct     *float64         `json:"baseline_line_pct,omitempty"`
	BaselineCreatedAt   *time.Time       `json:"baseline_created_at,omitempty"`
	FilesRecorded       int              `json:"files_recorded"`
}

// SummaryOptions configures read-only coverage summary and diff queries.
type SummaryOptions struct {
	Scope          string
	ScopeMode      scope.Mode
	AllowScope     func(string) bool
	RepoRoot       string
	RepoRootSHA256 string
	BaseRef        string
	ProfilePath    string
	Format         CoverageFormat
	Limit          int
}

// CoverageSummary reports latest coverage metrics, deltas vs. baseline/prev, and diff-line coverage.
type CoverageSummary struct {
	Scope               string             `json:"scope"`
	ScopeMode           string             `json:"scope_mode"`
	RepoRootSHA256      string             `json:"repo_root_sha256,omitempty"`
	SnapshotsCount      int                `json:"snapshots_count"`
	HasExplicitBaseline bool               `json:"has_explicit_baseline"`
	BaselineCommitSHA   string             `json:"baseline_commit_sha,omitempty"`
	BaselineLinePct     *float64           `json:"baseline_line_pct,omitempty"`
	BaselineCreatedAt   *time.Time         `json:"baseline_created_at,omitempty"`
	Latest              *CoverageSnapshot  `json:"latest,omitempty"`
	Recent              []CoverageSnapshot `json:"recent,omitempty"`
}
