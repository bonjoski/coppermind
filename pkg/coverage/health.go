package coverage

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

const (
	// MetricStatusAvailable indicates a scorecard metric has grounded data.
	MetricStatusAvailable = "available"
	// MetricStatusUnavailable indicates a missing baseline or empty denominator (never emits fake 0%).
	MetricStatusUnavailable = "unavailable"

	// TargetConversionRatePct is the longitudinal target for Finding-to-Test Conversion Rate (>=90%).
	TargetConversionRatePct = 90.0
	// TargetDiffLineCoveragePct is the longitudinal target for rolling Diff-Line Coverage (>=85%).
	TargetDiffLineCoveragePct = 85.0

	diffLineTrendWindow     = 10
	maxHealthTestFilesWalk  = 2000
	maxHealthDirEntriesWalk = 20000
	maxHealthObsScanLimit   = 10000
)

// TestHealthOptions configures read-only longitudinal test-maturity scorecard computation.
type TestHealthOptions struct {
	Scope          string
	ScopeMode      scope.Mode
	AllowScope     func(string) bool
	RepoRoot       string
	RepoRootSHA256 string
}

// AdversarialTestMix summarizes static adversarial test coverage traits and deltas since baseline.
type AdversarialTestMix struct {
	Status                      string   `json:"status"` // available | unavailable
	TotalTestFiles              int      `json:"total_test_files"`
	AdversarialTestFiles        int      `json:"adversarial_test_files"`
	FuzzTestFiles               int      `json:"fuzz_test_files"`
	NegativeAssertionFiles      int      `json:"negative_assertion_files"`
	RaceTestedFiles             int      `json:"race_tested_files"`
	TableDrivenFiles            int      `json:"table_driven_files"`
	AdversarialSharePct         *float64 `json:"adversarial_share_pct"`
	DeltaStatus                 string   `json:"delta_status"` // available | unavailable
	AdversarialAddedSinceBase   *int     `json:"adversarial_added_since_baseline"`
	FuzzAddedSinceBase          *int     `json:"fuzz_added_since_baseline"`
	NegativeAddedSinceBase      *int     `json:"negative_added_since_baseline"`
	RaceAddedSinceBase          *int     `json:"race_added_since_baseline"`
	ProofVerifiedTestFiles      int      `json:"proof_verified_test_files"`
	ProofVerifiedAddedSinceBase *int     `json:"proof_verified_added_since_baseline"`
}

// TestHealthScorecard captures the per-repo longitudinal test-maturity metrics from local SQLite WAL.
type TestHealthScorecard struct {
	Scope     string `json:"scope"`
	ScopeMode string `json:"scope_mode"`

	ResolvedCritHighCount int `json:"resolved_crit_high_count"`
	VerifiedProofCount    int `json:"verified_proof_count"`
	WaivedProofCount      int `json:"waived_proof_count"`
	MissingProofCount     int `json:"missing_proof_count"`
	InvalidProofCount     int `json:"invalid_proof_count"`

	ConversionRateStatus string   `json:"conversion_rate_status"` // available | unavailable
	ConversionRatePct    *float64 `json:"conversion_rate_pct"`
	ConversionTargetPct  float64  `json:"conversion_target_pct"`

	WaiverRateStatus string   `json:"waiver_rate_status"` // available | unavailable
	WaiverRatePct    *float64 `json:"waiver_rate_pct"`

	TotalPatternClusters     int      `json:"total_pattern_clusters"`
	RecurringPatternClusters int      `json:"recurring_pattern_clusters"`
	RecurrenceRateStatus     string   `json:"recurrence_rate_status"` // available | unavailable
	RecurrenceRatePct        *float64 `json:"recurrence_rate_pct"`

	SnapshotsCount             int        `json:"snapshots_count"`
	HasExplicitBaseline        bool       `json:"has_explicit_baseline"`
	BaselineCommitSHA          string     `json:"baseline_commit_sha,omitempty"`
	BaselineCreatedAt          *time.Time `json:"baseline_created_at,omitempty"`
	BaselineTotalLinePct       *float64   `json:"baseline_total_line_pct"`
	LatestCommitSHA            string     `json:"latest_commit_sha,omitempty"`
	LatestCreatedAt            *time.Time `json:"latest_created_at,omitempty"`
	LatestTotalLinePct         *float64   `json:"latest_total_line_pct"`
	OverallCoverageDeltaStatus string     `json:"overall_coverage_delta_status"` // available | unavailable
	OverallCoverageDeltaPct    *float64   `json:"overall_coverage_delta_pct"`

	LatestDiffLinePct        *float64 `json:"latest_diff_line_pct"`
	DiffLineTrendStatus      string   `json:"diff_line_trend_status"` // available | unavailable
	DiffLineTrendMedianPct   *float64 `json:"diff_line_trend_median_pct"`
	DiffLineTrendSampleCount int      `json:"diff_line_trend_sample_count"`
	DiffLineTargetPct        float64  `json:"diff_line_target_pct"`

	AdversarialTestMix AdversarialTestMix `json:"adversarial_test_mix"`
}

// NewUnavailableTestHealthScorecard returns a clean zero-baseline scorecard with all delta/rate
// metrics explicitly marked unavailable (used for uninitialized vaults without creating DB files).
func NewUnavailableTestHealthScorecard(scopeStr string, mode scope.Mode) *TestHealthScorecard {
	normScope, err := scope.Normalize(scopeStr)
	if err != nil {
		normScope = ""
	}
	effMode := mode
	if effMode == "" {
		effMode = scope.ModeExact
	}
	return &TestHealthScorecard{
		Scope:                      normScope,
		ScopeMode:                  string(effMode),
		ConversionRateStatus:       MetricStatusUnavailable,
		ConversionTargetPct:        TargetConversionRatePct,
		WaiverRateStatus:           MetricStatusUnavailable,
		RecurrenceRateStatus:       MetricStatusUnavailable,
		OverallCoverageDeltaStatus: MetricStatusUnavailable,
		DiffLineTrendStatus:        MetricStatusUnavailable,
		DiffLineTargetPct:          TargetDiffLineCoveragePct,
		AdversarialTestMix: AdversarialTestMix{
			Status:      MetricStatusUnavailable,
			DeltaStatus: MetricStatusUnavailable,
		},
	}
}

// ComputeTestHealth computes the scoped Test-Maturity Scorecard read-only from observations,
// finding_test_proofs, coverage_snapshots, and optional confined os.Root repo test inspection.
func ComputeTestHealth(ctx context.Context, store brain.MemoryStore, opts TestHealthOptions) (*TestHealthScorecard, error) {
	if store == nil {
		return nil, fmt.Errorf("memory store is required")
	}

	normScope, effectiveMode, repoRoot, repoSHA, err := resolveGapAuditScope(ctx, opts.Scope, opts.ScopeMode, opts.RepoRoot, opts.AllowScope)
	if err != nil {
		return nil, err
	}
	if effectiveMode == scope.ModeExact && strings.TrimSpace(opts.RepoRootSHA256) != "" {
		repoSHA = strings.TrimSpace(opts.RepoRootSHA256)
	}

	sc := NewUnavailableTestHealthScorecard(normScope, effectiveMode)

	items, _, err := loadFilteredResolvedCritHigh(ctx, store, normScope, effectiveMode, opts.AllowScope, maxHealthObsScanLimit, false, nil)
	if err != nil {
		return nil, err
	}

	obsIDs := collectGapObservationIDs(items)
	proofMap, err := loadTestProofMap(ctx, store, normScope, effectiveMode, opts.AllowScope, obsIDs)
	if err != nil {
		return nil, err
	}

	sc.ResolvedCritHighCount = len(items)
	for _, it := range items {
		st := lenses.TestProofStatusMissing
		if rec, ok := proofMap[it.obs.ID]; ok {
			st = rec.Status
		}
		switch st {
		case lenses.TestProofStatusVerified:
			sc.VerifiedProofCount++
		case lenses.TestProofStatusWaived:
			sc.WaivedProofCount++
		case "invalid":
			sc.InvalidProofCount++
		default:
			sc.MissingProofCount++
		}
	}

	conversionDenom := sc.ResolvedCritHighCount - sc.WaivedProofCount
	if conversionDenom > 0 {
		pct := roundTwoDecimals(100.0 * float64(sc.VerifiedProofCount) / float64(conversionDenom))
		sc.ConversionRateStatus = MetricStatusAvailable
		sc.ConversionRatePct = &pct
	}
	if sc.ResolvedCritHighCount > 0 {
		wPct := roundTwoDecimals(100.0 * float64(sc.WaivedProofCount) / float64(sc.ResolvedCritHighCount))
		sc.WaiverRateStatus = MetricStatusAvailable
		sc.WaiverRatePct = &wPct
	}

	clusters := clusterGapObservations(items)
	sc.TotalPatternClusters = len(clusters)
	for _, cl := range clusters {
		distinctRuns := make(map[string]struct{}, len(cl.items))
		for _, it := range cl.items {
			distinctRuns[observationCommitOrDiffKey(it.obs)] = struct{}{}
		}
		if len(distinctRuns) > 1 {
			sc.RecurringPatternClusters++
		}
	}
	if sc.TotalPatternClusters > 0 {
		recPct := roundTwoDecimals(100.0 * float64(sc.RecurringPatternClusters) / float64(sc.TotalPatternClusters))
		sc.RecurrenceRateStatus = MetricStatusAvailable
		sc.RecurrenceRatePct = &recPct
	}

	baselineSnap, err := populateScorecardCoverage(ctx, store, normScope, effectiveMode, repoSHA, opts.AllowScope, sc)
	if err != nil {
		return nil, err
	}

	sc.AdversarialTestMix = computeAdversarialTestMix(ctx, repoRoot, baselineSnap, proofMap)
	return sc, nil
}

func observationCommitOrDiffKey(obs *brain.MemoryNode) string {
	if obs == nil {
		return ""
	}
	if obs.Metadata != nil {
		if c := strings.TrimSpace(obs.Metadata["commit_sha"]); c != "" {
			return "commit:" + c
		}
		if d := strings.TrimSpace(obs.Metadata["diff_sha256"]); d != "" {
			return "diff:" + d
		}
		if t := strings.TrimSpace(obs.Metadata["target_sha256"]); t != "" {
			return "target:" + t
		}
	}
	if obs.ID != "" {
		return "obs:" + obs.ID
	}
	return "dedup:" + strings.TrimSpace(obs.DedupHash)
}

func populateScorecardCoverage(
	ctx context.Context,
	store brain.MemoryStore,
	normScope string,
	effectiveMode scope.Mode,
	repoSHA string,
	allowScope func(string) bool,
	sc *TestHealthScorecard,
) (*storage.CoverageSnapshotRecord, error) {
	covStore, ok := store.(storage.CoverageStore)
	if !ok {
		return nil, nil
	}

	rawSnaps, err := covStore.ListCoverageSnapshots(ctx, storage.CoverageQueryFilter{
		Scope:          normScope,
		ScopeMode:      effectiveMode,
		RepoRootSHA256: repoSHA,
		Limit:          200,
	})
	if err != nil {
		return nil, err
	}

	snaps := make([]storage.CoverageSnapshotRecord, 0, len(rawSnaps))
	for _, s := range rawSnaps {
		if allowScope != nil && !allowScope(s.Scope) {
			continue
		}
		if effectiveMode != scope.ModeAll && !scope.Matches(s.Scope, normScope, effectiveMode) {
			continue
		}
		snaps = append(snaps, s)
	}
	sc.SnapshotsCount = len(snaps)
	if len(snaps) == 0 {
		return nil, nil
	}

	latest := snaps[0]
	sc.LatestCommitSHA = latest.CommitSHA
	lt := latest.CreatedAt
	sc.LatestCreatedAt = &lt
	latestPct := roundTwoDecimals(latest.TotalLinePct)
	sc.LatestTotalLinePct = &latestPct
	if latest.DiffLinePct != nil {
		dp := roundTwoDecimals(*latest.DiffLinePct)
		sc.LatestDiffLinePct = &dp
	}

	diffSamples := make([]float64, 0, diffLineTrendWindow)
	for _, s := range snaps {
		if s.DiffLinePct == nil {
			continue
		}
		diffSamples = append(diffSamples, *s.DiffLinePct)
		if len(diffSamples) >= diffLineTrendWindow {
			break
		}
	}
	if len(diffSamples) > 0 {
		med, hasMed := computeMedianFloat64(diffSamples)
		if hasMed {
			m := roundTwoDecimals(med)
			sc.DiffLineTrendStatus = MetricStatusAvailable
			sc.DiffLineTrendMedianPct = &m
			sc.DiffLineTrendSampleCount = len(diffSamples)
		}
	}

	var baselineSnap *storage.CoverageSnapshotRecord
	targetScope := latest.Scope
	targetRepoSHA := latest.RepoRootSHA256
	if repoSHA != "" {
		targetScope = normScope
		targetRepoSHA = repoSHA
	}
	b, bErr := covStore.GetBaselineCoverageSnapshot(ctx, targetScope, targetRepoSHA)
	if bErr != nil {
		return nil, bErr
	}
	if b != nil && b.IsBaseline &&
		(allowScope == nil || allowScope(b.Scope)) &&
		(effectiveMode == scope.ModeAll || scope.Matches(b.Scope, normScope, effectiveMode)) {
		baselineSnap = b
	}
	if baselineSnap == nil {
		for i := range snaps {
			if snaps[i].IsBaseline && snaps[i].Scope == targetScope && snaps[i].RepoRootSHA256 == targetRepoSHA {
				cp := snaps[i]
				baselineSnap = &cp
				break
			}
		}
	}

	if baselineSnap != nil {
		sc.HasExplicitBaseline = true
		sc.BaselineCommitSHA = baselineSnap.CommitSHA
		bt := baselineSnap.CreatedAt
		sc.BaselineCreatedAt = &bt
		bp := roundTwoDecimals(baselineSnap.TotalLinePct)
		sc.BaselineTotalLinePct = &bp

		delta := roundTwoDecimals(latest.TotalLinePct - baselineSnap.TotalLinePct)
		sc.OverallCoverageDeltaStatus = MetricStatusAvailable
		sc.OverallCoverageDeltaPct = &delta
	}

	return baselineSnap, nil
}

func computeAdversarialTestMix(
	ctx context.Context,
	repoRoot string,
	baselineSnap *storage.CoverageSnapshotRecord,
	proofMap map[string]storage.TestProofRecord,
) AdversarialTestMix {
	mix := AdversarialTestMix{
		Status:      MetricStatusUnavailable,
		DeltaStatus: MetricStatusUnavailable,
	}

	verifiedFiles := make(map[string]struct{})
	verifiedSinceBase := make(map[string]struct{})
	verifiedFuzzFiles := make(map[string]struct{})
	verifiedFuzzSinceBase := make(map[string]struct{})

	for _, rec := range proofMap {
		if rec.Status != lenses.TestProofStatusVerified {
			continue
		}
		testFile, testFunc := splitProofTestRef(rec.TestRef)
		if testFile == "" {
			continue
		}
		verifiedFiles[testFile] = struct{}{}
		isFuzzFunc := strings.HasPrefix(testFunc, "Fuzz")
		if isFuzzFunc {
			verifiedFuzzFiles[testFile] = struct{}{}
		}
		if baselineSnap != nil && !rec.CreatedAt.Before(baselineSnap.CreatedAt) {
			verifiedSinceBase[testFile] = struct{}{}
			if isFuzzFunc {
				verifiedFuzzSinceBase[testFile] = struct{}{}
			}
		}
	}
	mix.ProofVerifiedTestFiles = len(verifiedFiles)
	if baselineSnap != nil {
		cnt := len(verifiedSinceBase)
		mix.ProofVerifiedAddedSinceBase = &cnt
	}

	if strings.TrimSpace(repoRoot) == "" {
		return mix
	}

	rootFS, err := lenses.OpenRepoRootFS(repoRoot)
	if err != nil {
		return mix
	}
	defer rootFS.Close()

	testTraitsByFile := walkRepoTestTraits(rootFS)
	mix.Status = MetricStatusAvailable
	mix.TotalTestFiles = len(testTraitsByFile)
	for _, traits := range testTraitsByFile {
		if traits.fuzz {
			mix.FuzzTestFiles++
		}
		if traits.negative {
			mix.NegativeAssertionFiles++
		}
		if traits.race {
			mix.RaceTestedFiles++
		}
		if traits.tableDriven {
			mix.TableDrivenFiles++
		}
		if traits.fuzz || traits.negative || traits.race {
			mix.AdversarialTestFiles++
		}
	}
	if mix.TotalTestFiles > 0 {
		share := roundTwoDecimals(100.0 * float64(mix.AdversarialTestFiles) / float64(mix.TotalTestFiles))
		mix.AdversarialSharePct = &share
	}

	if baselineSnap == nil {
		return mix
	}

	addedAdversarial := make(map[string]struct{})
	addedFuzz := make(map[string]struct{})
	addedNeg := make(map[string]struct{})
	addedRace := make(map[string]struct{})

	gitDeltaAttempted := false
	gitDeltaOK := false
	if baseSHA := strings.TrimSpace(baselineSnap.CommitSHA); baseSHA != "" && ValidateBaseRef(baseSHA) == nil {
		gitInfo := DetectGitRepo(ctx, repoRoot)
		if gitInfo.IsGit {
			gitDeltaAttempted = true
			gitCtx, cancel := context.WithTimeout(ctx, lenses.GitDiffTimeout)
			_, _, revErr := lenses.RunHardenedGit(gitCtx, repoRoot, "rev-parse", "--verify", baseSHA+"^{commit}")
			if revErr == nil {
				diffText, truncated, dErr := lenses.RunHardenedGit(
					gitCtx,
					repoRoot,
					"diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
					baseSHA, "--",
					"*_test.*", "*.test.*", "*.spec.*", "test_*.py", "*_test.py", "*Test.*", "*Tests.*", "tests/**",
				)
				if dErr == nil && !truncated {
					gitDeltaOK = true
					addedByFile := ParseUnifiedDiffAddedTextByTestFile(diffText)
					for relPath, addedText := range addedByFile {
						ts := classifyTraitFlags(lenses.DetectTestPatterns(addedText))
						if ts.fuzz {
							addedFuzz[relPath] = struct{}{}
							addedAdversarial[relPath] = struct{}{}
						}
						if ts.negative {
							addedNeg[relPath] = struct{}{}
							addedAdversarial[relPath] = struct{}{}
						}
						if ts.race {
							addedRace[relPath] = struct{}{}
							addedAdversarial[relPath] = struct{}{}
						}
					}
				}
			}
			cancel()
		}
	}

	// Merge traits from verified Round-2 regression proofs added on or after baseline adoption.
	for relPath := range verifiedSinceBase {
		if _, ok := verifiedFuzzSinceBase[relPath]; ok {
			addedFuzz[relPath] = struct{}{}
			addedAdversarial[relPath] = struct{}{}
		}
		if traits, ok := testTraitsByFile[relPath]; ok {
			if traits.fuzz {
				addedFuzz[relPath] = struct{}{}
			}
			if traits.negative {
				addedNeg[relPath] = struct{}{}
			}
			if traits.race {
				addedRace[relPath] = struct{}{}
			}
			if traits.fuzz || traits.negative || traits.race {
				addedAdversarial[relPath] = struct{}{}
			}
		}
	}

	if !gitDeltaAttempted || gitDeltaOK || len(verifiedSinceBase) > 0 {
		mix.DeltaStatus = MetricStatusAvailable
		advCnt := len(addedAdversarial)
		fuzzCnt := len(addedFuzz)
		negCnt := len(addedNeg)
		raceCnt := len(addedRace)
		mix.AdversarialAddedSinceBase = &advCnt
		mix.FuzzAddedSinceBase = &fuzzCnt
		mix.NegativeAddedSinceBase = &negCnt
		mix.RaceAddedSinceBase = &raceCnt
	}

	return mix
}

type testTraitFlags struct {
	fuzz        bool
	negative    bool
	race        bool
	tableDriven bool
}

func classifyTraitFlags(traits []string) testTraitFlags {
	var f testTraitFlags
	for _, tr := range traits {
		switch tr {
		case "fuzz":
			f.fuzz = true
		case "negative_error_check":
			f.negative = true
		case "race_safe":
			f.race = true
		case "table_driven":
			f.tableDriven = true
		}
	}
	return f
}

func walkRepoTestTraits(rootFS *os.Root) map[string]testTraitFlags {
	out := make(map[string]testTraitFlags)
	if rootFS == nil {
		return out
	}

	visitedEntries := 0
	_ = fs.WalkDir(rootFS.FS(), ".", func(relPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		visitedEntries++
		if visitedEntries > maxHealthDirEntriesWalk || len(out) >= maxHealthTestFilesWalk {
			return fs.SkipAll
		}
		if relPath == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			switch strings.ToLower(path.Base(relPath)) {
			case ".git", "node_modules", "vendor", ".venv", "venv", "target", "dist", "build", ".next", ".cache":
				return fs.SkipDir
			}
			return nil
		}
		clean := lenses.CanonicalizeRepoRelPath(relPath)
		if clean == "" || !lenses.IsAllowlistedTestFile(clean) {
			return nil
		}
		content, ok := lenses.ReadBoundedRegularFile(rootFS, clean, lenses.MaxTestFileInspectBytes)
		if !ok {
			return nil
		}
		out[clean] = classifyTraitFlags(lenses.DetectTestPatterns(content))
		return nil
	})
	return out
}

func splitProofTestRef(ref string) (filePath, funcName string) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "", ""
	}
	parts := strings.SplitN(trimmed, ":", 2)
	clean := lenses.CanonicalizeRepoRelPath(parts[0])
	if clean == "" {
		return "", ""
	}
	if len(parts) == 2 {
		funcName = strings.TrimSpace(parts[1])
	}
	return clean, funcName
}

// FormatTestHealthSummary renders a concise, deterministic text block for CLI and MCP status surfaces.
func FormatTestHealthSummary(sc *TestHealthScorecard) string {
	if sc == nil {
		return ""
	}
	scopeLabel := sc.Scope
	if scopeLabel == "" {
		scopeLabel = "global"
	}

	convStr := MetricStatusUnavailable
	if sc.ConversionRatePct != nil {
		convStr = fmt.Sprintf("%.2f%% (%d/%d verified; target >=%.0f%%)",
			*sc.ConversionRatePct, sc.VerifiedProofCount, sc.ResolvedCritHighCount-sc.WaivedProofCount, sc.ConversionTargetPct)
	}

	waiverStr := MetricStatusUnavailable
	if sc.WaiverRatePct != nil {
		waiverStr = fmt.Sprintf("%.2f%% (%d/%d waived)", *sc.WaiverRatePct, sc.WaivedProofCount, sc.ResolvedCritHighCount)
	}

	recStr := MetricStatusUnavailable
	if sc.RecurrenceRatePct != nil {
		recStr = fmt.Sprintf("%.2f%% (%d/%d recurring clusters)", *sc.RecurrenceRatePct, sc.RecurringPatternClusters, sc.TotalPatternClusters)
	}

	covDeltaStr := MetricStatusUnavailable + " (ingest a --baseline snapshot)"
	if sc.OverallCoverageDeltaStatus == MetricStatusAvailable && sc.OverallCoverageDeltaPct != nil && sc.BaselineTotalLinePct != nil && sc.LatestTotalLinePct != nil {
		covDeltaStr = fmt.Sprintf("%+.2f pp (%.2f%% -> %.2f%%; baseline %s)",
			*sc.OverallCoverageDeltaPct, *sc.BaselineTotalLinePct, *sc.LatestTotalLinePct, nonEmptyOrNA(sc.BaselineCommitSHA))
	}

	diffTrendStr := MetricStatusUnavailable
	if sc.DiffLineTrendStatus == MetricStatusAvailable && sc.DiffLineTrendMedianPct != nil {
		latestDiff := "n/a"
		if sc.LatestDiffLinePct != nil {
			latestDiff = fmt.Sprintf("%.2f%%", *sc.LatestDiffLinePct)
		}
		diffTrendStr = fmt.Sprintf("median %.2f%% over %d snapshot(s) (latest %s; target >=%.0f%%)",
			*sc.DiffLineTrendMedianPct, sc.DiffLineTrendSampleCount, latestDiff, sc.DiffLineTargetPct)
	}

	mix := sc.AdversarialTestMix
	advStr := MetricStatusUnavailable
	if mix.Status == MetricStatusAvailable {
		shareStr := "n/a"
		if mix.AdversarialSharePct != nil {
			shareStr = fmt.Sprintf("%.2f%%", *mix.AdversarialSharePct)
		}
		deltaPart := "delta=" + MetricStatusUnavailable
		if mix.DeltaStatus == MetricStatusAvailable && mix.AdversarialAddedSinceBase != nil {
			deltaPart = fmt.Sprintf("+%d since baseline (fuzz:+%d neg:+%d race:+%d)",
				*mix.AdversarialAddedSinceBase, derefInt(mix.FuzzAddedSinceBase), derefInt(mix.NegativeAddedSinceBase), derefInt(mix.RaceAddedSinceBase))
		}
		advStr = fmt.Sprintf("%d/%d test file(s) (%s; fuzz:%d neg:%d race:%d; %s; proof_files:%d)",
			mix.AdversarialTestFiles, mix.TotalTestFiles, shareStr,
			mix.FuzzTestFiles, mix.NegativeAssertionFiles, mix.RaceTestedFiles, deltaPart, mix.ProofVerifiedTestFiles)
	} else if mix.ProofVerifiedTestFiles > 0 {
		advStr = fmt.Sprintf("%s on disk (proof_verified_files=%d)", MetricStatusUnavailable, mix.ProofVerifiedTestFiles)
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Test-Maturity Scorecard (scope=%s, mode=%s):\n", scopeLabel, sc.ScopeMode))
	sb.WriteString(fmt.Sprintf("• Finding-to-Test Conversion Rate : %s\n", convStr))
	sb.WriteString(fmt.Sprintf("• Waiver Rate                     : %s\n", waiverStr))
	sb.WriteString(fmt.Sprintf("• Pattern Recurrence Rate         : %s\n", recStr))
	sb.WriteString(fmt.Sprintf("• Overall Coverage Delta          : %s\n", covDeltaStr))
	sb.WriteString(fmt.Sprintf("• Diff-Line Coverage Trend        : %s\n", diffTrendStr))
	sb.WriteString(fmt.Sprintf("• Adversarial Test Mix            : %s\n", advStr))
	return sb.String()
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func nonEmptyOrNA(s string) string {
	if strings.TrimSpace(s) == "" {
		return "n/a"
	}
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
