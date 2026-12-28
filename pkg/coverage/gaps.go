package coverage

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
	"github.com/bonjoski/coppermind/pkg/storage"
)

const (
	defaultTestGapsLimit = 20
	maxTestGapsLimit     = 100
	maxGapObsScanLimit   = 10000
	briefHotspotObsLimit = 200
)

// TestGapsOptions configures a recurring-class regression test gap audit.
type TestGapsOptions struct {
	Scope          string
	ScopeMode      scope.Mode
	AllowScope     func(string) bool
	RepoRoot       string
	Limit          int
	IncludeCovered bool
}

// FindingProofSummary summarizes the verification state of one resolved CRIT/HIGH observation.
type FindingProofSummary struct {
	ObservationID string `json:"observation_id"`
	Severity      string `json:"severity"`
	SourcePath    string `json:"source_path,omitempty"`
	ProofStatus   string `json:"proof_status"` // verified|waived|missing|invalid
	TestRef       string `json:"test_ref,omitempty"`
	WaiverReason  string `json:"waiver_reason,omitempty"`
}

// GapFileMetric joins per-file coverage metrics and paired-test resilience traits for a hotspot file.
type GapFileMetric struct {
	RelPath         string   `json:"rel_path"`
	LinesHit        int      `json:"lines_hit"`
	LinesTotal      int      `json:"lines_total"`
	LinePct         *float64 `json:"line_pct,omitempty"`
	BelowMedian     bool     `json:"below_median,omitempty"`
	PairedTestPath  string   `json:"paired_test_path,omitempty"`
	PairedTestFound bool     `json:"paired_test_found"`
	DetectedTraits  []string `json:"detected_traits,omitempty"`
}

// TestGapCluster represents one risk-weighted recurring (or unproved CRITICAL) finding cluster.
type TestGapCluster struct {
	Scope              string                `json:"scope"`
	PatternKey         string                `json:"pattern_key"`
	Occurrences        int                   `json:"occurrences"`
	CriticalCount      int                   `json:"critical_count"`
	HighCount          int                   `json:"high_count"`
	VerifiedProofCount int                   `json:"verified_proof_count"`
	WaivedProofCount   int                   `json:"waived_proof_count"`
	MissingProofCount  int                   `json:"missing_proof_count"`
	InvalidProofCount  int                   `json:"invalid_proof_count"`
	ExpectedTraits     []string              `json:"expected_traits,omitempty"`
	ObservedTraits     []string              `json:"observed_traits,omitempty"`
	MissingTraits      []string              `json:"missing_traits,omitempty"`
	GapReasons         []string              `json:"gap_reasons,omitempty"`
	SourceFiles        []string              `json:"source_files,omitempty"`
	FileMetrics        []GapFileMetric       `json:"file_metrics,omitempty"`
	LowestCoveragePct  *float64              `json:"lowest_coverage_pct,omitempty"`
	RiskScore          float64               `json:"risk_score"`
	Recommendation     string                `json:"recommendation"`
	Findings           []FindingProofSummary `json:"findings,omitempty"`
}

// TestGapsReport summarizes the scoped recurring-class test gap audit.
type TestGapsReport struct {
	Scope                 string           `json:"scope"`
	ScopeMode             string           `json:"scope_mode"`
	ScannedObservations   int              `json:"scanned_observations"`
	TotalClusters         int              `json:"total_clusters"`
	EligibleClusters      int              `json:"eligible_clusters"`
	GapClustersCount      int              `json:"gap_clusters_count"`
	CoverageAvailable     bool             `json:"coverage_available"`
	CoverageSnapshotID    string           `json:"coverage_snapshot_id,omitempty"`
	RepoMedianCoveragePct *float64         `json:"repo_median_coverage_pct,omitempty"`
	Gaps                  []TestGapCluster `json:"gaps"`
}

// BriefHotspotOptions configures fast bounded hotspot lookup for brief Slot 4.
type BriefHotspotOptions struct {
	Scope          string
	ScopeMode      scope.Mode
	AllowScope     func(string) bool
	RepoRoot       string
	RepoRootSHA256 string
	TouchedFiles   []string
}

// BriefTestGapHotspot identifies the single highest-risk recurring test gap on a touched file.
type BriefTestGapHotspot struct {
	Scope             string   `json:"scope"`
	FilePath          string   `json:"file_path"`
	PatternKey        string   `json:"pattern_key"`
	Occurrences       int      `json:"occurrences"`
	CriticalCount     int      `json:"critical_count"`
	HighCount         int      `json:"high_count"`
	MissingProofCount int      `json:"missing_proof_count"`
	UnverifiedCount   int      `json:"unverified_count"`
	FileCoveragePct   *float64 `json:"file_coverage_pct,omitempty"`
	RepoMedianPct     *float64 `json:"repo_median_pct,omitempty"`
	BelowMedian       bool     `json:"below_median"`
	RiskScore         float64  `json:"risk_score"`
}

type traitExpectation struct {
	expectedLabels []string
	requireAnyOf   []string
	requireAllOf   []string
}

var patternTraitExpectations = map[string]traitExpectation{
	"path-traversal":         {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"symlink-toctou":         {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"command-injection":      {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"sql-injection":          {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"ssrf":                   {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"prompt-injection":       {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"xss-injection":          {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"unsafe-deserialization": {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"resource-exhaustion":    {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"sandbox-escape":         {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"cross-os-path":          {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"input-validation":       {expectedLabels: []string{"fuzz|negative_error_check"}, requireAnyOf: []string{"fuzz", "negative_error_check"}},
	"hardcoded-secret":       {expectedLabels: []string{"negative_error_check"}, requireAllOf: []string{"negative_error_check"}},
	"concurrency-race":       {expectedLabels: []string{"race_safe"}, requireAllOf: []string{"race_safe"}},
	"differential-auth":      {expectedLabels: []string{"table_driven", "negative_error_check"}, requireAllOf: []string{"table_driven", "negative_error_check"}},
	"scope-leak":             {expectedLabels: []string{"table_driven", "negative_error_check"}, requireAllOf: []string{"table_driven", "negative_error_check"}},
	"crypto-verification":    {expectedLabels: []string{"table_driven", "negative_error_check"}, requireAllOf: []string{"table_driven", "negative_error_check"}},
	"merkle-integrity":       {expectedLabels: []string{"table_driven", "negative_error_check"}, requireAllOf: []string{"table_driven", "negative_error_check"}},
}

type scopeCoverageCache struct {
	snapshotID string
	medianPct  float64
	hasMedian  bool
	files      map[string]storage.CoverageFileMetricRecord
}

type gapObsItem struct {
	obs        *brain.MemoryNode
	obsScope   string
	patternKey string
	sourcePath string
	severity   string
}

type gapClusterAcc struct {
	scope       string
	patternKey  string
	items       []gapObsItem
	critCount   int
	highCount   int
	sourceFiles map[string]struct{}
}

// AuditTestGaps audits resolved CRITICAL/HIGH observations clustered by (scope, normalized_pattern_key),
// joining persisted finding_test_proofs, paired test resilience traits, and coverage_file_metrics.
func AuditTestGaps(ctx context.Context, store brain.MemoryStore, opts TestGapsOptions) (*TestGapsReport, error) {
	if store == nil {
		return nil, fmt.Errorf("memory store is required")
	}

	normScope, effectiveMode, repoRoot, repoSHA, err := resolveGapAuditScope(ctx, opts.Scope, opts.ScopeMode, opts.RepoRoot, opts.AllowScope)
	if err != nil {
		return nil, err
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = defaultTestGapsLimit
	}
	if limit > maxTestGapsLimit {
		limit = maxTestGapsLimit
	}

	items, scannedCount, err := loadFilteredResolvedCritHigh(ctx, store, normScope, effectiveMode, opts.AllowScope, maxGapObsScanLimit, true, nil)
	if err != nil {
		return nil, err
	}

	obsIDs := collectGapObservationIDs(items)
	proofMap, err := loadTestProofMap(ctx, store, normScope, effectiveMode, opts.AllowScope, obsIDs)
	if err != nil {
		return nil, err
	}
	covByScope, latestCovSnap, err := loadCoverageByScope(ctx, store, normScope, effectiveMode, repoSHA, opts.AllowScope)
	if err != nil {
		return nil, err
	}

	clusters := clusterGapObservations(items)

	var rootFS *os.Root
	if repoRoot != "" {
		if r, rErr := lenses.OpenRepoRootFS(repoRoot); rErr == nil {
			rootFS = r
			defer rootFS.Close()
		}
	}
	pairedCache := make(map[string]lenses.PairedTestInspection)

	rep := &TestGapsReport{
		Scope:               normScope,
		ScopeMode:           string(effectiveMode),
		ScannedObservations: scannedCount,
		TotalClusters:       len(clusters),
		Gaps:                []TestGapCluster{},
	}
	if latestCovSnap != nil {
		rep.CoverageAvailable = true
		rep.CoverageSnapshotID = latestCovSnap.ID
		if scCov, ok := covByScope[latestCovSnap.Scope]; ok && scCov.hasMedian {
			m := roundTwoDecimals(scCov.medianPct)
			rep.RepoMedianCoveragePct = &m
		}
	}

	var evaluated []TestGapCluster
	for _, cl := range clusters {
		summaries, verifiedCnt, waivedCnt, missingCnt, invalidCnt := evaluateClusterProofs(cl.items, proofMap)

		// Eligible clusters: recurring (>=2 resolved CRIT/HIGH) OR single CRITICAL lacking verified/waived proof.
		isRecurring := len(cl.items) >= lenses.MinDistillClusterOccurrences
		isUnprovedCrit := cl.critCount >= 1 && (missingCnt+invalidCnt) > 0
		if !isRecurring && !isUnprovedCrit {
			continue
		}
		rep.EligibleClusters++

		srcList := sortedMapKeys(cl.sourceFiles)
		scCov := lookupScopeCoverage(covByScope, cl.scope)

		var (
			fileMetrics         []GapFileMetric
			observedTraitSet    = make(map[string]struct{})
			anySourceOnDisk     bool
			anyPairedTestFound  bool
			anyMissingPairedTst bool
			lowestCovPct        *float64
			anyBelowMedian      bool
			anyLowCov           bool
		)

		for _, src := range srcList {
			fm := GapFileMetric{RelPath: src}
			if scCov != nil {
				if rec, ok := scCov.files[src]; ok && rec.LinesTotal > 0 {
					pct := roundTwoDecimals(100.0 * float64(rec.LinesHit) / float64(rec.LinesTotal))
					fm.LinesHit = rec.LinesHit
					fm.LinesTotal = rec.LinesTotal
					fm.LinePct = &pct
					if scCov.hasMedian && pct < scCov.medianPct {
						fm.BelowMedian = true
						anyBelowMedian = true
					}
					if pct < 80.0 {
						anyLowCov = true
					}
					if lowestCovPct == nil || pct < *lowestCovPct {
						v := pct
						lowestCovPct = &v
					}
				}
			}

			if rootFS != nil {
				insp, cached := pairedCache[src]
				if !cached {
					insp = lenses.InspectPairedTestTraits(rootFS, src)
					pairedCache[src] = insp
				}
				if insp.SourceExists {
					anySourceOnDisk = true
				}
				fm.PairedTestPath = insp.PairedTestPath
				fm.PairedTestFound = insp.PairedTestFound
				fm.DetectedTraits = append([]string(nil), insp.Traits...)
				if insp.PairedTestFound {
					anyPairedTestFound = true
					for _, tr := range insp.Traits {
						observedTraitSet[tr] = struct{}{}
					}
				} else if insp.SourceExists && !lenses.IsAllowlistedTestFile(src) {
					anyMissingPairedTst = true
				}
			}
			fileMetrics = append(fileMetrics, fm)
		}

		expectedTraits, missingTraits := evaluateTraitGaps(cl.patternKey, observedTraitSet, anySourceOnDisk || anyPairedTestFound)
		observedTraits := sortedMapKeys(observedTraitSet)

		var gapReasons []string
		if missingCnt+invalidCnt > 0 {
			gapReasons = append(gapReasons, "missing_regression_proof")
		}
		if anyMissingPairedTst {
			gapReasons = append(gapReasons, "paired_test_missing")
		}
		for _, mt := range missingTraits {
			gapReasons = append(gapReasons, "missing_trait:"+mt)
		}
		if anyBelowMedian {
			gapReasons = append(gapReasons, "below_median_coverage")
		} else if anyLowCov {
			gapReasons = append(gapReasons, "low_coverage")
		}

		if len(gapReasons) == 0 && !opts.IncludeCovered {
			continue
		}

		riskScore := computeGapRiskScore(cl.critCount, cl.highCount, waivedCnt, missingCnt, invalidCnt, len(missingTraits), anyMissingPairedTst, lowestCovPct, anyBelowMedian)
		evaluated = append(evaluated, TestGapCluster{
			Scope:              cl.scope,
			PatternKey:         cl.patternKey,
			Occurrences:        len(cl.items),
			CriticalCount:      cl.critCount,
			HighCount:          cl.highCount,
			VerifiedProofCount: verifiedCnt,
			WaivedProofCount:   waivedCnt,
			MissingProofCount:  missingCnt,
			InvalidProofCount:  invalidCnt,
			ExpectedTraits:     expectedTraits,
			ObservedTraits:     observedTraits,
			MissingTraits:      missingTraits,
			GapReasons:         gapReasons,
			SourceFiles:        srcList,
			FileMetrics:        fileMetrics,
			LowestCoveragePct:  lowestCovPct,
			RiskScore:          riskScore,
			Recommendation:     buildGapRecommendation(cl.patternKey, missingCnt+invalidCnt, missingTraits, anyMissingPairedTst, lowestCovPct),
			Findings:           summaries,
		})
	}

	sort.Slice(evaluated, func(i, j int) bool {
		if evaluated[i].RiskScore != evaluated[j].RiskScore {
			return evaluated[i].RiskScore > evaluated[j].RiskScore
		}
		if evaluated[i].CriticalCount != evaluated[j].CriticalCount {
			return evaluated[i].CriticalCount > evaluated[j].CriticalCount
		}
		if evaluated[i].Occurrences != evaluated[j].Occurrences {
			return evaluated[i].Occurrences > evaluated[j].Occurrences
		}
		if evaluated[i].Scope != evaluated[j].Scope {
			return evaluated[i].Scope < evaluated[j].Scope
		}
		return evaluated[i].PatternKey < evaluated[j].PatternKey
	})

	rep.GapClustersCount = len(evaluated)
	if len(evaluated) > limit {
		evaluated = evaluated[:limit]
	}
	rep.Gaps = evaluated
	return rep, nil
}

// FindBriefTestGapHotspot returns at most one risk-weighted recurring test-gap hotspot on a touched file
// when that touched file hosts a recurring resolved CRITICAL/HIGH pattern and lacks a verified test proof
// or sits below the repo's median coverage. Runs strictly with read-only scoped queries for <8ms brief SLA.
func FindBriefTestGapHotspot(ctx context.Context, store brain.MemoryStore, opts BriefHotspotOptions) (*BriefTestGapHotspot, error) {
	if store == nil || len(opts.TouchedFiles) == 0 {
		return nil, nil
	}

	touchedSet := make(map[string]bool, len(opts.TouchedFiles))
	for _, raw := range opts.TouchedFiles {
		if clean := lenses.CanonicalizeRepoRelPath(raw); clean != "" {
			touchedSet[clean] = true
		}
	}
	if len(touchedSet) == 0 {
		return nil, nil
	}

	normScope, err := scope.Normalize(opts.Scope)
	if err != nil {
		return nil, err
	}
	effectiveMode := opts.ScopeMode
	if effectiveMode == "" {
		effectiveMode = scope.ModeExact
	} else {
		effectiveMode, err = scope.ParseMode(string(effectiveMode))
		if err != nil {
			return nil, err
		}
	}
	if normScope == "" && effectiveMode == scope.ModeAncestors {
		effectiveMode = scope.ModeExact
	}
	if opts.AllowScope != nil {
		if !opts.AllowScope(normScope) {
			return nil, fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, normScope)
		}
		if effectiveMode == scope.ModeAll && !opts.AllowScope("") {
			return nil, fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied)
		}
	}
	repoSHA := strings.TrimSpace(opts.RepoRootSHA256)
	if repoSHA == "" && strings.TrimSpace(opts.RepoRoot) != "" && effectiveMode == scope.ModeExact {
		if absRoot, aErr := filepath.Abs(strings.TrimSpace(opts.RepoRoot)); aErr == nil {
			if evalRoot, eErr := filepath.EvalSymlinks(absRoot); eErr == nil {
				absRoot = evalRoot
			}
			repoSHA = lenses.ComputeRepoRootSHA256(absRoot)
		}
	}

	items, _, err := loadFilteredResolvedCritHigh(ctx, store, normScope, effectiveMode, opts.AllowScope, briefHotspotObsLimit, false, touchedSet)
	if err != nil || len(items) == 0 {
		return nil, err
	}

	clusters := clusterGapObservations(items)
	var candidateClusters []*gapClusterAcc
	for _, cl := range clusters {
		if len(cl.items) < lenses.MinDistillClusterOccurrences {
			continue
		}
		touchesAny := false
		for f := range cl.sourceFiles {
			if touchedSet[f] {
				touchesAny = true
				break
			}
		}
		if touchesAny {
			candidateClusters = append(candidateClusters, cl)
		}
	}
	if len(candidateClusters) == 0 {
		return nil, nil
	}

	var candidateIDs []string
	for _, cl := range candidateClusters {
		for _, it := range cl.items {
			if it.obs != nil && it.obs.ID != "" {
				candidateIDs = append(candidateIDs, it.obs.ID)
			}
		}
	}
	proofMap, err := loadTestProofMap(ctx, store, normScope, effectiveMode, opts.AllowScope, candidateIDs)
	if err != nil {
		return nil, err
	}
	covByScope, _, err := loadCoverageByScope(ctx, store, normScope, effectiveMode, repoSHA, opts.AllowScope)
	if err != nil {
		return nil, err
	}

	var best *BriefTestGapHotspot
	for _, cl := range candidateClusters {
		_, _, waivedCnt, missingCnt, invalidCnt := evaluateClusterProofs(cl.items, proofMap)
		unverifiedCnt := waivedCnt + missingCnt + invalidCnt
		scCov := lookupScopeCoverage(covByScope, cl.scope)

		for _, src := range sortedMapKeys(cl.sourceFiles) {
			if !touchedSet[src] {
				continue
			}
			var filePct *float64
			var medianPct *float64
			belowMedian := false
			if scCov != nil {
				if scCov.hasMedian {
					m := roundTwoDecimals(scCov.medianPct)
					medianPct = &m
				}
				if rec, ok := scCov.files[src]; ok && rec.LinesTotal > 0 {
					p := roundTwoDecimals(100.0 * float64(rec.LinesHit) / float64(rec.LinesTotal))
					filePct = &p
					if scCov.hasMedian && p < scCov.medianPct {
						belowMedian = true
					}
				}
			}

			// Trigger only when the touched file both hosts a recurring pattern AND lacks a verified proof or sits below median coverage.
			if unverifiedCnt == 0 && !belowMedian {
				continue
			}

			score := computeGapRiskScore(cl.critCount, cl.highCount, waivedCnt, missingCnt, invalidCnt, 0, false, filePct, belowMedian)
			cand := &BriefTestGapHotspot{
				Scope:             cl.scope,
				FilePath:          src,
				PatternKey:        cl.patternKey,
				Occurrences:       len(cl.items),
				CriticalCount:     cl.critCount,
				HighCount:         cl.highCount,
				MissingProofCount: missingCnt + invalidCnt,
				UnverifiedCount:   unverifiedCnt,
				FileCoveragePct:   filePct,
				RepoMedianPct:     medianPct,
				BelowMedian:       belowMedian,
				RiskScore:         score,
			}
			if best == nil || isBetterHotspot(cand, best) {
				best = cand
			}
		}
	}
	return best, nil
}

func isBetterHotspot(a, b *BriefTestGapHotspot) bool {
	if a.RiskScore != b.RiskScore {
		return a.RiskScore > b.RiskScore
	}
	if a.Occurrences != b.Occurrences {
		return a.Occurrences > b.Occurrences
	}
	if a.FilePath != b.FilePath {
		return a.FilePath < b.FilePath
	}
	return a.PatternKey < b.PatternKey
}

func resolveGapAuditScope(ctx context.Context, rawScope string, rawMode scope.Mode, rawRepoRoot string, allowScope func(string) bool) (string, scope.Mode, string, string, error) {
	var (
		normScope string
		repoRoot  string
		repoSHA   string
		err       error
	)

	trimmedRepo := strings.TrimSpace(rawRepoRoot)
	if trimmedRepo != "" {
		var gitInfo GitRepoInfo
		normScope, gitInfo, err = ResolveScopeAndGit(ctx, rawScope, trimmedRepo)
		if err != nil {
			return "", "", "", "", err
		}
		if gitInfo.IsGit && gitInfo.RepoRoot != "" {
			repoRoot = gitInfo.RepoRoot
		} else if absRoot, aErr := filepath.Abs(trimmedRepo); aErr == nil {
			if evalRoot, eErr := filepath.EvalSymlinks(absRoot); eErr == nil {
				absRoot = evalRoot
			}
			repoRoot = absRoot
		}
		if repoRoot != "" {
			repoSHA = lenses.ComputeRepoRootSHA256(repoRoot)
		}
	} else {
		normScope, err = scope.Normalize(rawScope)
		if err != nil {
			return "", "", "", "", err
		}
	}

	effectiveMode := rawMode
	if effectiveMode == "" {
		effectiveMode = scope.ModeExact
	} else {
		effectiveMode, err = scope.ParseMode(string(effectiveMode))
		if err != nil {
			return "", "", "", "", err
		}
	}
	if normScope == "" && effectiveMode == scope.ModeAncestors {
		effectiveMode = scope.ModeExact
	}

	if allowScope != nil {
		if !allowScope(normScope) {
			return "", "", "", "", fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, normScope)
		}
		if effectiveMode == scope.ModeAll && !allowScope("") {
			return "", "", "", "", fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied)
		}
	}
	if effectiveMode != scope.ModeExact {
		repoSHA = ""
	}

	return normScope, effectiveMode, repoRoot, repoSHA, nil
}

func loadFilteredResolvedCritHigh(
	ctx context.Context,
	store brain.MemoryStore,
	normScope string,
	effectiveMode scope.Mode,
	allowScope func(string) bool,
	limit int,
	resolveGraphEdges bool,
	touchedSet map[string]bool,
) ([]gapObsItem, int, error) {
	var (
		obsNodes []*brain.MemoryNode
		err      error
	)
	if scopedStore, ok := store.(storage.ScopeModeObservationStore); ok {
		obsNodes, err = scopedStore.ListObservationsByScopeMode(ctx, "", normScope, effectiveMode, "", "resolved", "high", limit)
	} else {
		obsNodes, err = store.ListObservations(ctx, "", "", "resolved", "high", limit)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("list resolved observations: %w", err)
	}

	var graphStore storage.GraphStore
	if resolveGraphEdges {
		graphStore, _ = store.(storage.GraphStore)
	}

	seenID := make(map[string]struct{}, len(obsNodes))
	seenDedup := make(map[string]struct{}, len(obsNodes))
	seenContent := make(map[string]struct{}, len(obsNodes))

	type preFilteredObs struct {
		obs        *brain.MemoryNode
		obsScope   string
		sourcePath string
		severity   string
	}
	pre := make([]preFilteredObs, 0, len(obsNodes))
	anyTouchedOverlap := len(touchedSet) == 0

	for _, obs := range obsNodes {
		if obs == nil || !obs.Derived {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(obs.Category), "observation") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(obs.Status), "resolved") {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(obs.Severity))
		if sev != "critical" && sev != "high" {
			continue
		}
		lc := strings.ToUpper(strings.TrimSpace(obs.LifecycleStatus))
		if lc != "" && lc != "ACTIVE" {
			continue
		}
		if allowScope != nil && !allowScope(obs.Scope) {
			continue
		}
		if effectiveMode != scope.ModeAll && !scope.Matches(obs.Scope, normScope, effectiveMode) {
			continue
		}

		if obs.ID != "" {
			if _, dup := seenID[obs.ID]; dup {
				continue
			}
			seenID[obs.ID] = struct{}{}
		}
		if dh := strings.TrimSpace(obs.DedupHash); dh != "" {
			if _, dup := seenDedup[dh]; dup {
				continue
			}
			seenDedup[dh] = struct{}{}
		}
		obsScopeNorm, _ := scope.Normalize(obs.Scope)
		entryPt := ""
		if obs.Metadata != nil {
			entryPt = strings.TrimSpace(obs.Metadata["entry_point"])
		}
		if obs.ContentSHA256 != "" {
			ck := obsScopeNorm + "\x00" + strings.ToLower(entryPt) + "\x00" + obs.ContentSHA256
			if _, dup := seenContent[ck]; dup {
				continue
			}
			seenContent[ck] = struct{}{}
		}

		sourcePath := extractObservationSourcePath(ctx, obs, entryPt, graphStore)
		if !anyTouchedOverlap && sourcePath != "" && touchedSet[sourcePath] {
			anyTouchedOverlap = true
		}
		pre = append(pre, preFilteredObs{
			obs:        obs,
			obsScope:   obsScopeNorm,
			sourcePath: sourcePath,
			severity:   sev,
		})
	}

	if !anyTouchedOverlap || len(pre) == 0 {
		return nil, len(obsNodes), nil
	}

	items := make([]gapObsItem, 0, len(pre))
	for _, p := range pre {
		secRes, sErr := security.SanitizeMemory(p.obs.Content)
		if sErr != nil {
			// Fail closed: never classify or leak rejected secret-bearing payloads.
			continue
		}
		patternKey := lenses.NormalizeObservationPatternKey(secRes.SanitizedText, p.obs.Metadata)
		items = append(items, gapObsItem{
			obs:        p.obs,
			obsScope:   p.obsScope,
			patternKey: patternKey,
			sourcePath: p.sourcePath,
			severity:   p.severity,
		})
	}
	return items, len(obsNodes), nil
}

func extractObservationSourcePath(ctx context.Context, obs *brain.MemoryNode, entryPt string, graphStore storage.GraphStore) string {
	if entryPt != "" {
		if p := lenses.ExtractEntryPointSourcePath(entryPt); p != "" {
			return p
		}
	}
	if obs != nil && obs.Content != "" {
		for _, line := range strings.Split(obs.Content, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "Entry Point:") {
				val := strings.TrimSpace(strings.TrimPrefix(trimmed, "Entry Point:"))
				if p := lenses.ExtractEntryPointSourcePath(val); p != "" {
					return p
				}
			}
		}
	}
	if graphStore != nil && obs != nil && obs.ID != "" {
		if edges, err := graphStore.GetEdgesForNode(ctx, obs.ID); err == nil {
			for _, e := range edges {
				if strings.HasPrefix(e.TargetEntity, "file:") {
					if p := lenses.CanonicalizeRepoRelPath(strings.TrimPrefix(e.TargetEntity, "file:")); p != "" {
						return p
					}
				}
			}
		}
	}
	return ""
}

func clusterGapObservations(items []gapObsItem) map[string]*gapClusterAcc {
	clusters := make(map[string]*gapClusterAcc)
	for _, item := range items {
		key := item.obsScope + "\x00" + item.patternKey
		cl, ok := clusters[key]
		if !ok {
			cl = &gapClusterAcc{
				scope:       item.obsScope,
				patternKey:  item.patternKey,
				sourceFiles: make(map[string]struct{}),
			}
			clusters[key] = cl
		}
		cl.items = append(cl.items, item)
		if item.severity == "critical" {
			cl.critCount++
		} else {
			cl.highCount++
		}
		if item.sourcePath != "" {
			cl.sourceFiles[item.sourcePath] = struct{}{}
		}
	}
	return clusters
}

func collectGapObservationIDs(items []gapObsItem) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it.obs != nil && it.obs.ID != "" {
			out = append(out, it.obs.ID)
		}
	}
	return out
}

func loadTestProofMap(ctx context.Context, store brain.MemoryStore, normScope string, mode scope.Mode, allowScope func(string) bool, obsIDs []string) (map[string]storage.TestProofRecord, error) {
	if len(obsIDs) == 0 {
		return nil, nil
	}
	tpStore, ok := store.(storage.TestProofStore)
	if !ok {
		return nil, nil
	}
	recs, err := tpStore.GetTestProofsByIDs(ctx, normScope, mode, obsIDs)
	if err != nil {
		return nil, fmt.Errorf("load test proofs: %w", err)
	}
	if len(recs) == 0 {
		return nil, nil
	}
	out := make(map[string]storage.TestProofRecord, len(recs))
	for _, rec := range recs {
		if allowScope != nil && !allowScope(rec.Scope) {
			continue
		}
		if mode != scope.ModeAll && !scope.Matches(rec.Scope, normScope, mode) {
			continue
		}
		out[rec.ObservationID] = rec
	}
	return out, nil
}

func loadCoverageByScope(ctx context.Context, store brain.MemoryStore, normScope string, mode scope.Mode, repoSHA string, allowScope func(string) bool) (map[string]*scopeCoverageCache, *storage.CoverageSnapshotRecord, error) {
	covStore, ok := store.(storage.CoverageStore)
	if !ok {
		return nil, nil, nil
	}
	snaps, err := covStore.ListCoverageSnapshots(ctx, storage.CoverageQueryFilter{
		Scope:          normScope,
		ScopeMode:      mode,
		RepoRootSHA256: repoSHA,
		Limit:          20,
	})
	if err != nil {
		return nil, nil, err
	}

	byScope := make(map[string]*scopeCoverageCache)
	var latest *storage.CoverageSnapshotRecord
	for i := range snaps {
		snap := snaps[i]
		if allowScope != nil && !allowScope(snap.Scope) {
			continue
		}
		if mode != scope.ModeAll && !scope.Matches(snap.Scope, normScope, mode) {
			continue
		}
		if latest == nil {
			cp := snap
			latest = &cp
		}
		if _, exists := byScope[snap.Scope]; exists {
			continue
		}
		metrics, mErr := covStore.GetCoverageFileMetrics(ctx, snap.ID)
		if mErr != nil {
			return nil, nil, mErr
		}
		fMap := make(map[string]storage.CoverageFileMetricRecord, len(metrics))
		pcts := make([]float64, 0, len(metrics))
		for _, m := range metrics {
			fMap[m.RelPath] = m
			if m.LinesTotal > 0 {
				pcts = append(pcts, 100.0*float64(m.LinesHit)/float64(m.LinesTotal))
			}
		}
		med, hasMed := computeMedianFloat64(pcts)
		byScope[snap.Scope] = &scopeCoverageCache{
			snapshotID: snap.ID,
			medianPct:  med,
			hasMedian:  hasMed,
			files:      fMap,
		}
	}
	return byScope, latest, nil
}

func lookupScopeCoverage(byScope map[string]*scopeCoverageCache, targetScope string) *scopeCoverageCache {
	if len(byScope) == 0 {
		return nil
	}
	return byScope[targetScope]
}

func evaluateClusterProofs(items []gapObsItem, proofMap map[string]storage.TestProofRecord) ([]FindingProofSummary, int, int, int, int) {
	summaries := make([]FindingProofSummary, 0, len(items))
	var verifiedCnt, waivedCnt, missingCnt, invalidCnt int
	for _, it := range items {
		status := lenses.TestProofStatusMissing
		testRef := ""
		waiver := ""
		if rec, ok := proofMap[it.obs.ID]; ok {
			status = rec.Status
			testRef = rec.TestRef
			waiver = rec.WaiverReason
		}
		switch status {
		case lenses.TestProofStatusVerified:
			verifiedCnt++
		case lenses.TestProofStatusWaived:
			waivedCnt++
		case "invalid":
			invalidCnt++
		default:
			status = lenses.TestProofStatusMissing
			missingCnt++
		}
		summaries = append(summaries, FindingProofSummary{
			ObservationID: it.obs.ID,
			Severity:      it.severity,
			SourcePath:    it.sourcePath,
			ProofStatus:   status,
			TestRef:       testRef,
			WaiverReason:  waiver,
		})
	}
	return summaries, verifiedCnt, waivedCnt, missingCnt, invalidCnt
}

func evaluateTraitGaps(patternKey string, observed map[string]struct{}, hasInspectableFiles bool) ([]string, []string) {
	exp, ok := patternTraitExpectations[patternKey]
	if !ok {
		exp = traitExpectation{
			expectedLabels: []string{"negative_error_check"},
			requireAllOf:   []string{"negative_error_check"},
		}
	}
	expected := append([]string(nil), exp.expectedLabels...)
	if !hasInspectableFiles {
		return expected, nil
	}

	var missing []string
	if len(exp.requireAnyOf) > 0 {
		matchedAny := false
		for _, tr := range exp.requireAnyOf {
			if _, ok := observed[tr]; ok {
				matchedAny = true
				break
			}
		}
		if !matchedAny {
			missing = append(missing, strings.Join(exp.requireAnyOf, "_or_"))
		}
	}
	for _, tr := range exp.requireAllOf {
		if _, ok := observed[tr]; !ok {
			missing = append(missing, tr)
		}
	}
	return expected, missing
}

func computeGapRiskScore(
	critCount, highCount, waivedCnt, missingCnt, invalidCnt, missingTraitsCnt int,
	missingPairedTest bool,
	lowestCovPct *float64,
	belowMedian bool,
) float64 {
	sevWeight := float64(critCount)*3.0 + float64(highCount)*1.5
	proofWeight := float64(missingCnt+invalidCnt)*2.5 + float64(waivedCnt)*0.25
	traitWeight := float64(missingTraitsCnt) * 1.5
	if missingPairedTest {
		traitWeight += 2.0
	}
	base := sevWeight + proofWeight + traitWeight

	covFactor := 1.0
	if lowestCovPct != nil {
		uncoveredRatio := 1.0 - (*lowestCovPct / 100.0)
		if uncoveredRatio < 0 {
			uncoveredRatio = 0
		}
		if uncoveredRatio > 1 {
			uncoveredRatio = 1
		}
		covFactor = 1.0 + 1.5*uncoveredRatio
		if belowMedian {
			covFactor += 0.5
		}
	}
	return roundTwoDecimals(base * covFactor)
}

func buildGapRecommendation(patternKey string, unprovedCnt int, missingTraits []string, missingPaired bool, lowestCovPct *float64) string {
	var parts []string
	if missingPaired {
		parts = append(parts, "create paired test file")
	}
	if unprovedCnt > 0 {
		parts = append(parts, fmt.Sprintf("attach verified regression_tests proofs (%d unproved)", unprovedCnt))
	}
	if len(missingTraits) > 0 {
		parts = append(parts, "add "+strings.Join(missingTraits, ", ")+" test cases")
	}
	if lowestCovPct != nil && *lowestCovPct < 80.0 {
		parts = append(parts, fmt.Sprintf("raise hotspot file coverage from %.1f%%", *lowestCovPct))
	}
	if len(parts) == 0 {
		return "Maintain existing regression and resilience tests for " + patternKey
	}
	return "For " + patternKey + ": " + strings.Join(parts, "; ")
}

func computeMedianFloat64(vals []float64) (float64, bool) {
	if len(vals) == 0 {
		return 0, false
	}
	cp := make([]float64, len(vals))
	copy(cp, vals)
	sort.Float64s(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid], true
	}
	return (cp[mid-1] + cp[mid]) / 2.0, true
}

func roundTwoDecimals(v float64) float64 {
	return math.Round(v*100) / 100
}

func sortedMapKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
