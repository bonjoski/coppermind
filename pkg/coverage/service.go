package coverage

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

type repoScopeKey struct {
	scope   string
	repoSHA string
}

// ResolveScopeAndGit resolves the canonical scope and hardened git repository metadata
// in a single pass without unhardened subprocess calls.
func ResolveScopeAndGit(ctx context.Context, rawScope, rawRepoDir string) (string, GitRepoInfo, error) {
	trimmedRepo := strings.TrimSpace(rawRepoDir)
	gitInfo := DetectGitRepo(ctx, trimmedRepo)
	resolvedScope, err := scope.Resolve(rawScope, trimmedRepo, gitInfo.RepoRoot)
	if err != nil {
		return "", gitInfo, err
	}
	return resolvedScope, gitInfo, nil
}

// IngestFile parses a local Go coverprofile or LCOV file safely, computes diff-line coverage
// against base_ref (when inside a git repo), persists the snapshot via SQLite single-writer WAL,
// and computes overall coverage deltas against previous and baseline snapshots.
func IngestFile(ctx context.Context, store storage.CoverageStore, profilePath string, opts IngestOptions) (*IngestResult, error) {
	if store == nil {
		return nil, fmt.Errorf("coverage store is required")
	}

	repoRoot, commitSHA, normScope, repoSHA, isGit, err := resolveIngestContext(ctx, opts.RepoRoot, opts.CommitSHA, opts.Scope)
	if err != nil {
		return nil, err
	}

	parsed, err := ParseProfileFile(profilePath, ParseOptions{
		Format:   opts.Format,
		RepoRoot: repoRoot,
	})
	if err != nil {
		return nil, err
	}

	baseRef := strings.TrimSpace(opts.BaseRef)
	var diffTotal, diffCovered int
	var diffPct *float64
	if repoRoot != "" {
		if isGit {
			if baseRef == "" {
				gitCtx, cancel := context.WithTimeout(ctx, lenses.GitDiffTimeout)
				_, _, hErr := lenses.RunHardenedGit(gitCtx, repoRoot, "rev-parse", "--verify", "HEAD^{commit}")
				cancel()
				if hErr == nil {
					baseRef = "HEAD"
				}
			}
			if baseRef != "" {
				addedLines, dErr := CollectGitDiffAddedLines(ctx, repoRoot, baseRef)
				if dErr != nil {
					return nil, dErr
				}
				diffTotal, diffCovered, diffPct = ComputeDiffLineCoverage(parsed, addedLines)
			}
		} else if baseRef != "" {
			if vErr := ValidateBaseRef(baseRef); vErr != nil {
				return nil, vErr
			}
			return nil, fmt.Errorf("base_ref %q requires a git repository", baseRef)
		}
	}

	fileRecords := make([]storage.CoverageFileMetricRecord, len(parsed.Files))
	for i, f := range parsed.Files {
		fileRecords[i] = storage.CoverageFileMetricRecord{
			RelPath:        f.RelPath,
			LinesHit:       f.LinesHit,
			LinesTotal:     f.LinesTotal,
			UncoveredLines: append([]int(nil), f.UncoveredLines...),
		}
	}

	stored, err := store.UpsertCoverageSnapshot(ctx, storage.CoverageSnapshotRecord{
		Scope:            normScope,
		RepoRootSHA256:   repoSHA,
		CommitSHA:        commitSHA,
		BaseRef:          baseRef,
		Format:           string(parsed.Format),
		IsBaseline:       opts.IsBaseline,
		TotalLinesHit:    parsed.TotalLinesHit,
		TotalLinesTotal:  parsed.TotalLinesTotal,
		TotalLinePct:     parsed.TotalLinePct,
		DiffLinesTotal:   diffTotal,
		DiffLinesCovered: diffCovered,
		DiffLinePct:      diffPct,
		ContentSHA256:    parsed.ContentSHA256,
		CreatedAt:        time.Now().UTC(),
		Files:            fileRecords,
	}, storage.CoverageUpsertOptions{
		ResetBaseline: opts.ResetBaseline,
		ConfirmReset:  opts.ConfirmReset,
	})
	if err != nil {
		return nil, err
	}

	snaps, err := store.ListCoverageSnapshots(ctx, storage.CoverageQueryFilter{
		Scope:          normScope,
		ScopeMode:      scope.ModeExact,
		RepoRootSHA256: repoSHA,
		Limit:          200,
	})
	if err != nil {
		return nil, err
	}
	baseSnap, err := store.GetBaselineCoverageSnapshot(ctx, normScope, repoSHA)
	if err != nil {
		return nil, err
	}

	baseMap := make(map[repoScopeKey]*storage.CoverageSnapshotRecord)
	if baseSnap != nil {
		baseMap[repoScopeKey{scope: baseSnap.Scope, repoSHA: baseSnap.RepoRootSHA256}] = baseSnap
	}

	snapView := toSnapshotView(*stored)
	snapView.Files = parsed.Files
	populateDeltas(&snapView, snaps, baseMap)

	res := &IngestResult{
		Snapshot:      snapView,
		FilesRecorded: len(parsed.Files),
	}
	if baseSnap != nil {
		res.HasExplicitBaseline = true
		res.BaselineCommitSHA = baseSnap.CommitSHA
		bp := baseSnap.TotalLinePct
		res.BaselineLinePct = &bp
		bt := baseSnap.CreatedAt
		res.BaselineCreatedAt = &bt
	}
	return res, nil
}

// GetSummary returns the latest coverage snapshot, deltas vs. previous and baseline snapshots,
// and diff-line coverage for the resolved scope/repo without mutating storage.
// When opts.ProfilePath is set, it also computes live ephemeral diff-line coverage against opts.BaseRef.
func GetSummary(ctx context.Context, store storage.CoverageStore, opts SummaryOptions) (*CoverageSummary, error) {
	if store == nil {
		return nil, fmt.Errorf("coverage store is required")
	}
	repoRoot, _, normScope, repoSHA, _, err := resolveIngestContext(ctx, opts.RepoRoot, "", opts.Scope)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.RepoRootSHA256) != "" {
		repoSHA = strings.TrimSpace(opts.RepoRootSHA256)
	}

	mode := opts.ScopeMode
	if mode == "" {
		mode = scope.ModeExact
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}

	queryRepoSHA := ""
	if strings.TrimSpace(opts.RepoRootSHA256) != "" {
		queryRepoSHA = strings.TrimSpace(opts.RepoRootSHA256)
	} else if strings.TrimSpace(opts.RepoRoot) != "" {
		queryRepoSHA = repoSHA
	} else if strings.TrimSpace(opts.Scope) == "" && mode == scope.ModeExact {
		queryRepoSHA = repoSHA
	}

	rawSnaps, err := store.ListCoverageSnapshots(ctx, storage.CoverageQueryFilter{
		Scope:          normScope,
		ScopeMode:      mode,
		RepoRootSHA256: queryRepoSHA,
		BaseRef:        strings.TrimSpace(opts.BaseRef),
		Limit:          200,
	})
	if err != nil {
		return nil, err
	}

	// Enforce policy AllowScope strictly BEFORE computing counts, latest, recent, or deltas.
	snaps := rawSnaps
	if opts.AllowScope != nil {
		snaps = make([]storage.CoverageSnapshotRecord, 0, len(rawSnaps))
		for _, s := range rawSnaps {
			if opts.AllowScope(s.Scope) {
				snaps = append(snaps, s)
			}
		}
	}

	baseByRepo := make(map[repoScopeKey]*storage.CoverageSnapshotRecord)
	if queryRepoSHA != "" {
		if opts.AllowScope == nil || opts.AllowScope(normScope) {
			b, bErr := store.GetBaselineCoverageSnapshot(ctx, normScope, queryRepoSHA)
			if bErr != nil {
				return nil, bErr
			}
			if b != nil {
				baseByRepo[repoScopeKey{scope: b.Scope, repoSHA: b.RepoRootSHA256}] = b
			}
		}
	} else {
		seenKeys := make(map[repoScopeKey]bool)
		for _, s := range snaps {
			k := repoScopeKey{scope: s.Scope, repoSHA: s.RepoRootSHA256}
			if seenKeys[k] {
				continue
			}
			seenKeys[k] = true
			if opts.AllowScope != nil && !opts.AllowScope(s.Scope) {
				continue
			}
			b, bErr := store.GetBaselineCoverageSnapshot(ctx, s.Scope, s.RepoRootSHA256)
			if bErr != nil {
				return nil, bErr
			}
			if b != nil {
				baseByRepo[k] = b
			}
		}
	}

	summary := &CoverageSummary{
		Scope:          normScope,
		ScopeMode:      string(mode),
		RepoRootSHA256: queryRepoSHA,
		SnapshotsCount: len(snaps),
	}

	// Optional live ephemeral diff computation when --profile is supplied to `coverage diff`.
	if strings.TrimSpace(opts.ProfilePath) != "" {
		parsed, pErr := ParseProfileFile(opts.ProfilePath, ParseOptions{
			Format:   opts.Format,
			RepoRoot: repoRoot,
		})
		if pErr != nil {
			return nil, pErr
		}
		baseRef := strings.TrimSpace(opts.BaseRef)
		if baseRef == "" {
			baseRef = "HEAD"
		}
		added, dErr := CollectGitDiffAddedLines(ctx, repoRoot, baseRef)
		if dErr != nil {
			return nil, dErr
		}
		dTotal, dCov, dPct := ComputeDiffLineCoverage(parsed, added)
		live := CoverageSnapshot{
			Scope:            normScope,
			RepoRootSHA256:   repoSHA,
			BaseRef:          baseRef,
			Format:           parsed.Format,
			TotalLinesHit:    parsed.TotalLinesHit,
			TotalLinesTotal:  parsed.TotalLinesTotal,
			TotalLinePct:     parsed.TotalLinePct,
			DiffLinesTotal:   dTotal,
			DiffLinesCovered: dCov,
			DiffLinePct:      dPct,
			ContentSHA256:    parsed.ContentSHA256,
			CreatedAt:        time.Now().UTC(),
		}
		populateDeltas(&live, snaps, baseByRepo)
		summary.Latest = &live
		if b := baseByRepo[repoScopeKey{scope: normScope, repoSHA: repoSHA}]; b != nil {
			setBaselineSummaryMeta(summary, b)
		}
	}

	if len(snaps) > 0 {
		oldestByRepo := make(map[repoScopeKey]storage.CoverageSnapshotRecord)
		for idx := len(snaps) - 1; idx >= 0; idx-- {
			s := snaps[idx]
			k := repoScopeKey{scope: s.Scope, repoSHA: s.RepoRootSHA256}
			if _, exists := oldestByRepo[k]; !exists {
				oldestByRepo[k] = s
			}
		}

		maxRecent := limit
		if maxRecent > len(snaps) {
			maxRecent = len(snaps)
		}
		recent := make([]CoverageSnapshot, maxRecent)
		for i := 0; i < maxRecent; i++ {
			v := toSnapshotView(snaps[i])
			populateDeltasForIndex(&v, snaps, i, baseByRepo, oldestByRepo)
			recent[i] = v
		}
		summary.Recent = recent
		if summary.Latest == nil {
			latestCopy := recent[0]
			summary.Latest = &latestCopy
			k := repoScopeKey{scope: latestCopy.Scope, repoSHA: latestCopy.RepoRootSHA256}
			if b := baseByRepo[k]; b != nil {
				setBaselineSummaryMeta(summary, b)
			}
		}
	} else if !summary.HasExplicitBaseline && queryRepoSHA != "" {
		if b := baseByRepo[repoScopeKey{scope: normScope, repoSHA: queryRepoSHA}]; b != nil {
			setBaselineSummaryMeta(summary, b)
		}
	}

	return summary, nil
}

func setBaselineSummaryMeta(summary *CoverageSummary, b *storage.CoverageSnapshotRecord) {
	if summary == nil || b == nil {
		return
	}
	summary.HasExplicitBaseline = true
	summary.BaselineCommitSHA = b.CommitSHA
	bp := b.TotalLinePct
	summary.BaselineLinePct = &bp
	bt := b.CreatedAt
	summary.BaselineCreatedAt = &bt
}

func resolveIngestContext(ctx context.Context, rawRepoRoot, rawCommitSHA, rawScope string) (repoRoot, commitSHA, normScope, repoSHA string, isGit bool, err error) {
	trimmedRepo := strings.TrimSpace(rawRepoRoot)
	gitInfo := DetectGitRepo(ctx, trimmedRepo)
	isGit = gitInfo.IsGit

	if trimmedRepo != "" {
		abs, aErr := filepath.Abs(trimmedRepo)
		if aErr != nil {
			return "", "", "", "", false, fmt.Errorf("invalid repo_root: %w", aErr)
		}
		repoRoot = abs
		if gitInfo.IsGit && gitInfo.RepoRoot != "" {
			repoRoot = gitInfo.RepoRoot
		}
	} else if gitInfo.IsGit && gitInfo.RepoRoot != "" {
		repoRoot = gitInfo.RepoRoot
	} else {
		cwd, cErr := filepath.Abs(".")
		if cErr != nil {
			return "", "", "", "", false, cErr
		}
		repoRoot = cwd
	}

	resolvedScope, scErr := scope.Resolve(rawScope, trimmedRepo, gitInfo.RepoRoot)
	if scErr != nil {
		return "", "", "", "", false, scErr
	}
	commitSHA = strings.TrimSpace(rawCommitSHA)
	if commitSHA == "" {
		commitSHA = strings.TrimSpace(gitInfo.Commit)
	}
	repoSHA = lenses.ComputeRepoRootSHA256(repoRoot)
	return repoRoot, commitSHA, resolvedScope, repoSHA, isGit, nil
}

func toSnapshotView(rec storage.CoverageSnapshotRecord) CoverageSnapshot {
	var diffPct *float64
	if rec.DiffLinePct != nil {
		v := *rec.DiffLinePct
		diffPct = &v
	}
	return CoverageSnapshot{
		ID:               rec.ID,
		Scope:            rec.Scope,
		RepoRootSHA256:   rec.RepoRootSHA256,
		CommitSHA:        rec.CommitSHA,
		BaseRef:          rec.BaseRef,
		Format:           CoverageFormat(rec.Format),
		IsBaseline:       rec.IsBaseline,
		TotalLinesHit:    rec.TotalLinesHit,
		TotalLinesTotal:  rec.TotalLinesTotal,
		TotalLinePct:     rec.TotalLinePct,
		DiffLinesTotal:   rec.DiffLinesTotal,
		DiffLinesCovered: rec.DiffLinesCovered,
		DiffLinePct:      diffPct,
		ContentSHA256:    rec.ContentSHA256,
		CreatedAt:        rec.CreatedAt,
	}
}

func populateDeltas(target *CoverageSnapshot, snaps []storage.CoverageSnapshotRecord, baseByRepo map[repoScopeKey]*storage.CoverageSnapshotRecord) {
	if target == nil {
		return
	}
	k := repoScopeKey{scope: target.Scope, repoSHA: target.RepoRootSHA256}
	for _, s := range snaps {
		if s.ID != target.ID && s.Scope == k.scope && s.RepoRootSHA256 == k.repoSHA {
			d := roundPct(target.TotalLinePct - s.TotalLinePct)
			target.DeltaVsPrevPct = &d
			break
		}
	}
	if b := baseByRepo[k]; b != nil {
		if b.ID != target.ID {
			d := roundPct(target.TotalLinePct - b.TotalLinePct)
			target.DeltaVsBasePct = &d
		}
		return
	}
	for idx := len(snaps) - 1; idx >= 0; idx-- {
		oldest := snaps[idx]
		if oldest.Scope == k.scope && oldest.RepoRootSHA256 == k.repoSHA {
			if oldest.ID != target.ID {
				d := roundPct(target.TotalLinePct - oldest.TotalLinePct)
				target.DeltaVsBasePct = &d
			}
			break
		}
	}
}

func populateDeltasForIndex(
	target *CoverageSnapshot,
	snaps []storage.CoverageSnapshotRecord,
	idx int,
	baseByRepo map[repoScopeKey]*storage.CoverageSnapshotRecord,
	oldestByRepo map[repoScopeKey]storage.CoverageSnapshotRecord,
) {
	if target == nil {
		return
	}
	k := repoScopeKey{scope: target.Scope, repoSHA: target.RepoRootSHA256}
	for j := idx + 1; j < len(snaps); j++ {
		if snaps[j].Scope == k.scope && snaps[j].RepoRootSHA256 == k.repoSHA {
			d := roundPct(target.TotalLinePct - snaps[j].TotalLinePct)
			target.DeltaVsPrevPct = &d
			break
		}
	}
	if b := baseByRepo[k]; b != nil {
		if b.ID != target.ID {
			d := roundPct(target.TotalLinePct - b.TotalLinePct)
			target.DeltaVsBasePct = &d
		}
		return
	}
	if oldest, ok := oldestByRepo[k]; ok && oldest.ID != target.ID {
		d := roundPct(target.TotalLinePct - oldest.TotalLinePct)
		target.DeltaVsBasePct = &d
	}
}
