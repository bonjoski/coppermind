package lenses

import (
	"context"
	"path"
	"path/filepath"
	"strings"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/storage"
)

const (
	// AuditStagePreCommitWorking marks observations persisted from diff_mode="working".
	AuditStagePreCommitWorking = "pre_commit_working"
	// AuditStagePreCommitStaged marks observations persisted from diff_mode="staged".
	AuditStagePreCommitStaged = "pre_commit_staged"
)

// SubmitOptions controls optional automatic resolution of superseded working-tree observations.
type SubmitOptions struct {
	// ResolvePriorRound enables automatic resolution of superseded prior-round observations on
	// eligible clean submissions. Nil defaults to true.
	ResolvePriorRound *bool
	// ResolvedObservationIDs lists explicit prior-round observation IDs verified fixed in a
	// partial/delta round. Fail-closed: only IDs also bound inside HMAC claims.VerifyFixIDs are honored.
	ResolvedObservationIDs []string
}

func auditStageForDiffMode(inputKind, diffMode string) string {
	if strings.ToLower(strings.TrimSpace(inputKind)) != "git_diff" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(diffMode)) {
	case "working":
		return AuditStagePreCommitWorking
	case "staged":
		return AuditStagePreCommitStaged
	default:
		return ""
	}
}

func allowedAutoResolveStages(diffMode string) []string {
	switch strings.ToLower(strings.TrimSpace(diffMode)) {
	case "working":
		// Working tree is a strict superset of staged + unstaged + untracked changes.
		return []string{AuditStagePreCommitWorking, AuditStagePreCommitStaged}
	case "staged":
		// Staged diff must NEVER resolve unstaged/untracked working-tree observations.
		return []string{AuditStagePreCommitStaged}
	default:
		return nil
	}
}

func hasHighOrCriticalCounts(counts map[string]SeverityCounts) bool {
	for _, c := range counts {
		if c.Critical > 0 || c.High > 0 {
			return true
		}
	}
	return false
}

// tryAutoResolveWorkingObservations executes fail-closed auto-resolution of superseded prior-round
// pre-commit observations only when every security invariant holds.
func tryAutoResolveWorkingObservations(
	ctx context.Context,
	mgr *brain.Manager,
	claims *EvalTokenClaims,
	obsSessionID string,
	result *HostEvalSubmissionResult,
	opts *SubmitOptions,
) (int64, error) {
	if opts != nil && opts.ResolvePriorRound != nil && !*opts.ResolvePriorRound {
		return 0, nil
	}
	if mgr == nil || mgr.Store() == nil || claims == nil || result == nil {
		return 0, nil
	}
	resolver, ok := mgr.Store().(storage.WorkingObservationResolver)
	if !ok {
		return 0, nil
	}

	// Fail-closed eligibility gates:
	// 1. Must be a real working/staged git_diff with canonical worktree root digest.
	stages := allowedAutoResolveStages(claims.DiffMode)
	if claims.InputKind != "git_diff" || len(stages) == 0 || strings.TrimSpace(claims.RepoRootSHA256) == "" {
		return 0, nil
	}
	// 2. Zero active HIGH/CRITICAL findings, zero PoC-demoted findings, zero rubber-stamp risk,
	//    and zero truncated files in the current submission.
	if hasHighOrCriticalCounts(result.PerLensCounts) || result.DemotedNoPoCCount > 0 || result.RubberStampRisk || claims.TruncatedCount > 0 {
		return 0, nil
	}

	activeLenses := claims.ActiveLenses()
	if len(activeLenses) == 0 {
		return 0, nil
	}

	filter := storage.WorkingResolveFilter{
		Scope:          strings.TrimSpace(claims.Scope),
		RepoRootSHA256: strings.TrimSpace(claims.RepoRootSHA256),
		SessionID:      obsSessionID,
		Lenses:         activeLenses,
		AuditStages:    stages,
		ExcludeDiffSHA: strings.TrimSpace(claims.TargetSHA256),
	}

	// 3. On partial/delta diffs, restrict resolution strictly to observations whose entry_point
	//    maps cleanly to claims.AuditedFiles OR whose ID is in BOTH opts.ResolvedObservationIDs
	//    AND HMAC-signed claims.VerifyFixIDs (never wiping untouched files' findings).
	if claims.IsPartialDiff {
		eligibleIDs, err := selectPartialDiffEligibleIDs(ctx, resolver, filter, claims, opts)
		if err != nil {
			return 0, err
		}
		filter.RestrictToIDs = true
		filter.AllowedIDs = eligibleIDs
		if len(eligibleIDs) == 0 {
			return 0, nil
		}
	}

	return resolver.ResolveWorkingObservations(ctx, filter)
}

func selectPartialDiffEligibleIDs(
	ctx context.Context,
	resolver storage.WorkingObservationResolver,
	baseFilter storage.WorkingResolveFilter,
	claims *EvalTokenClaims,
	opts *SubmitOptions,
) ([]string, error) {
	nodes, err := resolver.ListWorkingObservations(ctx, baseFilter)
	if err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, nil
	}

	auditedSet := make(map[string]bool, len(claims.AuditedFiles))
	for _, f := range claims.AuditedFiles {
		if norm := normalizeRelPathForMatch(f); norm != "" {
			auditedSet[norm] = true
		}
	}

	// Only honor ResolvedObservationIDs that were cryptographically bound into HMAC claims.VerifyFixIDs.
	verifyFixSet := make(map[string]bool, len(claims.VerifyFixIDs))
	for _, id := range claims.VerifyFixIDs {
		if clean := strings.TrimSpace(id); clean != "" {
			verifyFixSet[clean] = true
		}
	}
	explicitVerified := make(map[string]bool)
	if opts != nil {
		for _, id := range opts.ResolvedObservationIDs {
			clean := strings.TrimSpace(id)
			if clean != "" && verifyFixSet[clean] {
				explicitVerified[clean] = true
			}
		}
	}

	var eligible []string
	for _, n := range nodes {
		if n == nil || !n.Derived || n.Status != "open" || n.Metadata == nil {
			continue
		}
		if explicitVerified[n.ID] || entryPointMatchesAuditedFiles(n.Metadata["entry_point"], auditedSet) {
			eligible = append(eligible, n.ID)
		}
	}
	return eligible, nil
}

func normalizeRelPathForMatch(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	// Normalize Windows backslashes on all OSes (filepath.ToSlash is a no-op for '\' on POSIX).
	slash := strings.ReplaceAll(filepath.ToSlash(trimmed), "\\", "/")
	cleaned := path.Clean(slash)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return ""
	}
	return cleaned
}

func entryPointMatchesAuditedFiles(entryPoint string, auditedSet map[string]bool) bool {
	if len(auditedSet) == 0 {
		return false
	}
	raw := strings.TrimSpace(entryPoint)
	if raw == "" {
		return false
	}
	// Strip line/symbol suffix (e.g. "pkg/auth/verify.go:Verify" or "pkg/auth/verify.go:42-50").
	if idx := strings.IndexAny(raw, ": ("); idx > 0 {
		raw = raw[:idx]
	}
	norm := normalizeRelPathForMatch(raw)
	return norm != "" && auditedSet[norm]
}
