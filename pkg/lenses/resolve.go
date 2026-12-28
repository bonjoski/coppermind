package lenses

import (
	"context"
	"fmt"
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
	// RegressionTests maps observation IDs to repo-relative "test_file:TestFunc" proofs verified against the diff.
	RegressionTests map[string]string
	// RegressionWaivers maps observation IDs to explicit >=16-char waiver reasons for non-code/doc/config fixes.
	RegressionWaivers map[string]string
	// TestDiffOverride optionally overrides the cached test-file diff slice (primarily for unit tests).
	TestDiffOverride string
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
	return tryAutoResolveWorkingObservationsWithDiff(ctx, mgr, claims, obsSessionID, result, opts, "")
}

// tryAutoResolveWorkingObservationsWithDiff executes fail-closed auto-resolution of superseded prior-round
// pre-commit observations and deterministically verifies regression-test proofs for CRIT/HIGH closures.
func tryAutoResolveWorkingObservationsWithDiff(
	ctx context.Context,
	mgr *brain.Manager,
	claims *EvalTokenClaims,
	obsSessionID string,
	result *HostEvalSubmissionResult,
	opts *SubmitOptions,
	cachedTestDiff string,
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

	// Inspect candidate prior observations to verify regression-test proofs for CRIT/HIGH closures.
	var eligibleIDs []string
	var critHighNodes []*brain.MemoryNode
	if claims.IsPartialDiff {
		var err error
		eligibleIDs, critHighNodes, err = selectPartialDiffEligibleNodes(ctx, resolver, filter, claims, opts)
		if err != nil {
			return 0, err
		}
		filter.RestrictToIDs = true
		filter.AllowedIDs = eligibleIDs
		if len(eligibleIDs) == 0 {
			return 0, nil
		}
	} else if len(claims.VerifyFixIDs) > 0 || claims.RequireTestProof || (opts != nil && (len(opts.RegressionTests) > 0 || len(opts.RegressionWaivers) > 0)) {
		nodes, nErr := resolver.ListWorkingObservations(ctx, filter)
		if nErr != nil {
			return 0, nErr
		}
		for _, n := range nodes {
			if isCritHighOpenNode(n) {
				critHighNodes = append(critHighNodes, n)
			}
		}
	}

	if len(critHighNodes) > 0 {
		testDiff := cachedTestDiff
		if opts != nil && opts.TestDiffOverride != "" {
			testDiff = opts.TestDiffOverride
		}
		reqs := make([]RegressionTestProof, 0, len(critHighNodes))
		for _, n := range critHighNodes {
			var testRef, waiver string
			if opts != nil {
				testRef = opts.RegressionTests[n.ID]
				waiver = opts.RegressionWaivers[n.ID]
			}
			reqs = append(reqs, RegressionTestProof{
				ObservationID: n.ID,
				TestRef:       testRef,
				WaiverReason:  waiver,
			})
		}
		verified, _ := VerifyRegressionTestProof(testDiff, reqs)
		result.TestProofs = verified
		status, missingIDs := summarizeTestProofs(verified)
		result.TestProofStatus = status
		if len(missingIDs) > 0 {
			if claims.RequireTestProof {
				return 0, fmt.Errorf("%w: missing or invalid regression test proof for %s", ErrTestProofRequired, strings.Join(missingIDs, ", "))
			}
			result.Warnings = append(result.Warnings, fmt.Sprintf("regression_test_proof_%s: %d CRIT/HIGH finding(s) resolved without verified test proof or >=16-char waiver (%s)", status, len(missingIDs), strings.Join(missingIDs, ", ")))
		}
	}

	var recs []storage.TestProofRecord
	if len(result.TestProofs) > 0 {
		recs = make([]storage.TestProofRecord, 0, len(result.TestProofs))
		for _, p := range result.TestProofs {
			if strings.TrimSpace(p.ObservationID) == "" {
				continue
			}
			recs = append(recs, storage.TestProofRecord{
				ObservationID:  p.ObservationID,
				Scope:          claims.Scope,
				RepoRootSHA256: claims.RepoRootSHA256,
				TestRef:        p.TestRef,
				WaiverReason:   p.WaiverReason,
				Status:         p.Status,
				Reason:         p.Reason,
			})
		}
	}

	if proofResolver, ok := mgr.Store().(storage.WorkingObservationProofResolver); ok {
		return proofResolver.ResolveWorkingObservationsWithProofs(ctx, filter, recs)
	}

	resolved, err := resolver.ResolveWorkingObservations(ctx, filter)
	if err != nil {
		return 0, err
	}
	if resolved > 0 && len(recs) > 0 {
		if tpStore, ok := mgr.Store().(storage.TestProofStore); ok {
			if pErr := tpStore.UpsertTestProofs(ctx, recs); pErr != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("test_proof_persist_failed: %v", pErr))
			}
		}
	}
	return resolved, nil
}

func isCritHighOpenNode(n *brain.MemoryNode) bool {
	if n == nil || !n.Derived || n.Status != "open" {
		return false
	}
	sev := strings.ToLower(strings.TrimSpace(n.Severity))
	return sev == "critical" || sev == "high"
}

func summarizeTestProofs(proofs []RegressionTestProof) (status string, missingIDs []string) {
	if len(proofs) == 0 {
		return "", nil
	}
	verifiedCount := 0
	waivedCount := 0
	for _, p := range proofs {
		switch p.Status {
		case TestProofStatusVerified:
			verifiedCount++
		case TestProofStatusWaived:
			waivedCount++
		default:
			missingIDs = append(missingIDs, p.ObservationID)
		}
	}
	covered := verifiedCount + waivedCount
	switch {
	case covered == len(proofs) && waivedCount == 0:
		return TestProofStatusVerified, nil
	case covered == len(proofs):
		return TestProofStatusWaived, nil
	case covered > 0:
		return TestProofStatusPartial, missingIDs
	default:
		return TestProofStatusMissing, missingIDs
	}
}

func selectPartialDiffEligibleNodes(
	ctx context.Context,
	resolver storage.WorkingObservationResolver,
	baseFilter storage.WorkingResolveFilter,
	claims *EvalTokenClaims,
	opts *SubmitOptions,
) ([]string, []*brain.MemoryNode, error) {
	nodes, err := resolver.ListWorkingObservations(ctx, baseFilter)
	if err != nil {
		return nil, nil, err
	}
	if len(nodes) == 0 {
		return nil, nil, nil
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
	var critHigh []*brain.MemoryNode
	for _, n := range nodes {
		if n == nil || !n.Derived || n.Status != "open" || n.Metadata == nil {
			continue
		}
		if explicitVerified[n.ID] || entryPointMatchesAuditedFiles(n.Metadata["entry_point"], auditedSet) {
			eligible = append(eligible, n.ID)
			if isCritHighOpenNode(n) {
				critHigh = append(critHigh, n)
			}
		}
	}
	return eligible, critHigh, nil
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
