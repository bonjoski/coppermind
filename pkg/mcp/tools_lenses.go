package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

type lensPrepareInput struct {
	Lens           string   `json:"lens"`
	Lenses         []string `json:"lenses"`
	Preset         string   `json:"preset"`
	RepoPath       string   `json:"repo_path"`
	DiffMode       string   `json:"diff_mode"`
	FilePaths      []string `json:"file_paths"`
	SinceEvalToken string   `json:"since_eval_token"`
	TargetID       string   `json:"target_id"`
	Content        string   `json:"content"`
	FilePath       string   `json:"file_path"`
	Project        string   `json:"project"`
	Scope          string   `json:"scope"`
	SessionID      string   `json:"session_id"`
	FromInbox      bool     `json:"from_inbox"`
	Force          bool     `json:"force"`
}

func (s *Server) prepareLensBundle(ctx context.Context, input lensPrepareInput, meta *ToolCallMeta) (*lenses.PreparedLensBundle, error) {
	if s.hostEval == nil {
		return nil, fmt.Errorf("host evaluator is not initialized")
	}

	lensName := strings.ToLower(strings.TrimSpace(input.Lens))
	presetName := strings.ToLower(strings.TrimSpace(input.Preset))
	hasBatch := len(input.Lenses) > 0
	sinceToken := strings.TrimSpace(input.SinceEvalToken)
	if presetName != "" && (lensName != "" || hasBatch) {
		return nil, fmt.Errorf("%w: preset is mutually exclusive with lens and lenses", lenses.ErrInvalidBatchArgs)
	}
	if lensName != "" && hasBatch {
		return nil, fmt.Errorf("%w: lens and lenses are mutually exclusive", lenses.ErrInvalidBatchArgs)
	}
	if input.FromInbox && presetName != "" {
		return nil, fmt.Errorf("%w: from_inbox cannot be combined with preset", lenses.ErrInvalidBatchArgs)
	}
	effectiveLenses := input.Lenses
	if presetName != "" {
		resolvedPreset, pErr := lenses.ResolveLensPreset(presetName)
		if pErr != nil {
			return nil, pErr
		}
		effectiveLenses = resolvedPreset
		hasBatch = true
	}
	if lensName == "" && !hasBatch {
		return nil, fmt.Errorf("%w: either preset, lenses, or lens is required", lenses.ErrUnknownLens)
	}
	if input.FromInbox && hasBatch {
		return nil, fmt.Errorf("%w: from_inbox cannot be combined with batched lenses", lenses.ErrInvalidBatchArgs)
	}
	if input.FromInbox && sinceToken != "" {
		return nil, fmt.Errorf("%w: from_inbox cannot be combined with since_eval_token", lenses.ErrInvalidBatchArgs)
	}
	if sinceToken != "" && strings.TrimSpace(input.RepoPath) == "" {
		return nil, fmt.Errorf("%w: since_eval_token requires repo_path", lenses.ErrInvalidBatchArgs)
	}
	if sinceToken != "" && strings.TrimSpace(input.TargetID) != "" {
		return nil, fmt.Errorf("%w: target_id cannot be combined with since_eval_token", lenses.ErrInvalidBatchArgs)
	}
	if sinceToken != "" && strings.EqualFold(strings.TrimSpace(input.DiffMode), "head") {
		return nil, fmt.Errorf("%w: since_eval_token is only supported for working or staged diffs", lenses.ErrInvalidBatchArgs)
	}

	var lensCfg *lenses.LensConfig
	var batchConfigs []*lenses.LensConfig
	var batchNames []string
	if hasBatch {
		if len(effectiveLenses) < 2 || len(effectiveLenses) > lenses.MaxBatchLenses {
			return nil, fmt.Errorf("%w: lenses array requires between 2 and %d lenses, got %d (use lens for single-lens audits)", lenses.ErrInvalidBatchArgs, lenses.MaxBatchLenses, len(effectiveLenses))
		}
		seen := make(map[string]bool, len(effectiveLenses))
		for _, rawLens := range effectiveLenses {
			norm := strings.ToLower(strings.TrimSpace(rawLens))
			if norm == "" {
				return nil, fmt.Errorf("%w: empty lens entry in lenses array", lenses.ErrUnknownLens)
			}
			if seen[norm] {
				return nil, fmt.Errorf("%w: duplicate lens %q in lenses array", lenses.ErrInvalidBatchArgs, norm)
			}
			cfg, ok := s.lensConfig.GetLens(norm)
			if !ok {
				return nil, fmt.Errorf("%w: %q", lenses.ErrUnknownLens, norm)
			}
			seen[norm] = true
			batchConfigs = append(batchConfigs, cfg)
			batchNames = append(batchNames, norm)
		}
	} else {
		var ok bool
		lensCfg, ok = s.lensConfig.GetLens(lensName)
		if !ok {
			return nil, fmt.Errorf("%w: %q", lenses.ErrUnknownLens, lensName)
		}
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	targetID := strings.TrimSpace(input.TargetID)
	if input.FromInbox && targetID == "" && strings.TrimSpace(input.Content) == "" {
		if inboxStore, ok := mgr.Store().(storage.InboxStore); ok {
			tkt, pErr := inboxStore.PeekOldestPendingTicket(ctx, lensName)
			if pErr != nil {
				return nil, pErr
			}
			if tkt == nil {
				return &lenses.PreparedLensBundle{
					Skipped:    true,
					SkipReason: "inbox_empty",
					LensName:   lensName,
				}, nil
			}
			targetID = tkt.MemoryID
			input.Force = true // Commit already matched pre-filter when queued
		}
	}

	if targetID == "" && strings.TrimSpace(input.Content) == "" && strings.TrimSpace(input.RepoPath) == "" {
		return nil, fmt.Errorf("invalid arguments: either repo_path, target_id, content, or from_inbox=true is required")
	}

	effectiveSessionID := strings.TrimSpace(input.SessionID)
	if effectiveSessionID == "" && meta != nil {
		if meta.FabrialSessionID != "" {
			effectiveSessionID = strings.TrimSpace(meta.FabrialSessionID)
		} else if meta.SessionID != "" {
			effectiveSessionID = strings.TrimSpace(meta.SessionID)
		}
	}

	var candidate *brain.MemoryNode
	var autoScopeRepoRoot string
	var deltaCtx *lenses.DeltaContext
	projName := s.effectiveProjectName(input.Project)

	if targetID != "" {
		if mgr == nil || mgr.Store() == nil {
			return nil, fmt.Errorf("memory store not available for target_id lookup")
		}
		node, getErr := mgr.Store().GetByID(ctx, targetID)
		if getErr != nil || node == nil {
			return nil, fmt.Errorf("validation failed: target_id %q not found", targetID)
		}
		cp := *node
		if cp.Metadata != nil {
			metaCopy := make(map[string]string, len(cp.Metadata)+1)
			for k, v := range cp.Metadata {
				metaCopy[k] = v
			}
			cp.Metadata = metaCopy
		}
		if strings.TrimSpace(input.FilePath) != "" {
			if cp.Metadata == nil {
				cp.Metadata = make(map[string]string)
			}
			cp.Metadata["file_path"] = strings.TrimSpace(input.FilePath)
		}
		if effectiveSessionID != "" {
			cp.SessionID = effectiveSessionID
		}
		candidate = &cp
	} else if strings.TrimSpace(input.RepoPath) != "" {
		// Validate caller file_paths fail-closed up front (even in delta or staged mode).
		if len(input.FilePaths) > 0 {
			if _, fpErr := lenses.ValidateRelativeGitPaths(input.FilePaths); fpErr != nil {
				return nil, fmt.Errorf("validation failed: %w", fpErr)
			}
		}
		// Pre-verify since_eval_token HMAC & TTL up front before spawning git diff (zero Hop Tax on forged tokens).
		if sinceToken != "" {
			if _, preErr := s.hostEval.VerifyDeltaTokenIntegrityAndTTL(sinceToken, lenses.DefaultDeltaLineageTTL); preErr != nil {
				return nil, preErr
			}
		}
		// In delta mode (since_eval_token set), read the full diff first so we can verify
		// worktree lineage and compute exact delta files against the prior round's snapshot.
		initialFilePaths := input.FilePaths
		if sinceToken != "" {
			initialFilePaths = nil
		}
		diffRes, dErr := lenses.ReadRepoGitDiff(ctx, input.RepoPath, input.DiffMode, initialFilePaths)
		if dErr != nil {
			return nil, fmt.Errorf("validation failed: %w", dErr)
		}
		autoScopeRepoRoot = diffRes.RepoRoot
		fullChangedFiles := diffRes.ChangedFiles

		// Resolve effective scope up front so delta lineage verification binds the exact scope.
		resolvedScope := ""
		if strings.TrimSpace(input.Scope) != "" {
			normSc, scErr := scope.Normalize(input.Scope)
			if scErr != nil {
				return nil, fmt.Errorf("validation failed: %w", scErr)
			}
			resolvedScope = normSc
		} else if autoSc, scErr := scope.ResolveFromDir(autoScopeRepoRoot, autoScopeRepoRoot); scErr == nil && autoSc != "" {
			resolvedScope = autoSc
		}

		isPartial := len(input.FilePaths) > 0
		priorRequireTestProof := false
		if sinceToken != "" {
			repoRootSHA := lenses.ComputeRepoRootSHA256(diffRes.RepoRoot)
			priorClaims, vErr := s.hostEval.VerifyDeltaLineageToken(sinceToken, projName, resolvedScope, repoRootSHA, effectiveSessionID, lenses.DefaultDeltaLineageTTL)
			if vErr != nil {
				return nil, vErr
			}
			priorRequireTestProof = priorClaims.RequireTestProof
			if priorClaims.DiffMode != diffRes.DiffMode {
				return nil, fmt.Errorf("%w: since_eval_token diff_mode %q does not match %q", lenses.ErrInvalidBatchArgs, priorClaims.DiffMode, diffRes.DiffMode)
			}
			nextRound, rErr := lenses.NextRoundNumber(priorClaims)
			if rErr != nil {
				return nil, rErr
			}
			verifyFixes := lenses.CollectVerifyFixes(ctx, mgr, priorClaims, effectiveSessionID)
			deltaCtx = &lenses.DeltaContext{
				BaseDiffSHA256:   priorClaims.TargetSHA256,
				RoundNumber:      nextRound,
				FullChangedFiles: fullChangedFiles,
				VerifyFixes:      verifyFixes,
			}

			requestedLenses := []string{lensName}
			if len(batchNames) > 0 {
				requestedLenses = batchNames
			}

			if strings.TrimSpace(diffRes.DiffText) != "" {
				if diffRes.DiffMode == "working" && lenses.LensesCoveredByPrior(requestedLenses, priorClaims) {
					deltaFiles, allCurrent, fallbackFull, deltaWarn := s.hostEval.ComputeDeltaFiles(priorClaims, diffRes.RepoRoot, diffRes.ChangedFiles, diffRes.TruncatedFiles, input.FilePaths)
					if len(allCurrent) > 0 {
						deltaCtx.FullChangedFiles = allCurrent
					}
					if !fallbackFull {
						narrowRes, nErr := lenses.ReadRepoGitDiff(ctx, input.RepoPath, diffRes.DiffMode, deltaFiles)
						if nErr == nil && strings.TrimSpace(narrowRes.DiffText) != "" && len(narrowRes.TruncatedFiles) == 0 {
							diffRes = narrowRes
							deltaCtx.DeltaMode = true
							deltaCtx.DeltaFiles = deltaFiles
							isPartial = true
						} else {
							deltaCtx.Warnings = append(deltaCtx.Warnings, "delta_fallback_full_diff")
							isPartial = false
						}
					} else {
						if deltaWarn != "" {
							deltaCtx.Warnings = append(deltaCtx.Warnings, deltaWarn)
						}
						isPartial = false
					}
				} else {
					deltaCtx.Warnings = append(deltaCtx.Warnings, "delta_fallback_full_diff")
					isPartial = false
				}
			}
		}

		if strings.TrimSpace(diffRes.DiffText) == "" {
			skipLens := lensName
			var sortedBatch []string
			if len(batchNames) > 0 {
				sortedBatch = make([]string, len(batchNames))
				copy(sortedBatch, batchNames)
				sort.Strings(sortedBatch)
				skipLens = lenses.BatchLensLabel(sortedBatch)
			}
			return &lenses.PreparedLensBundle{
				Skipped:    true,
				SkipReason: "empty_git_diff",
				LensName:   skipLens,
				Lenses:     sortedBatch,
				InputKind:  "git_diff",
			}, nil
		}
		nodeMeta := map[string]string{
			"input_kind": "git_diff",
			"repo_path":  diffRes.RepoRoot,
			"git_repo":   filepath.Base(diffRes.RepoRoot),
			"diff_mode":  diffRes.DiffMode,
		}
		if isPartial {
			nodeMeta["is_partial_diff"] = "true"
		}
		if len(diffRes.ChangedFiles) > 0 {
			if rawCF, mErr := json.Marshal(diffRes.ChangedFiles); mErr == nil {
				nodeMeta["changed_files_json"] = string(rawCF)
			}
			if strings.TrimSpace(input.FilePath) == "" {
				nodeMeta["file_path"] = diffRes.ChangedFiles[0]
			}
		}
		if len(diffRes.TruncatedFiles) > 0 {
			if rawTF, mErr := json.Marshal(diffRes.TruncatedFiles); mErr == nil {
				nodeMeta["truncated_files_json"] = string(rawTF)
			}
		}
		requireTestProof := priorRequireTestProof
		if autoScopeRepoRoot != "" {
			cfgDir := autoScopeRepoRoot
			if absIn, aErr := filepath.Abs(input.RepoPath); aErr == nil {
				cfgDir = absIn
			}
			wsCfg, cfgErr := scope.LoadConfigFromDir(cfgDir, autoScopeRepoRoot)
			if cfgErr != nil {
				return nil, fmt.Errorf("validation failed: %w", cfgErr)
			}
			if wsCfg != nil && wsCfg.RequireTestProof {
				requireTestProof = true
			}
		}
		if requireTestProof {
			nodeMeta["require_test_proof"] = "true"
		}
		if fp := strings.TrimSpace(input.FilePath); fp != "" {
			nodeMeta["file_path"] = fp
		}
		candidate = &brain.MemoryNode{
			SessionID:  effectiveSessionID,
			Scope:      resolvedScope,
			Category:   "code",
			Content:    diffRes.DiffText,
			Provenance: brain.ProvenanceLocalWorkspace,
			Metadata:   nodeMeta,
			CreatedAt:  time.Now().UTC(),
		}
	} else {
		var nodeMeta map[string]string
		if fp := strings.TrimSpace(input.FilePath); fp != "" {
			nodeMeta = map[string]string{"file_path": fp}
		}
		candidate = &brain.MemoryNode{
			SessionID:  effectiveSessionID,
			Category:   "code",
			Content:    input.Content,
			Provenance: brain.ProvenanceLocalWorkspace,
			Metadata:   nodeMeta,
			CreatedAt:  time.Now().UTC(),
		}
	}
	if strings.TrimSpace(input.Scope) != "" && candidate.Scope == "" {
		normSc, scErr := scope.Normalize(input.Scope)
		if scErr != nil {
			return nil, fmt.Errorf("validation failed: %w", scErr)
		}
		candidate.Scope = normSc
	} else if autoScopeRepoRoot != "" && candidate.Scope == "" {
		if resolvedSc, scErr := scope.ResolveFromDir(autoScopeRepoRoot, autoScopeRepoRoot); scErr == nil && resolvedSc != "" {
			candidate.Scope = resolvedSc
		}
	}

	if len(batchConfigs) >= 2 {
		return s.hostEval.PrepareBatchWithOptions(ctx, mgr, projName, batchConfigs, candidate, input.Force, deltaCtx)
	}
	return s.hostEval.PrepareWithOptions(ctx, mgr, projName, lensCfg, candidate, input.Force, deltaCtx)
}

func (s *Server) callLensPrepare(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	var input lensPrepareInput
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	bundle, err := s.prepareLensBundle(ctx, input, meta)
	if err != nil {
		return nil, err
	}

	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("failed marshaling prepared lens bundle: %w", err)
	}

	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: bundle,
	}, nil
}

func (s *Server) callLensSubmit(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	if s.hostEval == nil {
		return nil, fmt.Errorf("host evaluator is not initialized")
	}

	var input struct {
		EvalToken              string            `json:"eval_token"`
		FindingsJSON           json.RawMessage   `json:"findings_json"`
		Project                string            `json:"project"`
		SessionID              string            `json:"session_id"`
		EmitReceipt            bool              `json:"emit_receipt"`
		ResolvePriorRound      *bool             `json:"resolve_prior_round"`
		ResolvedObservationIDs []string          `json:"resolved_observation_ids"`
		RegressionTests        map[string]string `json:"regression_tests"`
		RegressionWaivers      map[string]string `json:"regression_waivers"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	if strings.TrimSpace(input.EvalToken) == "" {
		return nil, lenses.ErrEvalTokenInvalid
	}

	rawFindings, err := decodeFindingsJSONArg(input.FindingsJSON)
	if err != nil {
		return nil, err
	}

	effectiveSessionID := strings.TrimSpace(input.SessionID)
	var conjoinerSIRID string
	if meta != nil {
		if effectiveSessionID == "" {
			if meta.FabrialSessionID != "" {
				effectiveSessionID = strings.TrimSpace(meta.FabrialSessionID)
			} else if meta.SessionID != "" {
				effectiveSessionID = strings.TrimSpace(meta.SessionID)
			}
		}
		conjoinerSIRID = meta.ConjoinerSIRID
	}

	// Verify token claims up front (without consuming replay) to resolve isolated project vault safely.
	claims, err := s.hostEval.VerifyTokenClaims(input.EvalToken)
	if err != nil {
		return nil, err
	}

	targetProject := strings.TrimSpace(input.Project)
	if targetProject != "" && claims.Project != "" && targetProject != claims.Project {
		return nil, fmt.Errorf("%w: project mismatch", lenses.ErrEvalTokenInvalid)
	}
	projectForMgr := targetProject
	if projectForMgr == "" && claims.Project != "" {
		if s.defaultProject != "" || claims.Project != "default" {
			projectForMgr = claims.Project
		}
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, projectForMgr)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	subRes, err := s.hostEval.SubmitWithOptions(ctx, mgr, input.EvalToken, rawFindings, effectiveSessionID, &lenses.SubmitOptions{
		ResolvePriorRound:      input.ResolvePriorRound,
		ResolvedObservationIDs: input.ResolvedObservationIDs,
		RegressionTests:        input.RegressionTests,
		RegressionWaivers:      input.RegressionWaivers,
	})
	if err != nil {
		return nil, err
	}

	// Atomically close any matching pending inbox ticket for each audited (lens, target_id)
	if claims.TargetID != "" {
		if inboxStore, ok := mgr.Store().(storage.InboxStore); ok {
			for _, activeLens := range claims.ActiveLenses() {
				_ = inboxStore.ResolvePendingTicketsByMemory(ctx, activeLens, claims.TargetID)
			}
		}
	}

	if input.EmitReceipt {
		receiptSession := effectiveSessionID
		if receiptSession == "" {
			receiptSession = claims.SessionID
		}
		openHigh := countOpenHighObservations(ctx, mgr)
		emitted, rErr := EmitIdeationReceipt(ctx, IdeationReceiptInput{
			SessionID:            receiptSession,
			ConjoinerSIRID:       conjoinerSIRID,
			Lens:                 subRes.LensName,
			Query:                fmt.Sprintf("host_eval:%s:%s", subRes.LensName, claims.TargetSHA256),
			Scope:                claims.Scope,
			ResultsCount:         subRes.AcceptedCount,
			OpenHighObservations: openHigh,
			PerLensCounts:        subRes.PerLensCounts,
		})
		if rErr != nil {
			return nil, rErr
		}
		if emitted != nil {
			subRes.ReceiptID = emitted.ReceiptID
		}
	}

	raw, err := json.Marshal(subRes)
	if err != nil {
		return nil, fmt.Errorf("failed marshaling submission result: %w", err)
	}

	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: subRes,
	}, nil
}

func decodeFindingsJSONArg(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", fmt.Errorf("%w: findings_json is required", lenses.ErrInvalidFindingsJSON)
	}
	if strings.HasPrefix(trimmed, `"`) {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return "", fmt.Errorf("%w: %w", lenses.ErrInvalidFindingsJSON, err)
		}
		return str, nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return trimmed, nil
	}
	return "", fmt.Errorf("%w: findings_json must be a JSON string or object", lenses.ErrInvalidFindingsJSON)
}
