package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/coppermind/pkg/graph"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
)

func (s *Server) callRemember(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	var input struct {
		Project     string `json:"project"`
		Scope       string `json:"scope"`
		Content     string `json:"content"`
		Category    string `json:"category"`
		SessionID   string `json:"session_id"`
		Provenance  string `json:"provenance"`
		Supersedes  string `json:"supersedes"`
		Rationale   string `json:"rationale"`
		AdvisoryRef string `json:"advisory_ref"`
		AuthorRole  string `json:"author_role"`
		AuthorID    string `json:"author_identity"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	gitCtx := gitscope.DetectContext(ctx, "")
	resolvedScope, err := scope.Resolve(input.Scope, "", gitCtx.RepoPath)
	if err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	prov := brain.ProvenanceLocalWorkspace
	if input.Provenance != "" {
		prov = brain.ProvenanceTier(input.Provenance)
	}

	node, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:      input.SessionID,
		Category:       input.Category,
		Scope:          resolvedScope,
		Content:        input.Content,
		Provenance:     prov,
		SupersedesID:   input.Supersedes,
		Rationale:      input.Rationale,
		AdvisoryRef:    input.AdvisoryRef,
		AuthorRole:     input.AuthorRole,
		AuthorIdentity: input.AuthorID,
	})
	if err != nil {
		return nil, err
	}

	targetProj := input.Project
	if targetProj == "" {
		targetProj = "active"
	}
	scopeLabel := ""
	if node.Scope != "" {
		scopeLabel = fmt.Sprintf(" scope=%q", node.Scope)
	}
	msg := fmt.Sprintf("Stored memory %s in vault %q%s [%s] (%s): %s", node.ID, targetProj, scopeLabel, node.Category, node.Provenance, node.Content)
	if node.SupersedesID != "" {
		msg = fmt.Sprintf("Stored memory %s in vault %q (superseded %s, status: %s): %s", node.ID, targetProj, node.SupersedesID, node.LifecycleStatus, node.Content)
	} else if warnings := graph.DetectConflicts(ctx, mgr, node); len(warnings) > 0 {
		msg += fmt.Sprintf("\n⚠ Contradiction Radar: potential conflict with %s (%s, sim=%.2f): %s\n  Tip: %s",
			warnings[0].ConflictingNodeID, warnings[0].AuthorityTier, warnings[0].Similarity, warnings[0].Summary, warnings[0].SuggestedAction)
	}
	return &ToolCallResult{
		Content: []TextContent{{Type: "text", Text: msg}},
	}, nil
}

func (s *Server) callRecall(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	var input struct {
		Project             string   `json:"project"`
		Scope               string   `json:"scope"`
		ScopeMode           string   `json:"scope_mode"`
		Query               string   `json:"query"`
		Category            string   `json:"category"`
		SessionID           string   `json:"session_id"`
		Limit               int      `json:"limit"`
		MinScore            float32  `json:"min_score"`
		Lens                string   `json:"lens"`
		DetectedSDKs        []string `json:"detected_sdks"`
		Triggers            []string `json:"triggers"`
		IncludeWhy          bool     `json:"include_why"`
		IncludeObservations *bool    `json:"include_observations"`
		IncludeSuperseded   bool     `json:"include_superseded"`
		Tier                string   `json:"tier"`
		Since               string   `json:"since"`
		Before              string   `json:"before"`
		Hops                *int     `json:"hops"`
		EmitReceipt         bool     `json:"emit_receipt"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	effectiveSessionID := strings.TrimSpace(input.SessionID)
	var conjoinerSIRID string
	if meta != nil {
		if effectiveSessionID == "" {
			if meta.FabrialSessionID != "" {
				effectiveSessionID = meta.FabrialSessionID
			} else if meta.SessionID != "" {
				effectiveSessionID = meta.SessionID
			}
		}
		conjoinerSIRID = meta.ConjoinerSIRID
	}

	maybeEmitReceipt := func(lensName string, resultsCount int) (any, error) {
		if !input.EmitReceipt {
			return nil, nil
		}
		openHigh := countOpenHighObservations(ctx, mgr)
		emitted, rErr := EmitIdeationReceipt(ctx, IdeationReceiptInput{
			SessionID:            effectiveSessionID,
			ConjoinerSIRID:       conjoinerSIRID,
			Lens:                 lensName,
			Query:                input.Query,
			Scope:                strings.TrimSpace(input.Scope),
			ResultsCount:         resultsCount,
			OpenHighObservations: openHigh,
		})
		if rErr != nil {
			return nil, rErr
		}
		if emitted == nil {
			return nil, nil
		}
		return map[string]any{
			"receipt_id":             emitted.ReceiptID,
			"receipt_path":           emitted.FilePath,
			"session_id":             emitted.SessionID,
			"signed":                 emitted.Signed,
			"lens":                   lensName,
			"results_count":          resultsCount,
			"open_high_observations": openHigh,
		}, nil
	}

	// Fast-path: Mentor Cognitive Lens (sub-5ms lock-free WAL read, hard ceiling 2 cards, <=120 tokens/nudge)
	if strings.EqualFold(strings.TrimSpace(input.Lens), "mentor") {
		gitCtx := gitscope.DetectContext(ctx, "")
		resolvedScope, scErr := scope.Resolve(input.Scope, "", gitCtx.RepoPath)
		if scErr != nil {
			return nil, fmt.Errorf("validation failed: %w", scErr)
		}
		scMode := scope.ModeAncestors
		if strings.TrimSpace(input.ScopeMode) != "" {
			parsedMode, mErr := scope.ParseMode(input.ScopeMode)
			if mErr != nil {
				return nil, fmt.Errorf("validation failed: %w", mErr)
			}
			scMode = parsedMode
		}
		var allowScope func(string) bool
		if mgr != nil {
			if pol, hasPol := mgr.Policy(); hasPol {
				if resolvedScope != "" && !pol.ScopeAllowed(resolvedScope) {
					return nil, fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, resolvedScope)
				}
				if scMode == scope.ModeAll && !pol.ScopeAllowed("") {
					return nil, fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied)
				}
				allowScope = pol.ScopeAllowed
			}
		}
		mentorLens := s.mentorLens
		if input.Project != "" || mentorLens == nil {
			var st brain.MemoryStore
			if mgr != nil {
				st = mgr.Store()
			}
			mentorLens = lenses.NewSQLiteMentorLens(st, embedding.NewLocalHashEmbedder(128))
		}
		nudges, mErr := mentorLens.MatchContextScoped(ctx, input.Query, input.DetectedSDKs, resolvedScope, scMode, allowScope, input.Limit)
		if mErr != nil {
			return nil, mErr
		}
		sc, rErr := maybeEmitReceipt("mentor", len(nudges))
		if rErr != nil {
			return nil, rErr
		}
		if len(nudges) == 0 {
			return &ToolCallResult{
				Content:           []TextContent{{Type: "text", Text: "No matching security mentor nudges found. Import capsules with `coppermind capsule import <file>`."}},
				StructuredContent: sc,
			}, nil
		}
		return &ToolCallResult{
			Content:           []TextContent{{Type: "text", Text: lenses.FormatMentorNudges(nudges)}},
			StructuredContent: sc,
		}, nil
	}

	// Fast-path: PO & Requirements Cognitive Lens (sub-5ms ephemeral read-only, max 3 criteria, <=180 tokens)
	if strings.EqualFold(strings.TrimSpace(input.Lens), "requirements") || strings.EqualFold(strings.TrimSpace(input.Lens), "po-mentor") {
		reqLens := s.requirementsLens
		if input.Project != "" || reqLens == nil {
			var st brain.MemoryStore
			if mgr != nil {
				st = mgr.Store()
			}
			reqLens = lenses.NewSQLiteRequirementsLens(st, embedding.NewLocalHashEmbedder(128))
		}
		triggers := make([]capsule.TriggerFlag, 0, len(input.Triggers))
		for _, t := range input.Triggers {
			parsed, parseErr := capsule.ParseTriggerFlags(SanitizeSingleLine(t))
			if parseErr != nil {
				return nil, parseErr
			}
			triggers = append(triggers, parsed...)
		}
		criteria, cErr := reqLens.SuggestCriteriaContext(ctx, input.Query, triggers, input.Limit)
		if cErr != nil {
			return nil, cErr
		}
		sc, rErr := maybeEmitReceipt("requirements", len(criteria))
		if rErr != nil {
			return nil, rErr
		}
		return &ToolCallResult{
			Content:           []TextContent{{Type: "text", Text: lenses.FormatRequirementsMarkdown(criteria, input.IncludeWhy)}},
			StructuredContent: sc,
		}, nil
	}

	if input.Limit <= 0 {
		input.Limit = 5
	}

	includeObs := true
	if input.IncludeObservations != nil {
		includeObs = *input.IncludeObservations
	}

	var createdAfter, createdBefore *time.Time
	if strings.TrimSpace(input.Since) != "" {
		t, pErr := brain.ResolveTemporalBoundContext(ctx, input.Since, "", time.Now().UTC())
		if pErr != nil {
			return nil, fmt.Errorf("validation failed: %w", pErr)
		}
		createdAfter = &t
	}
	if strings.TrimSpace(input.Before) != "" {
		t, pErr := brain.ResolveTemporalBoundContext(ctx, input.Before, "", time.Now().UTC())
		if pErr != nil {
			return nil, fmt.Errorf("validation failed: %w", pErr)
		}
		createdBefore = &t
	}
	hops := 1
	if input.Hops != nil {
		hops = *input.Hops
		if hops < 0 {
			hops = 0
		} else if hops > 2 {
			hops = 2
		}
	}

	gitCtx := gitscope.DetectContext(ctx, "")
	resolvedScope, scErr := scope.Resolve(input.Scope, "", gitCtx.RepoPath)
	if scErr != nil {
		return nil, fmt.Errorf("validation failed: %w", scErr)
	}
	var parsedScopeMode scope.Mode
	if strings.TrimSpace(input.ScopeMode) != "" {
		m, mErr := scope.ParseMode(input.ScopeMode)
		if mErr != nil {
			return nil, fmt.Errorf("validation failed: %w", mErr)
		}
		parsedScopeMode = m
	}

	results, err := mgr.Recall(ctx, brain.RecallRequest{
		SessionID:           input.SessionID,
		Category:            input.Category,
		Scope:               resolvedScope,
		ScopeMode:           parsedScopeMode,
		ActiveScope:         resolvedScope,
		Query:               input.Query,
		Limit:               input.Limit,
		MinScore:            input.MinScore,
		Hybrid:              true,
		SourceLens:          input.Lens,
		IncludeObservations: includeObs,
		IncludeSuperseded:   input.IncludeSuperseded,
		AuthorityTier:       input.Tier,
		CreatedAfter:        createdAfter,
		CreatedBefore:       createdBefore,
		Hops:                hops,
	})
	if err != nil {
		return nil, err
	}

	lensTag := strings.TrimSpace(input.Lens)
	if lensTag == "" {
		lensTag = "hybrid"
	}
	sc, err := maybeEmitReceipt(lensTag, len(results))
	if err != nil {
		return nil, err
	}

	if len(results) == 0 {
		return &ToolCallResult{
			Content:           []TextContent{{Type: "text", Text: "No matching memories found."}},
			StructuredContent: sc,
		}, nil
	}

	targetProj := input.Project
	if targetProj == "" {
		targetProj = "active"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Found %d relevant memories in project vault %q:\n\n", len(results), targetProj)
	for i, r := range results {
		isLearning := r.Node.Category == "learning" ||
			r.Node.Category == "architectural-learning" ||
			r.Node.Category == "lesson" ||
			r.Node.Category == "learnings" ||
			strings.Contains(r.Node.Content, "[ARCHITECTURAL LEARNING") ||
			strings.Contains(r.Node.Content, "**Remediation:**") ||
			strings.Contains(r.Node.Content, "**remediation:**")

		tierBadge := r.Node.AuthorityTier
		if tierBadge == "" {
			tierBadge = "TIER_3_EPISODIC"
		}
		catBadge := r.Node.Category
		if isLearning && !strings.Contains(catBadge, "learning") {
			catBadge = catBadge + " (learning)"
		}

		scopeBadge := ""
		if r.Node.Scope != "" {
			scopeBadge = " | scope:" + r.Node.Scope
		}
		fmt.Fprintf(&sb, "%d. [Score: %.3f] [%s | %s%s | %s]\n",
			i+1, r.Score, tierBadge, catBadge, scopeBadge, r.Node.Provenance)
		if len(r.GraphLinks) > 0 {
			fmt.Fprintf(&sb, "   [linked via: %s]\n", strings.Join(r.GraphLinks, ", "))
		}
		if isLearning {
			sb.WriteString("   💡 ARCHITECTURAL LEARNING / INVARIANT:\n")
		}
		fmt.Fprintf(&sb, "   %s\n", r.Node.Content)
		if len(r.Observations) > 0 {
			synthesizerObs := 0
			for _, obs := range r.Observations {
				if obs.SourceLens == "synthesizer" {
					synthesizerObs++
				}
			}
			if synthesizerObs > 0 {
				fmt.Fprintf(&sb, "   ↳ Synthesized Architectural Learnings (%d):\n", synthesizerObs)
			} else {
				fmt.Fprintf(&sb, "   ↳ Linked Observations (%d):\n", len(r.Observations))
			}
			for _, obs := range r.Observations {
				fmt.Fprintf(&sb, "     • [%s] (%s): %s\n",
					strings.ToUpper(obs.Severity), obs.SourceLens, obs.Content)
			}
		}
		sb.WriteString("\n")
	}

	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: strings.TrimSpace(sb.String())}},
		StructuredContent: sc,
	}, nil
}

func countOpenHighObservations(ctx context.Context, mgr *brain.Manager) int {
	if mgr == nil || mgr.Store() == nil {
		return 0
	}
	obs, err := mgr.ListObservations(ctx, "", "", "open", "high", 1000)
	if err != nil {
		return 0
	}
	return len(obs)
}
