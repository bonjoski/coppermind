package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
)

func runRemember(args []string) int {
	fs := newFlagSet("remember")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault (e.g. github, personal, work)")
	category := fs.String("category", "general", "Category (architecture, convention, decision, runbook)")
	session := fs.String("session", "default", "Session or worktree identifier")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope (e.g. platform/payments/webhooks; resolves via COPPERMIND_SCOPE or .coppermind.yaml)")
	ttl := fs.Duration("ttl", 0, "Optional TTL (e.g. 24h, 30m) after which the memory expires")
	supersedes := fs.String("supersedes", "", "UUID of previous memory node to supersede and tombstone")
	rationale := fs.String("rationale", "", "Mandatory rationale when superseding an existing memory")
	advisory := fs.String("advisory", "", "Advisory reference (e.g. ADR-042)")
	role := fs.String("role", "", "Author role for epistemic validation (e.g. architect, product_owner, developer)")
	author := fs.String("author", "", "Author identity (email, handle, or key thumbprint)")
	provenanceStr := fs.String("provenance", string(brain.ProvenanceLocalWorkspace), "Provenance taint tier (TRUST_LOCAL_WORKSPACE, TAINT_SHARED_DOC, TAINT_EXTERNAL_USER, TAINT_UNTRUSTED_WEB)")
	asJSON := fs.Bool("json", false, "Emit stored memory metadata as JSON")
	quiet := fs.Bool("quiet", false, "Print only the stored memory ID")
	fs.BoolVar(quiet, "q", false, "Print only the stored memory ID (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind remember [--category <cat>] [--scope <scope>] [--json] [-q] (<content> | -)\n\nStore an architectural fact, decision, or runbook into memory. Pass '-' to read content from stdin."); code >= 0 {
		return code
	}

	provenance, provErr := brain.ParseProvenanceTier(*provenanceStr)
	if provErr != nil {
		return exitError(ExitUsage, "INVALID_PROVENANCE", provErr.Error(), "Valid values: TRUST_LOCAL_WORKSPACE, TAINT_SHARED_DOC, TAINT_EXTERNAL_USER, TAINT_UNTRUSTED_WEB.", *asJSON)
	}

	rest := fs.Args()
	var content string
	if len(rest) == 1 && rest[0] == "-" {
		stdinText, sErr := readBoundedStdin(1024 * 1024)
		if sErr != nil {
			return exitError(ExitUsage, "STDIN_ERROR", sErr.Error(), "", *asJSON)
		}
		content = stdinText
	} else if len(rest) == 0 {
		return exitError(ExitUsage, "MISSING_CONTENT", "content is required (or pass '-' to read from stdin)", "Usage: coppermind remember [--category <cat>] (<content> | -)", *asJSON)
	} else {
		content = strings.Join(rest, " ")
	}
	if strings.TrimSpace(content) == "" {
		return exitError(ExitUsage, "EMPTY_CONTENT", "memory content cannot be empty", "", *asJSON)
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer func() { _ = mgr.Close() }()

	authorRole := strings.TrimSpace(*role)
	if authorRole == "" {
		if *category == "architecture" || *category == "convention" {
			authorRole = "developer"
		} else {
			authorRole = "contributor"
		}
	}
	authorID := strings.TrimSpace(*author)
	if authorID == "" {
		authorID = os.Getenv("USER")
		if authorID == "" {
			authorID = "local-operator"
		}
	}

	enforcer := authz.NewDefaultPolicyEnforcer()
	claims := authz.SubjectClaims{
		Subject: authorID,
		Role:    authorRole,
	}

	writeReq := authz.MemoryWriteRequest{
		Category:     *category,
		Content:      content,
		SupersedesID: supersedes,
		Rationale:    *rationale,
		AdvisoryRef:  *advisory,
	}

	tier, status, authErr := enforcer.AuthorizeWrite(context.Background(), claims, writeReq)
	if authErr != nil && status == authz.StatusRejected {
		return exitError(ExitPolicyBlocked, "POLICY_BLOCKED", fmt.Sprintf("%v (role %q cannot write category %q)", authErr, authorRole, *category), "Use an authorized --role or omit privileged category.", *asJSON)
	}

	if *supersedes != "" && *rationale == "" {
		return exitError(ExitUsage, "MISSING_RATIONALE", "--rationale is required when superseding an existing memory node", "", *asJSON)
	}

	gitCtx := gitscope.Detect("")
	resolvedScope, scErr := scope.Resolve(*scopeFlag, "", gitCtx.RepoPath)
	if scErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "", *asJSON)
	}

	node, err := mgr.Remember(context.Background(), brain.RememberRequest{
		SessionID:       *session,
		Category:        *category,
		Scope:           resolvedScope,
		Content:         content,
		Provenance:      provenance,
		TTL:             *ttl,
		AuthorityTier:   authz.TierToString(tier),
		LifecycleStatus: string(status),
		AuthorIdentity:  authorID,
		AuthorRole:      authorRole,
		SupersedesID:    *supersedes,
		Rationale:       *rationale,
		AdvisoryRef:     *advisory,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(map[string]any{
			"id":               node.ID,
			"project":          activeProj,
			"scope":            node.Scope,
			"category":         node.Category,
			"authority_tier":   node.AuthorityTier,
			"lifecycle_status": node.LifecycleStatus,
			"expires_at":       node.ExpiresAt,
		})
		return ExitOK
	}
	if *quiet {
		fmt.Println(node.ID)
		return ExitOK
	}

	expMsg := ""
	if node.ExpiresAt != nil {
		expMsg = fmt.Sprintf(" (expires %s)", node.ExpiresAt.Format("2006-01-02 15:04"))
	}
	scopeMsg := ""
	if node.Scope != "" {
		scopeMsg = fmt.Sprintf(" scope=%q", node.Scope)
	}

	if status == authz.StatusProposed {
		fmt.Printf("⚠ Write intercepted: role %q lacks authority for %s. Quarantined as PROPOSED observation [%s] in vault %q%s: %s\n",
			authorRole, node.AuthorityTier, node.ID, activeProj, scopeMsg, node.Content)
	} else if *supersedes != "" {
		fmt.Printf("✓ Stored memory [%s] in vault %q%s (superseded [%s], %s)%s: %s\n",
			node.ID, activeProj, scopeMsg, *supersedes, node.AuthorityTier, expMsg, node.Content)
	} else {
		fmt.Printf("✓ Stored memory [%s] in vault %q%s [%s | %s]%s: %s\n",
			node.ID, activeProj, scopeMsg, node.AuthorityTier, node.Category, expMsg, node.Content)
	}
	return ExitOK
}

func runRecall(args []string) int {
	fs := newFlagSet("recall")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault (e.g. github, personal, work)")
	category := fs.String("category", "", "Optional category filter")
	session := fs.String("session", "", "Optional session filter")
	repo := fs.String("repo", "", "Optional git repository scope filter")
	branch := fs.String("branch", "", "Optional git branch scope filter")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope filter (e.g. platform/payments/webhooks)")
	scopeModeFlag := fs.String("scope-mode", "", "Scope matching mode (ancestors|exact|subtree|lineage|all; default ancestors when scoped)")
	limit := fs.Int("limit", 5, "Maximum results to retrieve")
	minScore := fs.Float64("min-score", 0.0, "Minimum cosine score threshold")
	hybrid := fs.Bool("hybrid", true, "Use hybrid FTS5 BM25 + vector RRF search (default true)")
	lensName := fs.String("lens", "", "Filter recall to observations from a specific lens (e.g. mentor, requirements, security-architect, systems-architect)")
	sdkHints := fs.String("sdk", "", "Optional comma-separated SDK hints for --lens mentor (e.g. openai,mcp,pgvector)")
	includeObs := fs.Bool("include-observations", true, "Auto-attach linked memory lens observations to primary recalled memories")
	includeSuperseded := fs.Bool("include-superseded", false, "Include superseded historical memories in query results")
	tier := fs.String("tier", "", "Filter by specific authority tier (e.g. TIER_1_ARCHITECTURE)")
	since := fs.String("since", "", "Optional lower temporal bound (e.g. 24h, 7d, 30d, YYYY-MM-DD, RFC3339)")
	before := fs.String("before", "", "Optional upper temporal bound (e.g. 24h, 7d, YYYY-MM-DD, RFC3339)")
	hops := fs.Int("hops", 1, "Knowledge graph expansion depth (0, 1, or 2)")
	explain := fs.Bool("explain", false, "Display per-signal ScoreBreakdown (hybrid, ACT-R, repo, graph, tier)")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")
	showWhy := fs.Bool("why", false, "Include retrieval provenance and scoring explanations")
	quiet := fs.Bool("quiet", false, "Emit compact content lines only")
	fs.BoolVar(quiet, "q", false, "Emit compact content lines only (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind recall [--limit 5] [--scope <scope>] [--scope-mode ancestors|exact|subtree] [--why] [--json] [-q] <query>\n\nPerform semantic or hybrid BM25+vector similarity search over stored memories."); code >= 0 {
		return code
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return exitError(ExitUsage, "MISSING_QUERY", "search query is required", "Run 'coppermind recall --help' for usage.", *asJSON)
	}
	query := strings.Join(rest, " ")

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer func() { _ = mgr.Close() }()

	if activeEPVPSet && activeEPVPPolicy.MaxRecallLimit > 0 && *limit > activeEPVPPolicy.MaxRecallLimit {
		*limit = activeEPVPPolicy.MaxRecallLimit
	}

	// Fast-path: Mentor Cognitive Lens (enforces hierarchical scope isolation and policy allowlists)
	if strings.EqualFold(strings.TrimSpace(*lensName), "mentor") {
		gitCtx := gitscope.Detect("")
		resolvedScope, scErr := scope.Resolve(*scopeFlag, "", gitCtx.RepoPath)
		if scErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "Pass a valid hierarchical scope (e.g. myorg/myrepo).", *asJSON)
		}
		scMode := scope.ModeAncestors
		if strings.TrimSpace(*scopeModeFlag) != "" {
			parsedMode, mErr := scope.ParseMode(*scopeModeFlag)
			if mErr != nil {
				return exitError(ExitUsage, "INVALID_SCOPE_MODE", mErr.Error(), "Valid --scope-mode values: ancestors, exact, subtree, lineage, all.", *asJSON)
			}
			scMode = parsedMode
		}
		var allowScope func(string) bool
		if pol, hasPol := mgr.Policy(); hasPol {
			if resolvedScope != "" && !pol.ScopeAllowed(resolvedScope) {
				return exitError(ExitPolicyBlocked, "POLICY_SCOPE_DENY", fmt.Sprintf("scope %q is not in allowed_vault_scopes", resolvedScope), "Adjust --scope to an allowed vault scope.", *asJSON)
			}
			if scMode == scope.ModeAll && !pol.ScopeAllowed("") {
				return exitError(ExitPolicyBlocked, "POLICY_SCOPE_DENY", "scope_mode=all is denied under restricted allowed_vault_scopes", "Use --scope-mode ancestors or exact.", *asJSON)
			}
			allowScope = pol.ScopeAllowed
		}
		var sdks []string
		if strings.TrimSpace(*sdkHints) != "" {
			for _, part := range strings.Split(*sdkHints, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					sdks = append(sdks, trimmed)
				}
			}
		}
		mentorLens := lenses.NewSQLiteMentorLens(mgr.Store(), embedding.NewLocalHashEmbedder(128))
		nudges, mErr := mentorLens.MatchContextScoped(context.Background(), query, sdks, resolvedScope, scMode, allowScope, *limit)
		if mErr != nil {
			return exitForError(mErr, "", *asJSON)
		}
		if *asJSON {
			if nudges == nil {
				nudges = []lenses.MentorNudge{}
			}
			enc := json.NewEncoder(os.Stdout)
			_ = enc.Encode(map[string]any{"lens": "mentor", "query": query, "nudges": nudges})
			return ExitOK
		}
		if len(nudges) == 0 {
			if !*quiet {
				fmt.Println("No matching security mentor nudges found. Import capsules with `coppermind capsule import <file>`.")
			}
			return ExitOK
		}
		fmt.Println(lenses.FormatMentorNudges(nudges))
		return ExitOK
	}

	// Fast-path: PO & Requirements Lens
	if strings.EqualFold(strings.TrimSpace(*lensName), "requirements") || strings.EqualFold(strings.TrimSpace(*lensName), "po-mentor") {
		reqLens := lenses.NewSQLiteRequirementsLens(mgr.Store(), embedding.NewLocalHashEmbedder(128))
		criteria, cErr := reqLens.SuggestCriteriaContext(context.Background(), query, nil, *limit)
		if cErr != nil {
			return exitForError(cErr, "", *asJSON)
		}
		if *asJSON {
			out, fmtErr := lenses.FormatRequirementsJSON(criteria, *showWhy)
			if fmtErr != nil {
				return exitForError(fmtErr, "", true)
			}
			fmt.Println(out)
			return ExitOK
		}
		fmt.Println(lenses.FormatRequirementsMarkdown(criteria, *showWhy))
		return ExitOK
	}

	var createdAfter, createdBefore *time.Time
	if strings.TrimSpace(*since) != "" {
		t, pErr := brain.ResolveTemporalBound(*since, "", time.Now().UTC())
		if pErr != nil {
			return exitError(ExitUsage, "INVALID_TEMPORAL_BOUND", pErr.Error(), "", *asJSON)
		}
		createdAfter = &t
	}
	if strings.TrimSpace(*before) != "" {
		t, pErr := brain.ResolveTemporalBound(*before, "", time.Now().UTC())
		if pErr != nil {
			return exitError(ExitUsage, "INVALID_TEMPORAL_BOUND", pErr.Error(), "", *asJSON)
		}
		createdBefore = &t
	}

	gitCtx := gitscope.Detect("")
	resolvedScope, scErr := scope.Resolve(*scopeFlag, "", gitCtx.RepoPath)
	if scErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "", *asJSON)
	}
	var parsedScopeMode scope.Mode
	if strings.TrimSpace(*scopeModeFlag) != "" {
		m, mErr := scope.ParseMode(*scopeModeFlag)
		if mErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE_MODE", mErr.Error(), "Valid modes: ancestors, exact, subtree, lineage, all.", *asJSON)
		}
		parsedScopeMode = m
	}

	results, err := mgr.Recall(context.Background(), brain.RecallRequest{
		SessionID:           *session,
		Category:            *category,
		Scope:               resolvedScope,
		ScopeMode:           parsedScopeMode,
		ActiveScope:         resolvedScope,
		Query:               query,
		Limit:               *limit,
		MinScore:            float32(*minScore),
		Hybrid:              *hybrid,
		GitRepo:             *repo,
		GitBranch:           *branch,
		SourceLens:          *lensName,
		IncludeObservations: *includeObs,
		IncludeSuperseded:   *includeSuperseded,
		AuthorityTier:       *tier,
		CreatedAfter:        createdAfter,
		CreatedBefore:       createdBefore,
		Hops:                *hops,
		Explain:             *explain || *showWhy,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		modeStr := "ancestors"
		if parsedScopeMode != "" {
			modeStr = string(parsedScopeMode)
		}
		items := make([]map[string]any, 0, len(results))
		for _, r := range results {
			entry := map[string]any{
				"id":             r.Node.ID,
				"score":          r.Score,
				"category":       r.Node.Category,
				"authority_tier": r.Node.AuthorityTier,
				"scope":          r.Node.Scope,
				"session_id":     r.Node.SessionID,
				"provenance":     r.Node.Provenance,
				"content":        r.Node.Content,
				"created_at":     r.Node.CreatedAt,
				"graph_links":    r.GraphLinks,
				"observations":   r.Observations,
			}
			if *showWhy || *explain {
				entry["why"] = map[string]any{
					"scope_mode":      modeStr,
					"matched_scope":   r.Node.Scope,
					"provenance_tier": r.Node.Provenance,
					"authority_tier":  r.Node.AuthorityTier,
					"score_breakdown": r.Breakdown,
				}
			}
			items = append(items, entry)
		}
		printJSON(map[string]any{
			"project":    activeProj,
			"query":      query,
			"scope":      resolvedScope,
			"scope_mode": modeStr,
			"count":      len(items),
			"results":    items,
		})
		return ExitOK
	}

	if len(results) == 0 {
		if !*quiet {
			fmt.Println("No matching memories found.")
		}
		return ExitOK
	}

	if *quiet {
		for _, r := range results {
			fmt.Printf("%s\t%s\n", r.Node.ID, strings.Join(strings.Fields(r.Node.Content), " "))
		}
		return ExitOK
	}

	mode := "Hybrid BM25+Vector"
	if !*hybrid {
		mode = "Cosine Vector"
	}
	fmt.Printf("Found %d matching memories (%s) in vault %q for %q:\n\n", len(results), mode, activeProj, query)
	for i, r := range results {
		isLearning := r.Node.Category == "learning" ||
			r.Node.Category == "architectural-learning" ||
			r.Node.Category == "lesson" ||
			r.Node.Category == "learnings" ||
			strings.Contains(r.Node.Content, "[ARCHITECTURAL LEARNING") ||
			strings.Contains(r.Node.Content, "**Remediation:**") ||
			strings.Contains(r.Node.Content, "**remediation:**")

		tierBadge := r.Node.AuthorityTier
		catBadge := r.Node.Category
		if isLearning && !strings.Contains(catBadge, "learning") {
			catBadge = catBadge + " (learning)"
		}

		scopeBadge := ""
		if r.Node.Scope != "" {
			scopeBadge = " | scope:" + r.Node.Scope
		}
		fmt.Printf("%d. [Score: %.3f] [%s | %s%s | %s]\n",
			i+1, r.Score, tierBadge, catBadge, scopeBadge, r.Node.SessionID)
		if (*explain || *showWhy) && r.Breakdown != nil {
			fmt.Printf("   [why: provenance=%s hybrid=%.2f actr=%.2f scope=%.2f repo=%.2f graph=%.2f tier=%.2f]\n",
				r.Node.Provenance, r.Breakdown.HybridScore, r.Breakdown.RecencyACTR, r.Breakdown.ScopeAffinity, r.Breakdown.RepoAffinity, r.Breakdown.GraphBoost, r.Breakdown.TierWeight)
		}
		if len(r.GraphLinks) > 0 {
			fmt.Printf("   [graph-links: %s]\n", strings.Join(r.GraphLinks, ", "))
		}

		if isLearning {
			fmt.Println("   💡 ARCHITECTURAL LEARNING / INVARIANT:")
		}
		fmt.Printf("   %s\n", r.Node.Content)

		if len(r.Observations) > 0 {
			synthesizerObs := 0
			for _, obs := range r.Observations {
				if obs.SourceLens == "synthesizer" {
					synthesizerObs++
				}
			}
			if synthesizerObs > 0 {
				fmt.Printf("   ↳ Synthesized Architectural Learnings (%d):\n", len(r.Observations))
			} else {
				fmt.Printf("   ↳ Linked Observations (%d):\n", len(r.Observations))
			}
			for _, obs := range r.Observations {
				fmt.Printf("     • [%s] (%s): %s\n",
					strings.ToUpper(obs.Severity), obs.SourceLens, obs.Content)
			}
		}
		fmt.Println()
	}
	return ExitOK
}
