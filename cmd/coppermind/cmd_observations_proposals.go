package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func runObservations(args []string) int {
	fs := newFlagSet("observations")
	dataDir := fs.String("data-dir", "", "Data directory for database files")
	projectFlag := fs.String("project", "", "Target project vault (e.g. github, personal, work)")
	session := fs.String("session", "", "Filter by session or worktree")
	scopeFlag := fs.String("scope", "", "Filter by hierarchical scope (subtree match)")
	lens := fs.String("lens", "", "Filter by source lens (e.g. red-team, security-architect, devils-advocate)")
	status := fs.String("status", "open", "Filter by status: open, resolved, or all")
	minSev := fs.String("min-severity", "", "Minimum severity filter: info, low, medium, high, critical")
	resolveID := fs.String("resolve", "", "Mark an observation ID as resolved")
	resolveScope := fs.String("resolve-scope", "", "Bulk-resolve open observations within hierarchical scope subtree (requires --yes in non-TTY unless --dry-run)")
	beforeFlag := fs.String("before", "", "Optional temporal upper bound for --resolve-scope (e.g. 24h, 7d, YYYY-MM-DD, RFC3339)")
	dryRun := fs.Bool("dry-run", false, "Preview --resolve-scope count without mutating the vault")
	yes := fs.Bool("yes", false, "Confirm non-interactive bulk --resolve-scope mutation")
	fs.BoolVar(yes, "y", false, "Confirm non-interactive bulk --resolve-scope mutation (alias)")
	limit := fs.Int("limit", 50, "Maximum observations to display")
	asJSON := fs.Bool("json", false, "Emit observations as JSON")
	quiet := fs.Bool("quiet", false, "Emit observation IDs only")
	fs.BoolVar(quiet, "q", false, "Emit observation IDs only (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind observations [--scope <scope>] [--status open] [--min-severity high] [--resolve <id>] [--resolve-scope <scope> [--before <dur|date>] [--dry-run] [--yes]] [--json] [-q]\n\nList, filter, and resolve memory lens observations (alias: obs)."); code >= 0 {
		return code
	}

	if strings.TrimSpace(*resolveID) != "" && strings.TrimSpace(*resolveScope) != "" {
		return exitError(ExitUsage, "CONFLICTING_FLAGS", "--resolve and --resolve-scope are mutually exclusive", "Specify either --resolve <id> or --resolve-scope <scope>.", *asJSON)
	}
	if strings.TrimSpace(*resolveID) != "" && (*dryRun || *yes) {
		return exitError(ExitUsage, "CONFLICTING_FLAGS", "--dry-run and --yes are only supported with --resolve-scope, not --resolve <id>", "Run 'coppermind observations --resolve <id>' directly or use '--resolve-scope <scope> --dry-run'.", *asJSON)
	}
	if strings.TrimSpace(*beforeFlag) != "" && strings.TrimSpace(*resolveScope) == "" {
		return exitError(ExitUsage, "MISSING_FLAG", "--before requires --resolve-scope <scope>", "Usage: coppermind observations --resolve-scope <scope> --before <dur|date> [--dry-run] [--yes]", *asJSON)
	}
	if strings.TrimSpace(*resolveScope) != "" {
		if strings.TrimSpace(*lens) != "" || strings.TrimSpace(*session) != "" || strings.TrimSpace(*minSev) != "" || strings.TrimSpace(*scopeFlag) != "" {
			return exitError(ExitUsage, "CONFLICTING_FLAGS", "--resolve-scope cannot be combined with --scope, --lens, --session, or --min-severity (it resolves all matching open observations in the scope subtree)", "Preview exact scope counts first with '--resolve-scope <scope> [--before <dur|date>] --dry-run'.", *asJSON)
		}
		if code := requireNonTTYConfirm("observations --resolve-scope", *yes, *dryRun, *asJSON); code >= 0 {
			return code
		}
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	ctx := context.Background()

	if strings.TrimSpace(*resolveScope) != "" {
		var beforeTime time.Time
		if strings.TrimSpace(*beforeFlag) != "" {
			parsed, tErr := brain.ParseTemporalBound(*beforeFlag, time.Now().UTC())
			if tErr != nil {
				return exitError(ExitUsage, "INVALID_TIME_BOUND", fmt.Sprintf("invalid --before value %q: %v", *beforeFlag, tErr), "Use relative durations (24h, 7d) or ISO dates (YYYY-MM-DD, RFC3339).", *asJSON)
			}
			beforeTime = parsed
		}
		resolver, ok := mgr.Store().(storage.WorkingObservationResolver)
		if !ok {
			return exitError(ExitRuntime, "UNSUPPORTED_STORE", "active vault backend does not support bulk scope observation resolution", "Use SQLite or Postgres storage backend.", *asJSON)
		}
		count, rErr := resolver.ResolveObservationsByScope(ctx, *resolveScope, beforeTime, *dryRun)
		if rErr != nil {
			return exitForError(rErr, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"project":        activeProj,
				"scope":          strings.TrimSpace(*resolveScope),
				"dry_run":        *dryRun,
				"resolved_count": count,
			})
			return ExitOK
		}
		if !*quiet {
			if *dryRun {
				fmt.Printf("✓ [dry-run] %d open observation(s) in scope %q (vault %s) eligible for resolution; zero rows modified.\n", count, strings.TrimSpace(*resolveScope), activeProj)
			} else {
				fmt.Printf("✓ Resolved %d open observation(s) in scope %q (vault %s)\n", count, strings.TrimSpace(*resolveScope), activeProj)
			}
		}
		return ExitOK
	}

	if *resolveID != "" {
		if err := mgr.ResolveObservation(ctx, *resolveID); err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "resolved": *resolveID})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Successfully resolved observation %s in vault %s\n", *resolveID, activeProj)
		}
		return ExitOK
	}

	filterStatus := *status
	if filterStatus == "all" {
		filterStatus = ""
	}

	var obs []*brain.MemoryNode
	if strings.TrimSpace(*scopeFlag) != "" {
		if scopedStore, ok := mgr.Store().(storage.ScopedObservationStore); ok {
			obs, err = scopedStore.ListObservationsScoped(ctx, *session, *scopeFlag, *lens, filterStatus, *minSev, *limit)
		} else {
			obs, err = mgr.ListObservations(ctx, *session, *lens, filterStatus, *minSev, *limit)
		}
	} else {
		obs, err = mgr.ListObservations(ctx, *session, *lens, filterStatus, *minSev, *limit)
	}
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(map[string]any{"project": activeProj, "status": *status, "count": len(obs), "observations": obs})
		return ExitOK
	}
	if *quiet {
		for _, node := range obs {
			fmt.Println(node.ID)
		}
		return ExitOK
	}

	fmt.Printf("Coppermind Memory Lens Observations (Vault: %s, Status: %s, Lens: %s)\n", activeProj, *status, *lens)
	fmt.Println(strings.Repeat("=", 80))

	if len(obs) == 0 {
		fmt.Println("No matching observations found.")
		return ExitOK
	}

	for i, node := range obs {
		fmt.Printf("\n%s", FormatObservation(node, i+1))
	}
	fmt.Println()
	return ExitOK
}

// FormatObservation formats an observation node for display in the observations CLI.
func FormatObservation(node *brain.MemoryNode, index int) string {
	var sb strings.Builder
	sevBadge := strings.ToUpper(node.Severity)
	statusBadge := strings.ToUpper(node.Status)
	if statusBadge == "" {
		statusBadge = "OPEN"
	}
	sb.WriteString(fmt.Sprintf("[%d] %s (%s) — %s [ID: %s]\n", index, sevBadge, node.SourceLens, statusBadge, node.ID))
	sb.WriteString(fmt.Sprintf("    Created: %s\n", node.CreatedAt.Format(time.RFC3339)))
	if len(node.ParentIDs) > 0 {
		sb.WriteString(fmt.Sprintf("    Parent Memories: %s\n", strings.Join(node.ParentIDs, ", ")))
	}
	if node.Metadata != nil {
		if node.Metadata["unverified_poc"] == "true" {
			sb.WriteString("  ⚠️  [UNVERIFIED POC: Demoted to Info]\n")
		}
		if ep, ok := node.Metadata["entry_point"]; ok && ep != "" {
			sb.WriteString(fmt.Sprintf("  Entry Point: %s\n", ep))
		}
		if si, ok := node.Metadata["sibling_inconsistency"]; ok && si != "" {
			sb.WriteString(fmt.Sprintf("  Sibling Inconsistency: %s\n", si))
		}
		if poc, ok := node.Metadata["poc"]; ok && poc != "" {
			sb.WriteString(fmt.Sprintf("  PoC: %s\n", poc))
		}
	}
	lines := strings.Split(node.Content, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if node.Metadata != nil {
			if node.Metadata["entry_point"] != "" && strings.HasPrefix(trimmed, "Entry Point: ") {
				continue
			}
			if node.Metadata["sibling_inconsistency"] != "" && strings.HasPrefix(trimmed, "Sibling Inconsistency: ") {
				continue
			}
			if node.Metadata["poc"] != "" && strings.HasPrefix(trimmed, "PoC: ") {
				continue
			}
		}
		sb.WriteString(fmt.Sprintf("    %s\n", line))
	}
	return sb.String()
}

func runProposals(args []string) int {
	const helpText = `Usage: coppermind proposals <list|approve|reject> [id] [flags]

Review, approve, or reject quarantined memory proposals.

Actions:
  list            List pending PROPOSED memories awaiting approval
  approve <id>    Promote a PROPOSED memory to ACTIVE
  reject <id>     Mark a PROPOSED memory as REJECTED`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) == 0 {
		return exitError(ExitUsage, "MISSING_ACTION", "proposals action is required (list, approve, reject)", "Run 'coppermind proposals --help' for usage.", hasJSONFlag(args))
	}

	action := args[0]
	fs := newFlagSet("proposals " + action)
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	category := fs.String("category", "", "Optional category filter")
	asJSON := fs.Bool("json", false, "Emit output as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args[1:], helpText); code >= 0 {
		return code
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	ctx := context.Background()

	switch action {
	case "list", "ls":
		results, err := mgr.Recall(ctx, brain.RecallRequest{
			Query:             "*",
			Category:          *category,
			IncludeSuperseded: true,
			LifecycleStatus:   string(authz.StatusProposed),
			Limit:             50,
			MinScore:          0.0,
		})
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "count": len(results), "proposals": results})
			return ExitOK
		}
		if *quiet {
			for _, r := range results {
				fmt.Println(r.Node.ID)
			}
			return ExitOK
		}
		if len(results) == 0 {
			fmt.Printf("No pending memory proposals found in vault %q.\n", activeProj)
			return ExitOK
		}
		fmt.Printf("Pending Memory Proposals in vault %q (%d):\n\n", activeProj, len(results))
		for i, r := range results {
			author := r.Node.AuthorIdentity
			if author == "" {
				author = "anonymous"
			}
			role := r.Node.AuthorRole
			if role == "" {
				role = "unknown"
			}
			supMsg := ""
			if r.Node.SupersedesID != "" {
				supMsg = fmt.Sprintf(" [Supersedes: %s]", r.Node.SupersedesID)
			}
			fmt.Printf("%d. [%s] [%s | %s]%s\n   Author: %s (%s)\n   Content: %s\n",
				i+1, r.Node.ID, r.Node.AuthorityTier, r.Node.Category, supMsg, author, role, r.Node.Content)
			if r.Node.Rationale != "" {
				fmt.Printf("   Rationale: %s\n", r.Node.Rationale)
			}
			fmt.Println()
		}

	case "approve":
		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "proposal ID required", "Usage: coppermind proposals approve <id>", *asJSON)
		}
		id := rest[0]
		node, err := mgr.Store().GetByID(ctx, id)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		node.LifecycleStatus = string(authz.StatusActive)
		node.UpdatedAt = time.Now()
		if err := mgr.Store().Store(ctx, node); err != nil {
			return exitForError(err, "", *asJSON)
		}
		if node.SupersedesID != "" {
			target, err := mgr.Store().GetByID(ctx, node.SupersedesID)
			if err == nil && target != nil {
				target.LifecycleStatus = string(authz.StatusSuperseded)
				target.SupersededByID = node.ID
				target.UpdatedAt = time.Now()
				_ = mgr.Store().Store(ctx, target)
			}
		}
		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "approved": node.ID, "authority_tier": node.AuthorityTier})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Approved proposal [%s] in vault %q (promoted to ACTIVE %s)\n", node.ID, activeProj, node.AuthorityTier)
		}

	case "reject":
		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "proposal ID required", "Usage: coppermind proposals reject <id>", *asJSON)
		}
		id := rest[0]
		node, err := mgr.Store().GetByID(ctx, id)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		node.LifecycleStatus = string(authz.StatusRejected)
		node.UpdatedAt = time.Now()
		if err := mgr.Store().Store(ctx, node); err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "rejected": node.ID})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Rejected proposal [%s] in vault %q (status: REJECTED)\n", node.ID, activeProj)
		}

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown proposals action %q (expected list, approve, reject)", action), "Run 'coppermind proposals --help' for usage.", *asJSON)
	}
	return ExitOK
}
