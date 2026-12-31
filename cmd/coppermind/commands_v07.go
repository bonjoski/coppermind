package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/brief"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/explorer"
	"github.com/bonjoski/coppermind/pkg/flightdeck"
	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/coppermind/pkg/hook"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/watcher"
)

func runModels(args []string) int {
	const helpText = `Usage: coppermind models <list|pull> [flags]

Manage offline CMVEC1 static neural embedding packs.

Actions:
  list    List active embedder, known static packs, and vault vector coverage
  pull    Install a verified CMVEC1 static embedding pack (--from-file or --url + --sha256)`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) < 1 {
		return exitError(ExitUsage, "MISSING_ACTION", "models action is required (list or pull)", "Run 'coppermind models --help' for usage.", hasJSONFlag(args))
	}
	action := args[0]
	switch action {
	case "list", "ls":
		fs := newFlagSet("models list")
		dataDir := fs.String("data-dir", "", "Data directory")
		project := fs.String("project", "", "Project vault")
		asJSON := fs.Bool("json", false, "Emit JSON output")
		quiet := fs.Bool("quiet", false, "Suppress non-essential output")
		fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
		if code := parseFlagsOrExit(fs, args[1:], "Usage: coppermind models list [--project <vault>] [--json] [-q]"); code >= 0 {
			return code
		}

		mgr, activeProj, err := initManager(*dataDir, *project)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		defer mgr.Close()

		var coverage *storage.VectorCoverage
		if vecStore, ok := mgr.Store().(storage.VectorAdminStore); ok {
			if cov, err := vecStore.GetVectorCoverage(context.Background(), mgr.EmbedderModelName()); err == nil {
				coverage = cov
			}
		}

		if *asJSON {
			printJSON(map[string]any{
				"project":        activeProj,
				"active_model":   mgr.EmbedderModelName(),
				"dimension":      mgr.Embedder().Dimension(),
				"default_path":   embedding.DefaultStaticModelPath(),
				"known_models":   embedding.KnownModels,
				"vector_summary": coverage,
			})
			return ExitOK
		}
		if *quiet {
			fmt.Println(mgr.EmbedderModelName())
			return ExitOK
		}
		fmt.Printf("Active Embedder: %s (dim=%d)\nDefault Pack Path: %s\n\nAvailable Static Packs:\n",
			mgr.EmbedderModelName(), mgr.Embedder().Dimension(), embedding.DefaultStaticModelPath())
		for _, m := range embedding.KnownModels {
			fmt.Printf("  • %-18s (dim=%d) — %s\n", m.Alias, m.Dimension, m.Description)
		}
		if coverage != nil {
			fmt.Printf("\nVault %q Vector Coverage: %d/%d matching active model\n", activeProj, coverage.MatchingNodes, coverage.TotalNodes)
			for model, cnt := range coverage.ByModel {
				fmt.Printf("  • %-24s %d nodes\n", model, cnt)
			}
		}

	case "pull":
		fs := newFlagSet("models pull")
		outPath := fs.String("out", embedding.DefaultStaticModelPath(), "Destination CMVEC2 pack path")
		fromFile := fs.String("from-file", "", "Install from a verified local .cmvec file")
		url := fs.String("url", "", "Remote HTTPS URL for a CMVEC2 pack (requires --sha512 or --sha256)")
		sha512Pin := fs.String("sha512", "", "Expected SHA-512 hex digest pin (recommended CNSA 2.0)")
		sha256Pin := fs.String("sha256", "", "Expected legacy SHA-256 hex digest pin (transition alias)")
		offlineFlag := fs.Bool("offline", false, "Block remote HTTPS downloads (fail closed exit 10)")
		asJSON := fs.Bool("json", false, "Emit result as JSON")
		quiet := fs.Bool("quiet", false, "Suppress non-essential output")
		fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
		if code := parseFlagsOrExit(fs, args[1:], "Usage: coppermind models pull [--from-file <path> | --url <https> --sha512 <hex>] [--offline] [--json] [-q] [alias]"); code >= 0 {
			return code
		}

		if strings.TrimSpace(*url) != "" && (*offlineFlag || isOfflineMode()) {
			return exitError(
				ExitPolicyBlocked,
				"OFFLINE_MODE_BLOCKED",
				fmt.Sprintf("blocked remote 'models pull --url %s' in --offline mode (fail-closed network denial)", strings.TrimSpace(*url)),
				"Use '--from-file <local.cmvec>' for offline pack installation or unset COPPERMIND_OFFLINE / --offline.",
				*asJSON,
			)
		}

		alias := "sovereign-dev-256"
		if fs.NArg() > 0 {
			alias = fs.Arg(0)
		}
		pin := strings.TrimSpace(*sha512Pin)
		if pin == "" {
			pin = strings.TrimSpace(*sha256Pin)
		}

		emb, sum, err := embedding.InstallStaticModel(context.Background(), alias, *outPath, *fromFile, *url, pin)
		if err != nil {
			return exitForError(err, "Provide --from-file or --url with a matching --sha512 digest.", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"model":      emb.ModelName(),
				"out_path":   *outPath,
				"dimension":  emb.Dimension(),
				"vocab_size": emb.VocabSize(),
				"sha512":     sum,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Installed verified CMVEC2 static embedder %q\n  • Path:   %s\n  • Dim:    %d (vocab=%d)\n  • SHA512: %s\n  • Next:   coppermind reindex-vectors\n",
				emb.ModelName(), *outPath, emb.Dimension(), emb.VocabSize(), sum)
		}

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown models action %q (expected list or pull)", action), "Run 'coppermind models --help' for usage.", hasJSONFlag(args))
	}
	return ExitOK
}

func runReindexVectors(args []string) int {
	fs := newFlagSet("reindex-vectors")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	batchSize := fs.Int("batch-size", 128, "Write transaction micro-batch size")
	dryRun := fs.Bool("dry-run", false, "Report how many nodes need re-embedding without writing")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind reindex-vectors [--batch-size 128] [--dry-run] [--json] [-q]\n\nRe-embed stored memories in micro-batches using the active embedder."); code >= 0 {
		return code
	}

	mgr, activeProj, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	vecStore, ok := mgr.Store().(storage.VectorAdminStore)
	if !ok {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "active storage backend does not support vector reindexing", "", *asJSON)
	}

	stats, err := vecStore.ReindexVectors(context.Background(), mgr.Embedder(), mgr.EmbedderModelName(), *batchSize, *dryRun)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if *asJSON {
		printJSON(map[string]any{
			"project": activeProj,
			"dry_run": *dryRun,
			"stats":   stats,
		})
		return ExitOK
	}
	if *quiet {
		return ExitOK
	}
	mode := "Reindexed"
	if *dryRun {
		mode = "Would reindex (dry-run)"
	}
	fmt.Printf("✓ %s vault %q with %s (dim=%d) in %s\n  • Total:     %d\n  • Updated:   %d\n  • Unchanged: %d\n",
		mode, activeProj, stats.ModelName, stats.Dimension, stats.Duration.Round(time.Millisecond),
		stats.TotalNodes, stats.Reindexed, stats.Skipped)
	return ExitOK
}

func runGraph(args []string) int {
	const helpText = `Usage: coppermind graph <neighbors <mem_id> | impact <file_path>> [flags]

Inspect 1-2 hop knowledge graph edges and file impact.

Actions:
  neighbors <mem_id>    Show direct graph edges and expanded neighbors for a memory node
  impact <file_path>    Show memory nodes linked to a repository file path`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) < 1 {
		return exitError(ExitUsage, "MISSING_ACTION", "graph action is required (neighbors or impact)", "Run 'coppermind graph --help' for usage.", hasJSONFlag(args))
	}
	action := args[0]
	fs := newFlagSet("graph " + action)
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	hops := fs.Int("hops", 1, "Graph traversal hops (1 or 2)")
	relation := fs.String("relation", "", "Optional relation filter (e.g. touches_file, touches_symbol, references_rfc, contradicts)")
	limit := fs.Int("limit", 15, "Max results")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args[1:], fmt.Sprintf("Usage: coppermind graph %s <target> [--hops 1] [--relation <rel>] [--limit 15] [--json] [-q]", action)); code >= 0 {
		return code
	}

	if fs.NArg() == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", fmt.Sprintf("target argument required for 'graph %s'", action), fmt.Sprintf("Run 'coppermind graph %s --help' for usage.", action), *asJSON)
	}
	target := fs.Arg(0)

	mgr, activeProj, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	graphStore, ok := mgr.Store().(storage.GraphStore)
	if !ok {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "active storage backend does not support graph inspection", "", *asJSON)
	}

	switch action {
	case "impact":
		nodes, err := graphStore.ImpactForFile(context.Background(), target, *limit)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"project": activeProj,
				"action":  "impact",
				"target":  target,
				"count":   len(nodes),
				"nodes":   nodes,
			})
			return ExitOK
		}
		if *quiet {
			for _, n := range nodes {
				fmt.Println(n.ID)
			}
			return ExitOK
		}
		fmt.Printf("Graph Impact for %q (%d linked nodes):\n", target, len(nodes))
		for i, n := range nodes {
			snippet := strings.Join(strings.Fields(n.Content), " ")
			if len(snippet) > 140 {
				snippet = snippet[:137] + "..."
			}
			fmt.Printf("%d. %s [%s | %s] %s\n", i+1, n.ID, n.AuthorityTier, n.Category, snippet)
		}
	case "neighbors":
		edges, err := graphStore.GetEdgesForNode(context.Background(), target)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		filteredEdges := edges[:0]
		for _, e := range edges {
			if *relation != "" && !strings.EqualFold(string(e.Relation), *relation) {
				continue
			}
			filteredEdges = append(filteredEdges, e)
		}
		neighbors, _ := graphStore.ExpandGraphNeighbors(context.Background(), []string{target}, *hops, brain.MemoryFilter{Limit: *limit})

		if *asJSON {
			printJSON(map[string]any{
				"project":   activeProj,
				"action":    "neighbors",
				"target":    target,
				"hops":      *hops,
				"edges":     filteredEdges,
				"neighbors": neighbors,
			})
			return ExitOK
		}
		if *quiet {
			for _, r := range neighbors {
				fmt.Println(r.Node.ID)
			}
			return ExitOK
		}
		fmt.Printf("Direct Edges for %s (%d):\n", target, len(filteredEdges))
		for _, e := range filteredEdges {
			dest := e.TargetID
			if dest == "" {
				dest = e.TargetEntity
			}
			fmt.Printf("  • %s --[%s]--> %s (w=%.2f)\n", e.SourceID, e.Relation, dest, e.Weight)
		}
		if len(neighbors) > 0 {
			fmt.Printf("\nExpanded Neighbors (hops=%d, %d nodes):\n", *hops, len(neighbors))
			for i, r := range neighbors {
				snippet := strings.Join(strings.Fields(r.Node.Content), " ")
				if len(snippet) > 120 {
					snippet = snippet[:117] + "..."
				}
				fmt.Printf("%d. %s [%s] via %v: %s\n", i+1, r.Node.ID, r.Node.AuthorityTier, r.GraphLinks, snippet)
			}
		}
	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown graph action %q (expected neighbors or impact)", action), "Run 'coppermind graph --help' for usage.", *asJSON)
	}
	return ExitOK
}

func runBrief(args []string) int {
	fs := newFlagSet("brief")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	repoDir := fs.String("repo", "", "Repository directory (defaults to cwd)")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope (e.g. platform/payments/webhooks)")
	scopeMode := fs.String("scope-mode", "ancestors", "Scope matching mode (ancestors|exact|subtree|lineage|all)")
	sdksFlag := fs.String("sdks", "", "Optional comma-separated SDK/framework hints for Slot 4 Guardrails")
	maxTokens := fs.Int("max-tokens", brief.HardMaxTokens, "Token budget ceiling (max 800)")
	format := fs.String("format", "markdown", "Output format: markdown or json (legacy alias for --json)")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")
	showWhy := fs.Bool("why", false, "Include retrieval provenance explaining why each item was selected")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output (emit brief body only)")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind brief [--scope <scope>] [--scope-mode ancestors|exact|subtree|lineage|all] [--sdks a,b] [--why] [--json] [-q]\n\nCompile a <8ms, <=800-token deterministic workspace context brief."); code >= 0 {
		return code
	}

	useJSON := *asJSON || strings.EqualFold(strings.TrimSpace(*format), "json")
	fmtMode := "markdown"
	if useJSON {
		fmtMode = "json"
	}

	mgr, _, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", useJSON)
	}
	defer mgr.Close()

	var detectedSDKs []string
	if strings.TrimSpace(*sdksFlag) != "" {
		for _, s := range strings.Split(*sdksFlag, ",") {
			if t := strings.TrimSpace(s); t != "" {
				detectedSDKs = append(detectedSDKs, t)
			}
		}
	}

	res, err := brief.Compile(context.Background(), mgr, brief.BriefRequest{
		RepoDir:      *repoDir,
		Scope:        *scopeFlag,
		ScopeMode:    *scopeMode,
		IncludeWhy:   *showWhy,
		MaxTokens:    *maxTokens,
		DetectedSDKs: detectedSDKs,
		Format:       fmtMode,
	})
	if err != nil {
		return exitForError(err, "Valid --scope-mode values: ancestors, exact, subtree, lineage, all.", useJSON)
	}
	if useJSON {
		out, _ := res.MarshalJSONOutput()
		fmt.Println(out)
		return ExitOK
	}
	if *quiet && res.InvariantsCount == 0 && res.OpenAlertsCount == 0 && res.PendingInboxCount == 0 && res.DecisionsCount == 0 && res.MentorNudgesCount == 0 && res.TestGapHotspotCount == 0 {
		return ExitOK
	}
	fmt.Println(res.Markdown)
	return ExitOK
}

func runInbox(args []string) int {
	const helpText = `Usage: coppermind inbox [list | dismiss <ticket_id> | prune] [flags]

Inspect, dismiss, or prune zero-API-key pending commit lens review tickets.

Actions:
  list                  List pending/completed/dismissed commit lens tickets (default)
  dismiss <ticket_id>   Mark a pending inbox ticket as dismissed
  prune                 Bulk-dismiss stale pending tickets (--older-than 7d or --all, supports --dry-run)`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}

	action := "list"
	var rest []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = args[0]
		rest = args[1:]
	} else {
		rest = args
	}

	fs := newFlagSet("inbox " + action)
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	lensName := fs.String("lens", "", "Filter by lens name")
	status := fs.String("status", "pending", "Ticket status filter (pending|completed|dismissed)")
	limit := fs.Int("limit", 25, "Max tickets")
	olderThan := fs.String("older-than", "", "Prune pending tickets older than duration/bound (e.g. 24h, 7d, YYYY-MM-DD)")
	pruneAll := fs.Bool("all", false, "Prune all matching pending tickets")
	dryRun := fs.Bool("dry-run", false, "Preview prune count without modifying tickets")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, rest, helpText); code >= 0 {
		return code
	}

	mgr, _, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	inboxStore, ok := mgr.Store().(storage.InboxStore)
	if !ok {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "active storage backend does not support pending lens inbox", "", *asJSON)
	}

	switch action {
	case "list", "ls":
		tickets, err := inboxStore.ListPendingTickets(context.Background(), *lensName, *status, *limit)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"status": *status, "count": len(tickets), "tickets": tickets})
			return ExitOK
		}
		if *quiet {
			for _, t := range tickets {
				fmt.Println(t.ID)
			}
			return ExitOK
		}
		if len(tickets) == 0 {
			fmt.Printf("No %s tickets in Pending Lens Inbox.\n", *status)
			return ExitOK
		}
		fmt.Printf("Pending Lens Review Inbox (%d %s):\n", len(tickets), *status)
		for i, t := range tickets {
			fmt.Printf("%d. %s [%s | %s] %s (mem=%s)\n", i+1, t.ID, t.LensName, t.BranchName, t.Summary, t.MemoryID)
		}
	case "dismiss":
		if fs.NArg() == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "ticket_id is required for 'inbox dismiss'", "Usage: coppermind inbox dismiss <ticket_id>", *asJSON)
		}
		if err := inboxStore.ResolvePendingTicket(context.Background(), fs.Arg(0), "dismissed"); err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"dismissed": fs.Arg(0)})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Dismissed inbox ticket %s\n", fs.Arg(0))
		}
	case "prune":
		if !*pruneAll && strings.TrimSpace(*olderThan) == "" {
			return exitError(ExitUsage, "MISSING_FILTER", "specify --older-than <duration> (e.g. 7d) or --all for 'inbox prune'", "Usage: coppermind inbox prune --older-than 7d [--dry-run]", *asJSON)
		}
		var cutoffPtr *time.Time
		if !*pruneAll && strings.TrimSpace(*olderThan) != "" {
			c, cErr := brain.ResolveTemporalBound(*olderThan, "", time.Now().UTC())
			if cErr != nil {
				return exitError(ExitUsage, "INVALID_TEMPORAL_BOUND", cErr.Error(), "Examples: 24h, 7d, 2026-11-30.", *asJSON)
			}
			cutoffPtr = &c
		}
		count, pErr := inboxStore.PrunePendingTickets(context.Background(), *lensName, cutoffPtr, *dryRun)
		if pErr != nil {
			return exitForError(pErr, "", *asJSON)
		}
		pruned := count
		if *dryRun {
			pruned = 0
		}
		if *asJSON {
			printJSON(map[string]any{"dry_run": *dryRun, "matched": count, "pruned": pruned, "lens": *lensName})
			return ExitOK
		}
		if !*quiet {
			if *dryRun {
				fmt.Printf("Dry run: %d pending inbox ticket(s) would be dismissed.\n", count)
			} else {
				fmt.Printf("✓ Pruned %d pending inbox ticket(s).\n", pruned)
			}
		}
	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown inbox action %q (expected list, dismiss, or prune)", action), "Run 'coppermind inbox --help' for usage.", *asJSON)
	}
	return ExitOK
}

func runConsolidate(args []string) int {
	const helpText = `Usage: coppermind consolidate <prepare | submit> [flags]

Prepare or submit sleep-cycle episodic memory consolidation bundles.

Actions:
  prepare   Build a bounded episodic candidate bundle + single-use HMAC eval_token
  submit    Validate eval_token and submit synthesized consolidation JSON`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) < 1 {
		return exitError(ExitUsage, "MISSING_ACTION", "consolidate action is required (prepare or submit)", "Run 'coppermind consolidate --help' for usage.", hasJSONFlag(args))
	}
	action := args[0]
	fs := newFlagSet("consolidate " + action)
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope filter")
	session := fs.String("session", "", "Optional session filter")
	maxNodes := fs.Int("max-nodes", lenses.ConsolidationMaxCandidates, "Max episodic candidates (<=30)")
	token := fs.String("token", "", "HMAC eval_token (for submit)")
	payload := fs.String("json", "", "Strict JSON consolidation payload (for submit)")
	dryRun := fs.Bool("dry-run", false, "Preview submit payload validation without mutating the vault")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args[1:], helpText); code >= 0 {
		return code
	}

	mgr, activeProj, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", false)
	}
	defer mgr.Close()

	ev, err := lenses.NewDefaultHostEvaluator(mgr, activeProj, lenses.DefaultConfig())
	if err != nil {
		return exitForError(err, "", false)
	}

	switch action {
	case "prepare":
		bundle, err := ev.PrepareConsolidationWithScope(context.Background(), mgr, activeProj, *scopeFlag, *session, *maxNodes)
		if err != nil {
			return exitForError(err, "", false)
		}
		if !*quiet {
			printJSON(bundle)
		}
	case "submit":
		if strings.TrimSpace(*token) == "" || strings.TrimSpace(*payload) == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--token and --json are required for 'consolidate submit'", "Usage: coppermind consolidate submit --token <eval_token> --json '<json>'", false)
		}
		if *dryRun {
			var parsed map[string]any
			if jErr := json.Unmarshal([]byte(*payload), &parsed); jErr != nil {
				return exitError(ExitUsage, "INVALID_JSON", fmt.Sprintf("invalid consolidation JSON payload: %v", jErr), "Supply valid JSON matching {\"learnings\":[...],\"contradictions\":[...]}.", false)
			}
			if !*quiet {
				printJSON(map[string]any{
					"project":       activeProj,
					"dry_run":       true,
					"valid_payload": true,
				})
			}
			return ExitOK
		}
		res, err := ev.SubmitConsolidation(context.Background(), mgr, activeProj, *token, *payload, *session)
		if err != nil {
			return exitForError(err, "", false)
		}
		if !*quiet {
			printJSON(res)
		}
	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown consolidate action %q (expected prepare or submit)", action), "Run 'coppermind consolidate --help' for usage.", false)
	}
	return ExitOK
}

func runHookIngestCommit(repoRoot string, dataDir, project string, jsonOut bool) int {
	checkRoot := strings.TrimSpace(repoRoot)
	if checkRoot == "" {
		if cwd, err := os.Getwd(); err == nil {
			checkRoot = cwd
		}
	}
	if hook.IsEphemeralTempRepo(checkRoot) {
		if jsonOut {
			fmt.Println(`{"skipped":true,"reason":"ephemeral_temp_repo"}`)
		}
		return ExitOK
	}

	mgr, _, err := initManager(dataDir, project)
	if err != nil {
		return exitForError(err, "", jsonOut)
	}
	defer mgr.Close()

	lensCfg, cfgErr := lenses.LoadConfig("")
	if cfgErr != nil || lensCfg == nil {
		lensCfg = lenses.DefaultConfig()
	}
	res, err := hook.IngestCommit(context.Background(), mgr, repoRoot, lensCfg)
	if err != nil {
		return exitForError(err, "", jsonOut)
	}
	if jsonOut {
		printJSON(res)
		return ExitOK
	}
	fmt.Printf("✓ Ingested commit %.8s (%s/%s) -> %s (queued %d pending lens tickets)\n",
		res.CommitSHA, res.RepoName, res.BranchName, res.MemoryID, res.TicketsQueued)
	return ExitOK
}

func runCapsuleCartridgePack(args []string) int {
	fs := newFlagSet("capsule pack-memories")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	outPath := fs.String("out", "knowledge.capsule", "Output cartridge path")
	name := fs.String("name", "", "Cartridge name")
	repo := fs.String("repo", "", "Filter by git_repo metadata")
	category := fs.String("category", "", "Filter by category")
	tier := fs.String("tier", "", "Filter by authority_tier")
	scopeFlag := fs.String("scope", "", "Filter by hierarchical scope (e.g. platform/payments)")
	scopeMode := fs.String("scope-mode", "subtree", "Scope matching mode for export (subtree|ancestors|exact|lineage|all)")
	since := fs.String("since", "", "Filter created since (e.g. 30d or YYYY-MM-DD)")
	keySpec := fs.String("key", "", "Optional ML-DSA-87 private key file (mldsa87.key) or 32-byte hex seed for signing")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind capsule pack-memories [--out knowledge.capsule] [--scope <scope>] [--scope-mode subtree] [--key <mldsa87.key>]\n\nExport selective portable .capsule v2 memory cartridge."); code >= 0 {
		return code
	}

	mgr, _, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", false)
	}
	defer mgr.Close()

	capStore, ok := mgr.Store().(storage.CartridgeStore)
	if !ok {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "active storage backend does not support cartridge export", "", false)
	}

	var parsedMode scope.Mode
	if strings.TrimSpace(*scopeFlag) != "" {
		m, mErr := scope.ParseMode(*scopeMode)
		if mErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE_MODE", mErr.Error(), "Valid modes: subtree, ancestors, exact, lineage, all.", false)
		}
		parsedMode = m
	}

	opts := capsule.CartridgeExportOptions{
		Name:      *name,
		Repo:      *repo,
		Category:  *category,
		Tier:      *tier,
		Scope:     *scopeFlag,
		ScopeMode: parsedMode,
	}
	if strings.TrimSpace(*since) != "" {
		t, pErr := brain.ResolveTemporalBound(*since, "", time.Now().UTC())
		if pErr != nil {
			return exitError(ExitUsage, "INVALID_TEMPORAL_BOUND", pErr.Error(), "", false)
		}
		opts.Since = &t
	}
	if strings.TrimSpace(*keySpec) != "" {
		priv, kErr := capsule.LoadMLDSA87PrivateKey(*keySpec)
		if kErr != nil {
			return exitForError(kErr, "", false)
		}
		opts.PrivateKey = priv
	}

	manifest, err := capsule.ExportCartridge(context.Background(), capStore, *outPath, opts)
	if err != nil {
		return exitForError(err, "", false)
	}
	fmt.Printf("✓ Exported mergeable cartridge %q to %s\n  • Records: %d | Edges: %d | Signed: %t\n  • Merkle:  %s\n",
		manifest.Name, *outPath, manifest.RecordCount, manifest.EdgeCount, manifest.Signature != "", manifest.MerkleRoot)
	return ExitOK
}

func runCapsuleCartridgeMerge(args []string) int {
	fs := newFlagSet("capsule merge")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	pubKeySpec := fs.String("pubkey", "", "ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex")
	allowUnsigned := fs.Bool("allow-unsigned", false, "Allow merging an unsigned local cartridge (capped at TIER_2_MENTOR_CAPSULE / PROPOSED)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256 Merkle roots fail-closed")
	scopePrefix := fs.String("scope-prefix", "", "Optional hierarchical scope prefix to mount imported records beneath")
	dryRun := fs.Bool("dry-run", false, "Verify and preview merge without writing to the vault")
	yes := fs.Bool("yes", false, "Confirm non-interactive merge")
	fs.BoolVar(yes, "y", false, "Confirm non-interactive merge (alias)")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind capsule merge [--pubkey <key>] [--cnsa2-strict] [--allow-unsigned] [--dry-run] [--yes] [--json] <file.capsule>\n\nVerify and merge a portable .capsule v2 cartridge into the active vault."); code >= 0 {
		return code
	}

	if fs.NArg() == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "cartridge file path is required", "Run 'coppermind capsule merge --help' for usage.", *asJSON)
	}
	inPath := fs.Arg(0)
	if code := enforceSignedCapsulesPolicy(*allowUnsigned, *asJSON); code >= 0 {
		return code
	}

	var pub pqc.VerifyingKey
	if strings.TrimSpace(*pubKeySpec) != "" {
		p, pErr := capsule.LoadVerifyingPublicKey(*pubKeySpec)
		if pErr != nil {
			return exitForError(pErr, "", *asJSON)
		}
		pub = p
	}

	// Pre-flight inspection enforces signature & integrity fail-closed before confirmation or DB writes.
	insp, err := capsule.InspectCartridgeWithStrict(inPath, pub, *cnsa2Strict)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if !*allowUnsigned && (!insp.Signed || !insp.SignatureValid) {
		return exitError(ExitPolicyBlocked, "UNSIGNED_CARTRIDGE", "cartridge is unsigned or failed signature verification (fail-closed)", "Pass --pubkey <mldsa87.pub> for signed cartridges or --allow-unsigned for local drafts.", *asJSON)
	}

	if *dryRun {
		if *asJSON {
			printJSON(map[string]any{
				"dry_run":       true,
				"cartridge":     insp.Manifest.Name,
				"record_count":  insp.Manifest.RecordCount,
				"edge_count":    insp.EdgeCount,
				"signed":        insp.Signed,
				"signature_ok":  insp.SignatureValid,
				"signature_alg": insp.SignatureAlg,
				"scope_prefix":  *scopePrefix,
				"merkle_valid":  insp.MerkleValid,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Cartridge %q verified (%d records, %d edges, signed=%t, verified=%t); zero vault rows modified.\n",
				insp.Manifest.Name, insp.Manifest.RecordCount, insp.EdgeCount, insp.Signed, insp.SignatureValid)
		}
		return ExitOK
	}

	if code := requireNonTTYConfirm("capsule merge", *yes, *dryRun, *asJSON); code >= 0 {
		return code
	}

	mgr, activeProj, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	res, err := capsule.MergeCartridge(context.Background(), mgr, inPath, capsule.CartridgeMergeOptions{
		RequiredPubKey: pub,
		AllowUnsigned:  *allowUnsigned,
		CNSA2Strict:    *cnsa2Strict,
		ScopePrefix:    *scopePrefix,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if *asJSON {
		printJSON(res)
		return ExitOK
	}
	if !*quiet {
		fmt.Printf("✓ Merged cartridge %q into vault %q (signed=%t)\n  • Imported: %d | Deduplicated: %d | Quarantined: %d | Edges: %d\n",
			res.Manifest.Name, activeProj, res.SignedVerified, res.ImportedCount, res.DeduplicatedSkip, res.QuarantinedSkip, res.EdgesRestored)
	}
	return ExitOK
}

func runCapsuleCartridgeInspect(args []string) int {
	fs := newFlagSet("capsule inspect")
	pubKeySpec := fs.String("pubkey", "", "Optional ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex to verify signature against")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256 Merkle roots fail-closed")
	asJSON := fs.Bool("json", false, "Emit inspection report as JSON")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind capsule inspect [--pubkey <mldsa87.pub|hex>] [--cnsa2-strict] [--json] <file.capsule>\n\nInspect metadata, Merkle root, and signature of a .capsule v2 cartridge."); code >= 0 {
		return code
	}

	if fs.NArg() == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "cartridge file path is required", "Run 'coppermind capsule inspect --help' for usage.", *asJSON)
	}
	inPath := fs.Arg(0)

	var pub pqc.VerifyingKey
	if strings.TrimSpace(*pubKeySpec) != "" {
		p, pErr := capsule.LoadVerifyingPublicKey(*pubKeySpec)
		if pErr != nil {
			return exitForError(pErr, "", *asJSON)
		}
		pub = p
	}

	res, err := capsule.InspectCartridgeWithStrict(inPath, pub, *cnsa2Strict)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if *asJSON {
		printJSON(res)
		return ExitOK
	}
	fmt.Printf("✓ Cartridge %q (%s)\n", res.Manifest.Name, res.Manifest.SchemaVersion)
	fmt.Printf("  • Records:   %d | Edges: %d\n", res.Manifest.RecordCount, res.EdgeCount)
	fmt.Printf("  • Merkle:    %s (valid=%t)\n", res.Manifest.MerkleRoot, res.MerkleValid)
	fmt.Printf("  • Signature: signed=%t verified=%t\n", res.Signed, res.SignatureValid)
	if res.Manifest.FilterRepo != "" || res.Manifest.FilterTier != "" || res.Manifest.FilterCat != "" || res.Manifest.FilterScope != "" {
		fmt.Printf("  • Filters:   repo=%q tier=%q category=%q scope=%q mode=%q\n",
			res.Manifest.FilterRepo, res.Manifest.FilterTier, res.Manifest.FilterCat, res.Manifest.FilterScope, res.Manifest.FilterScopeMode)
	}
	if len(res.SampleRecords) > 0 {
		fmt.Printf("  • Sample Previews (%d):\n", len(res.SampleRecords))
		for i, rec := range res.SampleRecords {
			snippet := strings.Join(strings.Fields(rec.Content), " ")
			if len(snippet) > 100 {
				snippet = snippet[:97] + "..."
			}
			fmt.Printf("    %d. [%s | %s] %s\n", i+1, rec.AuthorityTier, rec.Category, snippet)
		}
	}
	return ExitOK
}

func runTUI(args []string) int {
	fs := newFlagSet("tui")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind tui [--project <vault>] [--data-dir <dir>]\n\n[interactive] Launch zero-dependency terminal Memory Explorer (requires a TTY)."); code >= 0 {
		return code
	}

	// Fail fast (<50ms) when invoked without an interactive TTY to prevent agent/CI hangs.
	if code := requireInteractiveTTY("tui", "Use non-interactive commands like 'coppermind recall --json', 'coppermind brief --json', or 'coppermind status --json'.", hasJSONFlag(args)); code >= 0 {
		return code
	}

	mgr, _, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", false)
	}
	defer mgr.Close()

	tui := explorer.NewTUI(mgr, os.Stdin, os.Stdout)
	if err := tui.Run(context.Background()); err != nil {
		return exitForError(err, "", false)
	}
	return ExitOK
}

func runUI(args []string) int {
	fs := newFlagSet("ui")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	listen := fs.String("listen", "127.0.0.1:0", "Strict loopback address (127.0.0.1 only)")
	allowCurate := fs.Bool("allow-curate", false, "Enable authenticated POST curation endpoints (resolve/approve)")
	headless := fs.Bool("headless", false, "Explicitly allow running local web UI without an interactive TTY")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind ui [--listen 127.0.0.1:0] [--allow-curate] [--headless]\n\n[interactive] Launch strictly 127.0.0.1 token-gated local Web Memory Explorer."); code >= 0 {
		return code
	}

	if !*headless {
		if code := requireInteractiveTTY("ui", "Pass --headless to explicitly run the local web explorer without a TTY.", hasJSONFlag(args)); code >= 0 {
			return code
		}
	}

	mgr, _, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", false)
	}
	defer mgr.Close()

	ws, err := explorer.NewWebServer(mgr, explorer.WebOptions{
		ListenAddr:  *listen,
		AllowCurate: *allowCurate,
	})
	if err != nil {
		return exitForError(err, "", false)
	}
	url, err := ws.Start()
	if err != nil {
		return exitForError(err, "", false)
	}
	fmt.Fprintf(os.Stderr, "🧠 Coppermind Local Memory Explorer listening strictly on 127.0.0.1\n  • Open: %s\n  • Mode: read-only=%t (Ctrl+C to stop)\n",
		url, !*allowCurate)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = ws.Close(ctx)
	return ExitOK
}

func runWatch(args []string) int {
	fs := newFlagSet("watch")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault (e.g. personal)")
	category := fs.String("category", "note", "Category assigned to synced Markdown notes")
	scopeFlag := fs.String("scope", "", "Optional base hierarchical scope for synced notes (e.g. platform/docs)")
	scopeFromDirs := fs.Bool("scope-from-dirs", false, "Derive nested child scopes from relative folder paths")
	interval := fs.Duration("interval", watcher.DefaultPollInterval, "Hash-incremental scan interval (e.g. 5s)")
	once := fs.Bool("once", false, "Run a single read-only sync pass and exit (required in non-TTY/CI)")
	asJSON := fs.Bool("json", false, "Emit sync stats as JSON")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind watch [--once] [--interval 5s] [--project personal] [--scope <scope>] [--json] <vault_dir>\n\n[interactive] Read-only hash-incremental Markdown / Obsidian / ADR vault watcher."); code >= 0 {
		return code
	}

	if !*once {
		if code := requireInteractiveTTY("watch", "Pass --once for non-interactive single-pass vault sync.", *asJSON); code >= 0 {
			return code
		}
	}

	if fs.NArg() == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "vault directory path is required", "Usage: coppermind watch [--once] [--interval 5s] <vault_dir>", *asJSON)
	}
	rootDir := fs.Arg(0)

	mgr, activeProj, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	opts := watcher.Options{
		Category:      *category,
		Scope:         *scopeFlag,
		ScopeFromDirs: *scopeFromDirs,
		Interval:      *interval,
	}

	printStats := func(s *watcher.SyncStats, sErr error) {
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "Vault sync error: %v\n", sErr)
			return
		}
		if *asJSON {
			b, _ := json.MarshalIndent(s, "", "  ")
			fmt.Println(string(b))
			return
		}
		fmt.Printf("✓ Synced read-only vault %q -> project %q (session=%s) in %s\n  • Scanned: %d | Indexed: %d | Unchanged: %d | Pruned: %d | Wikilinks: %d | Quarantined: %d | SymlinksSkipped: %d\n",
			s.VaultName, activeProj, s.SessionID, s.Duration.Round(time.Millisecond),
			s.ScannedFiles, s.IndexedFiles, s.SkippedUnchanged, s.PrunedFiles, s.WikilinksExtracted, s.QuarantinedFiles, s.SymlinksSkipped)
	}

	if *once {
		stats, err := watcher.SyncVaultOnce(context.Background(), mgr, rootDir, opts)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		printStats(stats, nil)
		return ExitOK
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "👁  Watching read-only Markdown/Obsidian vault %q into project %q every %s (Ctrl+C to stop)\n", rootDir, activeProj, opts.Interval)
	if err := watcher.WatchVault(ctx, mgr, rootDir, opts, func(s *watcher.SyncStats, sErr error) {
		if sErr != nil || (s != nil && (s.IndexedFiles > 0 || s.PrunedFiles > 0 || s.QuarantinedFiles > 0)) {
			printStats(s, sErr)
		}
	}); err != nil {
		return exitForError(err, "", *asJSON)
	}
	return ExitOK
}

func runIngestFlightdeck(args []string) int {
	fs := newFlagSet("ingest-tinmind")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	session := fs.String("session", "tinmind", "Target session ID")
	repo := fs.String("repo", "", "Optional git_repo metadata override")
	dryRun := fs.Bool("dry-run", false, "Validate trace path and inspect metadata without writing to the vault")
	asJSON := fs.Bool("json", false, "Emit ingestion report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind ingest-tinmind [--project <vault>] [--repo <name>] [--dry-run] [--json] [-q] <trace-id | trace.jsonl | trace.jsonl.zst>\n\nIngest Tinmind traces (64 MiB bounded zstd decompression cap, TAINT_EXTERNAL_USER provenance)."); code >= 0 {
		return code
	}

	if fs.NArg() == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "trace ID or path is required", "Run 'coppermind ingest-tinmind --help' for usage.", *asJSON)
	}
	tracePath := fs.Arg(0)

	if *dryRun {
		resolvedPath, sizeBytes, rErr := flightdeck.ResolveAndValidateTracePath(tracePath, 0)
		if rErr != nil {
			return exitForError(rErr, "", *asJSON)
		}
		vCtx, vErr := project.ResolveActiveVaultLight(*dataDir, *projectFlag, "")
		if vErr != nil {
			return exitForError(vErr, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"project":    vCtx.VaultName,
				"trace":      resolvedPath,
				"session":    *session,
				"size_bytes": sizeBytes,
				"dry_run":    true,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Would ingest Tinmind trace %q (%d bytes) into vault %q (session=%s); zero rows modified.\n",
				resolvedPath, sizeBytes, vCtx.VaultName, *session)
		}
		return ExitOK
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	res, err := flightdeck.IngestTrace(context.Background(), mgr, tracePath, flightdeck.IngestOptions{
		SessionID: *session,
		RepoName:  *repo,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if *asJSON {
		printJSON(res)
		return ExitOK
	}
	if *quiet {
		return ExitOK
	}
	fmt.Printf("✓ Ingested Tinmind trace into vault %q\n  • Events: %d | Failures: %d | Failure→Fix Pairs Linked: %d | Dead Ends: %d | Quarantined: %d\n",
		activeProj, res.EventsRead, res.FailuresFound, res.PairsLinked, len(res.DeadEndIDs), res.QuarantinedCount)
	return ExitOK
}

func runIngestDebrief(args []string) int {
	fs := newFlagSet("ingest-debrief")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	fileFlag := fs.String("file", "", "Path to tinmind debrief --json file (confined via os.OpenRoot + O_NOFOLLOW, 16 MiB cap)")
	useStdin := fs.Bool("stdin", false, "Read tinmind debrief --json from bounded stdin (16 MiB cap)")
	session := fs.String("session", "", "Optional fallback session ID override")
	repo := fs.String("repo", "", "Optional git_repo metadata override")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope override")
	dedup := fs.Bool("deduplicate", false, "Enable semantic near-duplicate deduplication")
	dryRun := fs.Bool("dry-run", false, "Validate debrief input and inspect metadata without writing to the vault")
	asJSON := fs.Bool("json", false, "Emit ingestion report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind ingest-debrief [--file <path> | --stdin] [--project <vault>] [--session <id>] [--repo <name>] [--scope <scope>] [--deduplicate] [--dry-run] [--json] [-q]\n\nIngest Tinmind debrief --json compound chain findings as TIER_3_EPISODIC memories (category: security_chain_finding, 16 MiB cap)."); code >= 0 {
		return code
	}

	targetFile := strings.TrimSpace(*fileFlag)
	stdinMode := *useStdin
	if fs.NArg() > 1 {
		return exitError(ExitUsage, "TOO_MANY_ARGUMENTS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "Run 'coppermind ingest-debrief --help' for usage.", *asJSON)
	}
	if fs.NArg() == 1 {
		arg := strings.TrimSpace(fs.Arg(0))
		if targetFile != "" || stdinMode {
			return exitError(ExitUsage, "CONFLICTING_ARGUMENTS", "cannot combine positional argument with --file or --stdin", "Run 'coppermind ingest-debrief --help' for usage.", *asJSON)
		}
		if arg == "-" {
			stdinMode = true
		} else {
			targetFile = arg
		}
	}

	if targetFile != "" && stdinMode {
		return exitError(ExitUsage, "CONFLICTING_FLAGS", "cannot combine --file and --stdin", "Pass either --file <path> or --stdin.", *asJSON)
	}
	if targetFile == "" && !stdinMode {
		return exitError(ExitUsage, "MISSING_INPUT", "either --file <path> or --stdin is required", "Run 'coppermind ingest-debrief --help' for usage.", *asJSON)
	}

	gitCtx := gitscope.Detect("")
	resolvedScope, scErr := scope.Resolve(*scopeFlag, "", gitCtx.RepoPath)
	if scErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "Scopes must be slash-delimited lowercase segments (e.g. 'platform/payments').", *asJSON)
	}

	if *dryRun {
		vCtx, vErr := project.ResolveActiveVaultLight(*dataDir, *projectFlag, "")
		if vErr != nil {
			return exitForError(vErr, "", *asJSON)
		}
		if stdinMode {
			raw, rErr := io.ReadAll(io.LimitReader(os.Stdin, digest.MaxDebriefBytes+1))
			if rErr != nil {
				return exitForError(rErr, "", *asJSON)
			}
			if int64(len(raw)) > digest.MaxDebriefBytes {
				return exitForError(digest.ErrDebriefTooLarge, "", *asJSON)
			}
			report, pErr := digest.ParseDebriefReport(raw)
			if pErr != nil {
				return exitForError(pErr, "", *asJSON)
			}
			if *asJSON {
				printJSON(map[string]any{
					"project":        vCtx.VaultName,
					"scope":          resolvedScope,
					"source":         "stdin",
					"schema_version": report.SchemaVersion,
					"session_id":     report.SessionID,
					"findings":       len(report.Findings),
					"size_bytes":     len(raw),
					"dry_run":        true,
				})
				return ExitOK
			}
			if !*quiet {
				fmt.Printf("✓ [dry-run] Validated debrief stream (%d bytes, findings=%d) for vault %q; zero rows modified.\n",
					len(raw), len(report.Findings), vCtx.VaultName)
			}
			return ExitOK
		}

		resolvedPath, sizeBytes, vFileErr := digest.ValidateDebriefFile(targetFile, digest.MaxDebriefBytes)
		if vFileErr != nil {
			return exitForError(vFileErr, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"project":    vCtx.VaultName,
				"scope":      resolvedScope,
				"file":       resolvedPath,
				"size_bytes": sizeBytes,
				"dry_run":    true,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Would ingest Tinmind debrief %q (%d bytes) into vault %q; zero rows modified.\n",
				resolvedPath, sizeBytes, vCtx.VaultName)
		}
		return ExitOK
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	opts := digest.IngestOptions{
		SessionID:   *session,
		RepoName:    *repo,
		Scope:       resolvedScope,
		MaxBytes:    digest.MaxDebriefBytes,
		Deduplicate: *dedup,
	}

	var res *digest.IngestResult
	if stdinMode {
		res, err = digest.IngestDebriefReader(context.Background(), mgr, os.Stdin, opts)
	} else {
		res, err = digest.IngestDebriefFile(context.Background(), mgr, targetFile, opts)
	}
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(res)
		return ExitOK
	}
	if *quiet {
		return ExitOK
	}
	fmt.Printf("✓ Ingested Tinmind debrief into vault %q (session=%s)\n  • Findings Read: %d | Stored (TIER_3_EPISODIC): %d | Redacted: %d | Quarantined: %d | Clean Skipped: %v\n",
		activeProj, res.SessionID, res.FindingsRead, res.StoredCount, res.RedactedCount, res.QuarantinedCount, res.SkippedClean)
	return ExitOK
}

func runDigest(args []string) int {
	fs := newFlagSet("digest")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	days := fs.Int("days", digest.DefaultDigestDays, "Lookback window in days (1..365)")
	limit := fs.Int("limit", digest.DefaultMaxBlindSpots, "Max ranked blind-spot clusters")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope filter")
	scopeModeFlag := fs.String("scope-mode", "", "Scope matching mode (ancestors|exact|subtree|lineage|all)")
	repoFlag := fs.String("repo", "", "Optional git_repo metadata filter")
	ollamaURL := fs.String("ollama-url", "", "Optional local loopback Ollama URL (127.0.0.1/::1 only)")
	model := fs.String("model", "", "Optional local Ollama model (e.g. gemma4)")
	prepare := fs.Bool("prepare", false, "Emit <4 KiB <untrusted_artifact>-fenced prompt packet without network calls")
	offlineFlag := fs.Bool("offline", false, "Fail closed (exit 10) if --ollama-url or --model is requested")
	asJSON := fs.Bool("json", false, "Emit digest report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind digest [--days 30] [--limit 10] [--project <vault>] [--scope <scope>] [--scope-mode ancestors|exact|subtree|lineage|all] [--repo <name>] [--prepare] [--ollama-url http://127.0.0.1:11434 --model gemma4] [--offline] [--json] [-q]\n\nAggregate recurring 14-30 day security blind spots read-only (?mode=ro) with own-repo AST reference snippets and optional strict-loopback Ollama synthesis."); code >= 0 {
		return code
	}

	if *days < digest.MinDigestDays || *days > digest.MaxDigestDays {
		return exitError(ExitUsage, "INVALID_DAYS", fmt.Sprintf("invalid --days %d (must be between %d and %d)", *days, digest.MinDigestDays, digest.MaxDigestDays), "Specify --days between 1 and 365 (e.g. --days 30).", *asJSON)
	}

	var parsedScopeMode scope.Mode
	if strings.TrimSpace(*scopeModeFlag) != "" {
		sm, smErr := scope.ParseMode(*scopeModeFlag)
		if smErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE_MODE", smErr.Error(), "Valid --scope-mode values: ancestors, exact, subtree, lineage, all.", *asJSON)
		}
		parsedScopeMode = sm
	}
	normScope, scErr := scope.Normalize(*scopeFlag)
	if scErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "Scopes must be slash-delimited lowercase segments.", *asJSON)
	}

	wantsOllama := strings.TrimSpace(*ollamaURL) != "" || strings.TrimSpace(*model) != ""
	if wantsOllama && *prepare {
		return exitError(ExitUsage, "CONFLICTING_FLAGS", "cannot combine --prepare with --ollama-url or --model", "Use --prepare for zero-key offline prompt packets, or --ollama-url for local loopback synthesis.", *asJSON)
	}

	offline := *offlineFlag || isOfflineMode(os.Args[1:]...)
	endpoint := strings.TrimSpace(*ollamaURL)
	if wantsOllama {
		if offline {
			return exitError(
				ExitPolicyBlocked,
				"OFFLINE_MODE_BLOCKED",
				"blocked 'digest --ollama-url/--model' in --offline mode (fail-closed network denial)",
				"Omit --ollama-url/--model for deterministic read-only digest, or unset --offline / COPPERMIND_OFFLINE.",
				*asJSON,
			)
		}
		if endpoint == "" {
			endpoint = strings.TrimSpace(os.Getenv("OLLAMA_HOST"))
		}
		if endpoint == "" {
			endpoint = digest.DefaultOllamaURL
		}
		if _, pinErr := digest.ValidateAndPinLoopbackURL(endpoint); pinErr != nil {
			return exitForError(pinErr, "Use a strict loopback URL such as http://127.0.0.1:11434 or http://[::1]:11434.", *asJSON)
		}
	}

	vCtx, vErr := project.ResolveActiveVaultLight(*dataDir, *projectFlag, "")
	if vErr != nil {
		return exitForError(vErr, "", *asJSON)
	}

	report, err := digest.AggregateBlindSpotsFromDB(context.Background(), vCtx.DBPath, digest.AggregateOptions{
		Days:      *days,
		Limit:     *limit,
		Scope:     normScope,
		ScopeMode: parsedScopeMode,
		RepoName:  *repoFlag,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *prepare {
		sysPrompt, userPrompt, promptBytes := digest.BuildDigestPromptPacket(report)
		if *asJSON {
			printJSON(map[string]any{
				"project":        vCtx.VaultName,
				"days":           report.Days,
				"total_findings": report.TotalFindings,
				"prompt_bytes":   promptBytes,
				"system_prompt":  sysPrompt,
				"user_prompt":    userPrompt,
				"output_schema":  digest.DigestOutputSchema,
				"clusters":       report.Clusters,
			})
			return ExitOK
		}
		if *quiet {
			return ExitOK
		}
		fmt.Printf("Coppermind Digest Prompt Packet (%d bytes < %d B, total_findings=%d)\n\n[SYSTEM]\n%s\n\n[USER]\n%s\n",
			promptBytes, digest.MaxDigestPromptBytes, report.TotalFindings, sysPrompt, userPrompt)
		return ExitOK
	}

	if wantsOllama {
		synthRes, sErr := digest.SynthesizeDigestWithOllama(context.Background(), report, digest.OllamaOptions{
			Endpoint: endpoint,
			Model:    *model,
			Offline:  offline,
		})
		if sErr != nil {
			return exitForError(sErr, "Ensure Ollama/llama.cpp is listening on 127.0.0.1 or ::1, or omit --ollama-url for deterministic offline digest.", *asJSON)
		}
		if *asJSON {
			printJSON(synthRes)
			return ExitOK
		}
		if *quiet {
			return ExitOK
		}
		fmt.Printf("Coppermind Sprint Blind-Spot Digest (%dd | vault=%s | total_findings=%d | ollama=%s | model=%s)\n",
			report.Days, vCtx.VaultName, synthRes.ImmutableTotalFindings, synthRes.PinnedAddress, synthRes.Model)
		if synthRes.Skipped {
			fmt.Println("  No security chain findings recorded in this window.")
			return ExitOK
		}
		if synthRes.Synthesis != nil {
			fmt.Printf("  Headline: %s\n", synthRes.Synthesis.Headline)
			for _, tk := range synthRes.Synthesis.KeyTakeaways {
				fmt.Printf("  • %s\n", tk)
			}
		}
		for i, cl := range synthRes.ImmutableClusters {
			fmt.Printf("  %d. %s (%s) — count=%d, max_severity=%s\n", i+1, cl.RuleID, cl.CWE, cl.Count, cl.MaxSeverity)
			if cl.CoachingNote != "" {
				fmt.Printf("     Coaching: %s\n", cl.CoachingNote)
			}
			if cl.RecommendedAction != "" {
				fmt.Printf("     Action:   %s\n", cl.RecommendedAction)
			}
		}
		return ExitOK
	}

	if *asJSON {
		printJSON(report)
		return ExitOK
	}
	if *quiet {
		return ExitOK
	}
	fmt.Printf("Coppermind Sprint Blind-Spot Digest (%dd | vault=%s | read_only=%v | total_findings=%d)\n",
		report.Days, vCtx.VaultName, report.ReadOnly, report.TotalFindings)
	if len(report.Clusters) == 0 {
		fmt.Println("  No recurring security chain findings recorded in this window.")
		return ExitOK
	}
	for i, cl := range report.Clusters {
		fmt.Printf("  %d. %s (%s) — count=%d, max_severity=%s, score=%.1f\n",
			i+1, cl.RuleID, cl.CWE, cl.Count, cl.MaxSeverity, cl.Score)
		if len(cl.Files) > 0 {
			fmt.Printf("     Files: %s\n", strings.Join(cl.Files, ", "))
		}
		if len(cl.ReferenceSnippets) > 0 {
			snip := cl.ReferenceSnippets[0]
			fmt.Printf("     Own-Repo Reference: %s:%d-%d (%s)\n", snip.Path, snip.StartLine, snip.EndLine, snip.Symbol)
		}
	}
	return ExitOK
}

func runScope(args []string) int {
	const helpText = `Usage: coppermind scope <list | show <scope> | resolve> [flags]

Inspect hierarchical scopes, inherited invariants, and active .coppermind.yaml resolution.

Actions:
  list            List all active hierarchical scopes with memory & invariant counts
  show <scope>    Show inheritance chain and inherited invariants for a scope
  resolve         Resolve active project vault and hierarchical scope without mutating DB

Flags:
  --project <vault>   Override target project vault
  --data-dir <dir>    Override root data directory
  --repo <dir>        Repository directory to inspect (for resolve; default cwd)
  --scope <scope>     Explicit scope override (for resolve)
  --limit <n>         Maximum inherited invariants to display (for show, default: 15)
  --json              Emit machine-readable JSON output
  -q, --quiet         Suppress non-essential output`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) < 1 {
		return exitError(ExitUsage, "MISSING_ACTION", "scope action is required (list, show, or resolve)", "Run 'coppermind scope --help' for usage.", hasJSONFlag(args))
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := newFlagSet("scope " + action)
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	repoDir := fs.String("repo", "", "Repository directory (for resolve)")
	scopeOverride := fs.String("scope", "", "Explicit scope override (for resolve)")
	asJSON := fs.Bool("json", false, "Emit output as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	limit := fs.Int("limit", 15, "Maximum inherited invariants to display (for show)")
	if code := parseFlagsOrExit(fs, args[1:], helpText); code >= 0 {
		return code
	}

	if action == "resolve" {
		cwd := strings.TrimSpace(*repoDir)
		vCtx, vErr := project.ResolveActiveVaultWithScope(*dataDir, *projectFlag, *scopeOverride, cwd)
		if vErr != nil {
			return exitForError(vErr, "", *asJSON)
		}
		src := vCtx.ScopeSource
		if src == "coppermind.yaml" {
			src = ".coppermind.yaml"
		}
		if *asJSON {
			printJSON(map[string]any{
				"active_project": vCtx.VaultName,
				"active_scope":   vCtx.Scope,
				"scope_source":   src,
				"db_path":        vCtx.DBPath,
				"profile":        vCtx.Profile,
			})
			return ExitOK
		}
		if *quiet {
			fmt.Printf("%s %s\n", vCtx.VaultName, vCtx.Scope)
			return ExitOK
		}
		fmt.Printf("Active Project Vault: %s (%s)\n", vCtx.VaultName, vCtx.DBPath)
		if vCtx.Scope != "" {
			fmt.Printf("Active Scope:         %s (source: %s)\n", vCtx.Scope, src)
		} else {
			fmt.Printf("Active Scope:         (vault-global; source: %s)\n", src)
		}
		return ExitOK
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	ctx := context.Background()
	switch action {
	case "list", "ls", "tree":
		expStore, ok := mgr.Store().(storage.ExplorerStore)
		if !ok {
			return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "active storage backend does not support scope listing", "", *asJSON)
		}
		scopes, err := expStore.ListScopes(ctx)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "count": len(scopes), "scopes": scopes})
			return ExitOK
		}
		if *quiet {
			for _, s := range scopes {
				if s.Scope == "" {
					fmt.Println("(vault-global)")
				} else {
					fmt.Println(s.Scope)
				}
			}
			return ExitOK
		}
		if len(scopes) == 0 {
			fmt.Printf("No active memories in vault %q.\n", activeProj)
			return ExitOK
		}
		fmt.Printf("Hierarchical Scopes in vault %q (%d):\n", activeProj, len(scopes))
		for _, s := range scopes {
			label := s.Scope
			if label == "" {
				label = "(vault-global)"
			}
			indent := strings.Repeat("  ", s.Depth)
			fmt.Printf("%s• %-36s (%d memories, %d TIER_0/1 invariants)\n", indent, label, s.MemoryCount, s.InvariantCount)
		}

	case "show", "inspect":
		if fs.NArg() == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "scope argument is required for 'scope show'", "Usage: coppermind scope show <scope> [--project <vault>] [--json]", *asJSON)
		}
		norm, scErr := scope.Normalize(fs.Arg(0))
		if scErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "", *asJSON)
		}
		ancestors := scope.Ancestors(norm)
		results, err := mgr.Recall(ctx, brain.RecallRequest{
			Query:       norm + " architecture invariant convention policy",
			Scope:       norm,
			ScopeMode:   scope.ModeAncestors,
			ActiveScope: norm,
			Hybrid:      true,
			Limit:       *limit,
		})
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"project":   activeProj,
				"scope":     norm,
				"ancestors": ancestors,
				"count":     len(results),
				"results":   results,
			})
			return ExitOK
		}
		if *quiet {
			for _, r := range results {
				fmt.Println(r.Node.ID)
			}
			return ExitOK
		}
		fmt.Printf("Scope %q in vault %q\n", norm, activeProj)
		chainLabels := make([]string, len(ancestors))
		for i, a := range ancestors {
			if a == "" {
				chainLabels[i] = "(vault-global)"
			} else {
				chainLabels[i] = a
			}
		}
		fmt.Printf("Inheritance chain: %s\n\n", strings.Join(chainLabels, " → "))
		if len(results) == 0 {
			fmt.Println("No inherited memories found for this scope.")
			return ExitOK
		}
		for i, r := range results {
			scLabel := r.Node.Scope
			if scLabel == "" {
				scLabel = "(vault-global)"
			}
			snippet := strings.Join(strings.Fields(r.Node.Content), " ")
			if len(snippet) > 140 {
				snippet = snippet[:137] + "..."
			}
			fmt.Printf("%d. [%.3f] [%s | %s | scope:%s] %s\n",
				i+1, r.Score, r.Node.AuthorityTier, r.Node.Category, scLabel, snippet)
		}

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown scope action %q (expected list or show)", action), "Run 'coppermind scope --help' for usage.", *asJSON)
	}
	return ExitOK
}
