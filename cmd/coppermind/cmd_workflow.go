package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/brief"
	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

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
	defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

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
