package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/explorer"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/watcher"
)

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
	defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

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
