package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
	"github.com/bonjoski/coppermind/pkg/version"
	"github.com/bonjoski/coppermind/pkg/worker"
)

func runProject(args []string) int {
	const helpText = `Usage: coppermind project <list|use|create|delete> [name] [flags]

Manage isolated Coppermind project vaults.

Actions:
  list              List all isolated project vaults
  use <name>        Set the active default project vault in config.json
  create <name>     Provision a new isolated project vault
  delete <name>     [destructive] Delete an isolated project vault (--dry-run, --yes)`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) == 0 {
		return exitError(ExitUsage, "MISSING_ACTION", "project action is required (list, use, create, delete)", "Run 'coppermind project --help' for usage.", hasJSONFlag(args))
	}

	action := args[0]
	fs := newFlagSet("project " + action)
	dataDir := fs.String("data-dir", "", "Data directory")
	asJSON := fs.Bool("json", false, "Emit output as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	dryRun := fs.Bool("dry-run", false, "Preview vault deletion without removing files (for delete)")
	yes := fs.Bool("yes", false, "Confirm destructive vault deletion in non-interactive mode (for delete)")
	fs.BoolVar(yes, "y", false, "Confirm destructive vault deletion (alias)")
	if code := parseFlagsOrExit(fs, args[1:], helpText); code >= 0 {
		return code
	}

	pm := project.NewManager(*dataDir)

	switch action {
	case "list", "ls":
		projects, err := pm.ListProjects()
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		vCtx, _ := project.ResolveActiveVault(*dataDir, "", "")
		active := ""
		if vCtx != nil {
			active = vCtx.VaultName
		}
		if *asJSON {
			printJSON(map[string]any{"active": active, "count": len(projects), "projects": projects})
			return ExitOK
		}
		if *quiet {
			for _, p := range projects {
				fmt.Println(p.Name)
			}
			return ExitOK
		}
		fmt.Println("Coppermind Project Vaults:")
		for _, p := range projects {
			mark := "  "
			if p.Name == active || p.IsActive {
				mark = "* "
			}
			fmt.Printf("%s%-16s (%s)\n", mark, p.Name, p.DBPath)
		}

	case "use", "switch":
		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "project name required", "Usage: coppermind project use <name>", *asJSON)
		}
		name := rest[0]
		if err := pm.SetCurrentProject(name); err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"active": name})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Switched active project vault to %q\n", name)
		}

	case "create", "new":
		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "project name required", "Usage: coppermind project create <name>", *asJSON)
		}
		name := rest[0]
		p, err := pm.CreateProject(name)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(p)
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Created project vault %q at %s\n", name, p.DataDir)
		}

	case "delete", "rm":
		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "project name required", "Usage: coppermind project delete [--dry-run] [--yes] <name>", *asJSON)
		}
		name := strings.TrimSpace(rest[0])
		if name == "" || name == "github" || name == "default" {
			return exitError(ExitPolicyBlocked, "PROTECTED_VAULT", fmt.Sprintf("cannot delete protected default project %q", name), "", *asJSON)
		}
		if err := project.ValidateProjectName(name); err != nil {
			return exitError(ExitUsage, "INVALID_PROJECT_NAME", err.Error(), "Project names may contain only alphanumeric characters, '-', '_', and '.' (not '.' or '..').", *asJSON)
		}
		projectsRoot := filepath.Join(pm.RootDataDir(), "projects")
		vaultDir := filepath.Join(projectsRoot, name)
		if *dryRun {
			var statErr error
			if root, rErr := os.OpenRoot(projectsRoot); rErr == nil {
				_, statErr = root.Stat(name)
				_ = root.Close()
			} else {
				statErr = rErr
			}
			if *asJSON {
				printJSON(map[string]any{
					"dry_run":   true,
					"project":   name,
					"vault_dir": vaultDir,
					"exists":    statErr == nil,
				})
				return ExitOK
			}
			if !*quiet {
				fmt.Printf("✓ [dry-run] Would delete project vault %q at %s (exists=%t); zero files removed.\n", name, vaultDir, statErr == nil)
			}
			return ExitOK
		}
		if code := requireNonTTYConfirm(fmt.Sprintf("project delete %q", name), *yes, *dryRun, *asJSON); code >= 0 {
			return code
		}
		if err := pm.DeleteProject(name); err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"deleted": name})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Deleted project vault %q\n", name)
		}

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown project action %q (expected list, use, create, delete)", action), "Run 'coppermind project --help' for usage.", *asJSON)
	}
	return ExitOK
}

func runStatus(args []string) int {
	fs := newFlagSet("status")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	scopeFlag := fs.String("scope", "", "Optional explicit scope override")
	scopeModeFlag := fs.String("scope-mode", "exact", "Scope matching mode for --test-health (exact|ancestors|subtree|lineage|all)")
	repoFlag := fs.String("repo", "", "Repository root directory for --test-health")
	testHealthFlag := fs.Bool("test-health", false, "Include longitudinal Test-Maturity Scorecard (conversion, recurrence, coverage delta, waivers, adversarial mix)")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON status")
	briefMode := fs.Bool("brief", false, "Emit ultra-compact single-line summary (<15ms for prompts)")
	quiet := fs.Bool("quiet", false, "Emit compact single-line summary")
	fs.BoolVar(quiet, "q", false, "Emit compact single-line summary (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind status [--project <vault>] [--scope <scope>] [--test-health] [--scope-mode exact|ancestors|subtree|lineage|all] [--repo <dir>] [--brief] [--json] [-q]\n\nDisplay active vault path, WAL concurrency status, resolved scope, memory counts, pending curation queues, and optional longitudinal Test-Maturity Scorecard."); code >= 0 {
		return code
	}

	var scMode scope.Mode
	if *testHealthFlag {
		parsedMode, mErr := scope.ParseMode(*scopeModeFlag)
		if mErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE_MODE", mErr.Error(), "Use exact, ancestors, subtree, lineage, or all.", *asJSON)
		}
		scMode = parsedMode
	}

	vCtx, err := project.ResolveActiveVaultWithScope(*dataDir, *projectFlag, *scopeFlag, "")
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	var (
		allowScope     func(string) bool
		healthRepoRoot string
		testHealth     *coverage.TestHealthScorecard
	)
	if *testHealthFlag {
		if activeEPVPSet {
			if !activeEPVPPolicy.ScopeAllowed(vCtx.Scope) {
				return exitForError(fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, vCtx.Scope), "", *asJSON)
			}
			if scMode == scope.ModeAll && !activeEPVPPolicy.ScopeAllowed("") {
				return exitForError(fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied), "", *asJSON)
			}
			allowScope = activeEPVPPolicy.ScopeAllowed
		}
		explicitRepo := strings.TrimSpace(*repoFlag)
		if explicitRepo != "" {
			healthRepoRoot = explicitRepo
		} else if scMode == scope.ModeExact {
			gitInfo := coverage.DetectGitRepo(context.Background(), "")
			cwdManifestScope, _ := scope.ResolveFromDir("", gitInfo.RepoRoot)
			if vCtx.Scope == cwdManifestScope && (vCtx.Scope != "" || vCtx.ScopeSource == "none") {
				if gitInfo.IsGit && gitInfo.RepoRoot != "" {
					healthRepoRoot = gitInfo.RepoRoot
				} else if vCtx.Scope == "" {
					if cwd, cErr := os.Getwd(); cErr == nil {
						healthRepoRoot = cwd
					}
				}
			}
		}
	}

	activeProj := vCtx.VaultName
	total := 0
	openObservations := 0
	episodicAwaitingConsolidate := 0
	vacuumableRecords := 0
	walMode := false
	journalMode := "uninitialized"
	schemaVer := 0
	var dbBytes, walBytes, shmBytes int64
	var workerFailures []worker.FailureSummary
	embedModel, embedDim := embedding.InspectConfiguredModel()

	if vCtx.Profile == "cluster" {
		mgr, clProj, mErr := initManager(*dataDir, *projectFlag)
		if mErr != nil {
			return exitForError(mErr, "", *asJSON)
		}
		defer func() { _ = mgr.Close() }()
		activeProj = clProj
		c, cErr := mgr.Count(context.Background(), "")
		if cErr != nil {
			return exitForError(cErr, "", *asJSON)
		}
		total = c
		embedModel = mgr.EmbedderModelName()
		embedDim = mgr.Embedder().Dimension()
		schemaVer = version.SchemaVersion
		if metaStore, ok := mgr.Store().(storage.MetadataStore); ok {
			if raw, gErr := metaStore.GetVaultMetadata(context.Background(), worker.FailureStatsMetadataKey); gErr == nil {
				workerFailures = worker.DecodeFailureSummaries(raw)
			}
		}
		if *testHealthFlag {
			th, thErr := coverage.ComputeTestHealth(context.Background(), mgr.Store(), coverage.TestHealthOptions{
				Scope:      vCtx.Scope,
				ScopeMode:  scMode,
				AllowScope: allowScope,
				RepoRoot:   healthRepoRoot,
			})
			if thErr != nil {
				return exitForError(thErr, "", *asJSON)
			}
			testHealth = th
		}
	} else {
		var dbExists bool
		var sidecarErr error
		dbBytes, walBytes, shmBytes, dbExists, sidecarErr = project.VerifySafeSQLiteSidecars(vCtx.DBPath)
		if sidecarErr != nil {
			return exitError(ExitPolicyBlocked, "UNSAFE_SQLITE_FILE", sidecarErr.Error(), "Remove symlinks and run `coppermind doctor --fix` to repair vault permissions.", *asJSON)
		}
		if dbExists && dbBytes > 0 {
			roDSN := project.ReadOnlyURI(vCtx.DBPath, walBytes == 0)
			db, dErr := sql.Open("sqlite", roDSN)
			if dErr != nil {
				return exitForError(dErr, "", *asJSON)
			}
			qCtx := context.Background()
			_ = db.QueryRowContext(qCtx, "PRAGMA journal_mode").Scan(&journalMode)
			walMode = strings.EqualFold(journalMode, "wal")
			if !walMode {
				// immutable=1 reports "delete"; the persistent WAL flag lives in header bytes 18-19.
				if f, oErr := os.Open(vCtx.DBPath); oErr == nil {
					hdr := make([]byte, 20)
					if n, _ := f.ReadAt(hdr, 0); n == 20 && hdr[18] == 2 && hdr[19] == 2 {
						walMode, journalMode = true, "wal"
					}
					_ = f.Close()
				}
			}
			_ = db.QueryRowContext(qCtx, "PRAGMA user_version").Scan(&schemaVer)
			_ = db.QueryRowContext(qCtx, "SELECT COUNT(*) FROM memory_nodes").Scan(&total)
			_ = db.QueryRowContext(qCtx, "SELECT COUNT(*) FROM pending_lens_tickets WHERE status = 'pending'").Scan(&vCtx.PendingInbox)
			_ = db.QueryRowContext(qCtx, "SELECT COUNT(*) FROM memory_nodes WHERE derived = 1 AND status = 'open'").Scan(&openObservations)
			_ = db.QueryRowContext(qCtx, "SELECT COUNT(*) FROM memory_nodes WHERE lifecycle_status = 'PROPOSED'").Scan(&vCtx.PendingProposals)
			_ = db.QueryRowContext(qCtx, "SELECT COUNT(*) FROM memory_nodes WHERE derived = 0 AND authority_tier = 'TIER_3_EPISODIC' AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)").Scan(&episodicAwaitingConsolidate)
			_ = db.QueryRowContext(qCtx, "SELECT COUNT(*) FROM memory_nodes WHERE expires_at IS NOT NULL AND expires_at > 0 AND expires_at < ?", time.Now().UTC().UnixNano()).Scan(&vacuumableRecords)
			var rawFailures string
			if qErr := db.QueryRowContext(qCtx, "SELECT value FROM vault_metadata WHERE key = ?", worker.FailureStatsMetadataKey).Scan(&rawFailures); qErr == nil && strings.TrimSpace(rawFailures) != "" {
				workerFailures = worker.DecodeFailureSummaries(rawFailures)
			}
			_ = db.Close()

			if *testHealthFlag {
				roStore, roErr := sqlite.NewReadOnlySQLiteStoreFromURI(roDSN)
				if roErr != nil {
					return exitForError(roErr, "", *asJSON)
				}
				th, thErr := coverage.ComputeTestHealth(context.Background(), roStore, coverage.TestHealthOptions{
					Scope:      vCtx.Scope,
					ScopeMode:  scMode,
					AllowScope: allowScope,
					RepoRoot:   healthRepoRoot,
				})
				_ = roStore.Close()
				if thErr != nil {
					return exitForError(thErr, "", *asJSON)
				}
				testHealth = th
			}
		} else if *testHealthFlag {
			testHealth = coverage.NewUnavailableTestHealthScorecard(vCtx.Scope, scMode)
		}
	}

	if *asJSON {
		payload := map[string]any{
			"profile":                       vCtx.Profile,
			"vault_name":                    activeProj,
			"data_dir":                      vCtx.DataDir,
			"db_path":                       vCtx.DBPath,
			"wal_mode":                      walMode,
			"journal_mode":                  journalMode,
			"schema_version":                schemaVer,
			"db_bytes":                      dbBytes,
			"wal_bytes":                     walBytes,
			"shm_bytes":                     shmBytes,
			"scope":                         vCtx.Scope,
			"scope_source":                  vCtx.ScopeSource,
			"total_memories":                total,
			"pending_inbox":                 vCtx.PendingInbox,
			"open_observations":             openObservations,
			"pending_proposals":             vCtx.PendingProposals,
			"episodic_awaiting_consolidate": episodicAwaitingConsolidate,
			"vacuumable_records":            vacuumableRecords,
			"embedding_model":               embedModel,
			"embedding_dim":                 embedDim,
			"version":                       version.Version,
		}
		if len(workerFailures) > 0 {
			payload["worker_failures"] = workerFailures
		}
		if testHealth != nil {
			payload["test_health"] = testHealth
		}
		printJSON(payload)
		return ExitOK
	}

	if *briefMode || *quiet {
		healthSuffix := ""
		if testHealth != nil {
			conv := "unavailable"
			if testHealth.ConversionRatePct != nil {
				conv = fmt.Sprintf("%.1f%%", *testHealth.ConversionRatePct)
			}
			covDelta := "unavailable"
			if testHealth.OverallCoverageDeltaPct != nil {
				covDelta = fmt.Sprintf("%+.2fpp", *testHealth.OverallCoverageDeltaPct)
			}
			healthSuffix = fmt.Sprintf(" conv=%s cov_delta=%s", conv, covDelta)
		}
		if vCtx.Scope != "" {
			fmt.Printf("%s[%s] %d wal=%t inbox=%d obs=%d proposals=%d episodic=%d vacuum=%d%s\n",
				activeProj, vCtx.Scope, total, walMode, vCtx.PendingInbox, openObservations, vCtx.PendingProposals, episodicAwaitingConsolidate, vacuumableRecords, healthSuffix)
		} else {
			fmt.Printf("%s %d wal=%t inbox=%d obs=%d proposals=%d episodic=%d vacuum=%d%s\n",
				activeProj, total, walMode, vCtx.PendingInbox, openObservations, vCtx.PendingProposals, episodicAwaitingConsolidate, vacuumableRecords, healthSuffix)
		}
		return ExitOK
	}

	fmt.Println("Coppermind Memory Status:")
	fmt.Printf("• Runtime Profile: Profile %s\n", strings.ToUpper(vCtx.Profile[:1])+vCtx.Profile[1:])
	fmt.Printf("• Active Project Vault: %s\n", activeProj)
	if vCtx.Scope != "" {
		src := vCtx.ScopeSource
		if src == "coppermind.yaml" {
			src = ".coppermind.yaml"
		}
		fmt.Printf("• Active Scope: %s (source: %s)\n", vCtx.Scope, src)
	} else {
		fmt.Println("• Active Scope: (vault-global; source: none)")
	}
	if vCtx.Profile == "cluster" {
		fmt.Println("• Storage Backend: PostgreSQL 17 + pgvector")
		fmt.Println("• Working Memory: Redis Cluster / Dragonfly RESP")
		fmt.Println("• Message Broker: RabbitMQ AMQP 0-9-1")
	} else {
		fmt.Printf("• Database Path: %s (%d bytes; wal=%d, shm=%d)\n", vCtx.DBPath, dbBytes, walBytes, shmBytes)
		walLabel := fmt.Sprintf("Pure-Go SQLite (journal_mode=%s, schema=v%d)", journalMode, schemaVer)
		if walMode {
			walLabel = fmt.Sprintf("Pure-Go SQLite WAL Mode (schema=v%d)", schemaVer)
		}
		fmt.Printf("• Storage Backend: %s\n", walLabel)
		fmt.Println("• Working Memory: In-Memory RESP Scratchpad")
		fmt.Println("• Message Broker: In-Memory Topic Bus")
	}
	fmt.Printf("• Total Stored Memories: %s\n", strconv.Itoa(total))
	fmt.Printf("• Curation Queues: %d inbox ticket(s), %d open observation(s), %d proposal(s), %d episodic awaiting consolidate (%d vacuumable)\n",
		vCtx.PendingInbox, openObservations, vCtx.PendingProposals, episodicAwaitingConsolidate, vacuumableRecords)
	fmt.Printf("• Embedding Engine: %s (%d-dim)\n", embedModel, embedDim)
	if len(workerFailures) > 0 {
		var totalFailed uint64
		for _, f := range workerFailures {
			totalFailed += f.Count
		}
		top := workerFailures[0]
		fmt.Printf("• Worker Failures: %d across %d reason(s) — top: %s x%d (last: %s)\n",
			totalFailed, len(workerFailures), top.Reason, top.Count, top.LastError)
	}
	fmt.Println("• Interface: Model Context Protocol (MCP) over STDIO")
	if testHealth != nil {
		fmt.Println()
		fmt.Print(coverage.FormatTestHealthSummary(testHealth))
	}
	return ExitOK
}

func runConfig(args []string) int {
	const helpText = `Usage: coppermind config [list | get <key> | set <key> <value>] [flags]

Display or update persistent Coppermind configuration (~/.coppermind/config.json).

Keys:
  project (or current_project), provider, model, endpoint`

	if isActionHelp(args) || hasHelpFlag(args) {
		return printSubcommandHelp(helpText, nil)
	}

	fs := newFlagSet("config")
	dataDir := fs.String("data-dir", "", "Data directory")
	asJSON := fs.Bool("json", false, "Emit configuration as JSON")
	if code := parseFlagsOrExit(fs, args, helpText); code >= 0 {
		return code
	}

	rest := fs.Args()
	pm := project.NewManager(*dataDir)

	if len(rest) == 0 || rest[0] == "list" || (rest[0] == "get" && len(rest) == 1) {
		cfg, err := pm.LoadConfig()
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"current_project": cfg.CurrentProject,
				"provider":        cfg.Provider,
				"model":           cfg.Model,
				"endpoint":        cfg.Endpoint,
			})
			return ExitOK
		}
		fmt.Println("Coppermind Configuration:")
		proj := cfg.CurrentProject
		if proj == "" {
			proj = "default (auto)"
		}
		fmt.Printf("  Active Project : %s\n", proj)
		provider := cfg.Provider
		if provider == "" {
			provider = "(unconfigured; local offline fallback)"
		}
		fmt.Printf("  Model Provider : %s\n", provider)
		model := cfg.Model
		if model == "" {
			model = "(unconfigured)"
		}
		fmt.Printf("  Model Name     : %s\n", model)
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = "(unconfigured)"
		}
		fmt.Printf("  Endpoint       : %s\n", endpoint)
		return ExitOK
	}

	switch rest[0] {
	case "get":
		if len(rest) < 2 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "config key required", "Usage: coppermind config get <key>", *asJSON)
		}
		cfg, _ := pm.LoadConfig()
		key := strings.ToLower(strings.TrimSpace(rest[1]))
		var val string
		switch key {
		case "provider":
			val = cfg.Provider
		case "model":
			val = cfg.Model
		case "endpoint":
			val = cfg.Endpoint
		case "project", "current_project":
			val = cfg.CurrentProject
		default:
			return exitError(ExitUsage, "UNKNOWN_KEY", fmt.Sprintf("Unknown configuration key %q", key), "Valid keys: project, provider, model, endpoint.", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]string{"key": key, "value": val})
			return ExitOK
		}
		fmt.Println(val)

	case "set":
		if len(rest) < 3 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "key and value required", "Usage: coppermind config set <key> <value>", *asJSON)
		}
		cfg, _ := pm.LoadConfig()
		key := strings.ToLower(strings.TrimSpace(rest[1]))
		val := strings.TrimSpace(rest[2])
		switch key {
		case "provider":
			cfg.Provider = val
		case "model":
			cfg.Model = val
		case "endpoint":
			cfg.Endpoint = val
		case "project", "current_project":
			cfg.CurrentProject = val
		default:
			return exitError(ExitUsage, "UNKNOWN_KEY", fmt.Sprintf("Unknown configuration key %q", key), "Valid keys: project, provider, model, endpoint.", *asJSON)
		}
		if err := pm.SaveConfig(cfg); err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]string{"key": key, "value": val, "status": "saved"})
			return ExitOK
		}
		fmt.Printf("✓ Set %s = %s in config.json\n", key, val)

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown config subcommand %q (expected list, get, set)", rest[0]), "Run 'coppermind config --help' for usage.", *asJSON)
	}
	return ExitOK
}
