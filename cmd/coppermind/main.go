//go:debug tlskex=no256ecc

package main

import (
	"context"
	"crypto/mldsa"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/daemon"
	"github.com/bonjoski/coppermind/pkg/doctor"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/epvp"
	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/coppermind/pkg/hook"
	"github.com/bonjoski/coppermind/pkg/indexer"
	"github.com/bonjoski/coppermind/pkg/keystore"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/maintain"
	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/radar"
	"github.com/bonjoski/coppermind/pkg/router"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/seeder"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/postgres"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
	"github.com/bonjoski/coppermind/pkg/version"
	"github.com/bonjoski/coppermind/pkg/worker"
	_ "modernc.org/sqlite"
)

func main() {
	os.Exit(executeCLI(os.Args[1:]))
}

func executeCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return ExitOK
	}

	for len(args) > 0 {
		if (args[0] == "--project" || args[0] == "-p") && len(args) > 1 {
			_ = os.Setenv("COPPERMIND_PROJECT", args[1])
			args = args[2:]
		} else if strings.HasPrefix(args[0], "--project=") {
			_ = os.Setenv("COPPERMIND_PROJECT", strings.TrimPrefix(args[0], "--project="))
			args = args[1:]
		} else if strings.HasPrefix(args[0], "-p=") {
			_ = os.Setenv("COPPERMIND_PROJECT", strings.TrimPrefix(args[0], "-p="))
			args = args[1:]
		} else if (args[0] == "--data-dir") && len(args) > 1 {
			_ = os.Setenv("COPPERMIND_DATA_DIR", args[1])
			args = args[2:]
		} else if strings.HasPrefix(args[0], "--data-dir=") {
			_ = os.Setenv("COPPERMIND_DATA_DIR", strings.TrimPrefix(args[0], "--data-dir="))
			args = args[1:]
		} else if (args[0] == "--profile" || args[0] == "-profile") && len(args) > 1 {
			_ = os.Setenv("COPPERMIND_PROFILE", args[1])
			args = args[2:]
		} else if strings.HasPrefix(args[0], "--profile=") {
			_ = os.Setenv("COPPERMIND_PROFILE", strings.TrimPrefix(args[0], "--profile="))
			args = args[1:]
		} else if strings.HasPrefix(args[0], "-profile=") {
			_ = os.Setenv("COPPERMIND_PROFILE", strings.TrimPrefix(args[0], "-profile="))
			args = args[1:]
		} else if args[0] == "--offline" || args[0] == "-offline" || args[0] == "--offline=true" {
			_ = os.Setenv("COPPERMIND_OFFLINE", "1")
			args = args[1:]
		} else if args[0] == "--no-color" || args[0] == "-no-color" || args[0] == "--no-color=true" {
			_ = os.Setenv("NO_COLOR", "1")
			args = args[1:]
		} else {
			break
		}
	}

	if len(args) == 0 {
		printUsage()
		return ExitOK
	}

	command := args[0]
	cmdArgs := args[1:]
	if command != "policy" && command != "help" && command != "--help" && command != "-h" && command != "--help-all" && command != "-help-all" {
		if code := loadActivePolicyOrExit(hasJSONFlag(cmdArgs)); code >= 0 {
			return code
		}
	}
	switch command {
	case "mcp":
		return runMCP(cmdArgs)
	case "daemon":
		return runDaemon(cmdArgs)
	case "remember":
		return runRemember(cmdArgs)
	case "recall":
		return runRecall(cmdArgs)
	case "scratchpad":
		return runScratchpad(cmdArgs)
	case "dispatch":
		return runDispatch(cmdArgs)
	case "seed":
		return runSeed(cmdArgs)
	case "index":
		return runIndex(cmdArgs)
	case "export":
		return runExport(cmdArgs)
	case "import":
		return runImport(cmdArgs)
	case "capsule":
		return runCapsule(cmdArgs)
	case "requirements":
		return runRequirements(cmdArgs)
	case "mentor":
		return runMentor(cmdArgs)
	case "distill":
		return runDistill(cmdArgs)
	case "verify":
		return runVerify(cmdArgs)
	case "policy":
		return runPolicy(cmdArgs)
	case "vacuum", "gc":
		return runVacuum(cmdArgs)
	case "maintain":
		return runMaintain(cmdArgs)
	case "project", "projects":
		return runProject(cmdArgs)
	case "scope", "scopes":
		return runScope(cmdArgs)
	case "config":
		return runConfig(cmdArgs)
	case "doctor":
		return runDoctor(cmdArgs)
	case "hook":
		return runHook(cmdArgs)
	case "observations", "obs":
		return runObservations(cmdArgs)
	case "proposals", "proposal":
		return runProposals(cmdArgs)
	case "radar":
		return runRadar(cmdArgs)
	case "models":
		return runModels(cmdArgs)
	case "reindex-vectors":
		return runReindexVectors(cmdArgs)
	case "graph":
		return runGraph(cmdArgs)
	case "brief":
		return runBrief(cmdArgs)
	case "inbox":
		return runInbox(cmdArgs)
	case "consolidate":
		return runConsolidate(cmdArgs)
	case "tui":
		return runTUI(cmdArgs)
	case "ui":
		return runUI(cmdArgs)
	case "watch":
		return runWatch(cmdArgs)
	case "ingest-tinmind", "ingest-flightdeck":
		return runIngestFlightdeck(cmdArgs)
	case "ingest-debrief":
		return runIngestDebrief(cmdArgs)
	case "digest":
		return runDigest(cmdArgs)
	case "coverage":
		return runCoverage(cmdArgs)
	case "tests":
		return runTests(cmdArgs)
	case "status":
		return runStatus(cmdArgs)
	case "completion":
		return runCompletion(cmdArgs)
	case "capabilities":
		return runCapabilities(cmdArgs)
	case "version", "--version", "-v":
		return runVersion(cmdArgs)
	case "--help-all", "-help-all":
		printFullUsage()
	case "help", "--help", "-h":
		if len(cmdArgs) > 0 && (cmdArgs[0] == "--all" || cmdArgs[0] == "-all" || cmdArgs[0] == "all") {
			printFullUsage()
		} else {
			printUsage()
		}
	default:
		if strings.HasPrefix(command, "-") {
			return exitError(
				ExitUsage,
				"UNKNOWN_FLAG",
				fmt.Sprintf("unknown flag: %q", command),
				"Run 'coppermind --help' for available global flags and commands.",
				hasJSONFlag(args),
			)
		}
		return exitError(
			ExitUsage,
			"UNKNOWN_COMMAND",
			fmt.Sprintf("unknown command: %q", command),
			"Run 'coppermind --help' to list all commands.",
			hasJSONFlag(args),
		)
	}
	return ExitOK
}

func printUsage() {
	fmt.Fprint(os.Stdout, RenderRootUsage())
}

func printFullUsage() {
	fmt.Fprint(os.Stdout, RenderFullUsage())
}

func runCapabilities(args []string) int {
	fs := newFlagSet("capabilities")
	asJSON := fs.Bool("json", false, "Emit UB-CAP-v1 JSON capability descriptor")
	quiet := fs.Bool("quiet", false, "Emit command names only")
	fs.BoolVar(quiet, "q", false, "Emit command names only (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind capabilities [--json] [-q]\n\nEmit static UB-CAP-v1 capability descriptor (<5ms, zero DB or network I/O)."); code >= 0 {
		return code
	}

	desc := BuildCapabilitiesDescriptor()
	if *asJSON {
		printJSON(desc)
		return ExitOK
	}
	if *quiet {
		for _, c := range cliCommands {
			fmt.Println(c.Name)
		}
		return ExitOK
	}
	fmt.Printf("Coppermind v%s (schema=ub-cap-v1, sqlite_schema=v%d, go=%s)\n", version.Version, version.SchemaVersion, runtime.Version())
	fmt.Printf("CLI Commands (%d): core=%d | MCP Tools (%d)\n", len(cliCommands), 13, len(mcp.ToolNames()))
	fmt.Println("Run 'coppermind capabilities --json' for the full machine-readable UB-CAP-v1 manifest.")
	return ExitOK
}

func runVersion(args []string) int {
	fs := newFlagSet("version")
	asJSON := fs.Bool("json", false, "Emit version metadata as JSON")
	quiet := fs.Bool("quiet", false, "Print bare semantic version only")
	fs.BoolVar(quiet, "q", false, "Print bare semantic version only (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind version [--json] [-q]\n\nPrint Coppermind semantic version, git commit SHA, Go runtime, and SQLite schema version."); code >= 0 {
		return code
	}

	if *asJSON {
		printJSON(map[string]any{
			"version":        version.Version,
			"commit":         version.Commit,
			"build_time":     version.BuildTime,
			"go_version":     runtime.Version(),
			"os_arch":        version.OSArch(),
			"schema_version": version.SchemaVersion,
		})
		return ExitOK
	}
	if *quiet {
		fmt.Println(version.Version)
		return ExitOK
	}
	fmt.Printf("coppermind version %s (go=%s, os=%s, schema=v%d)\n", version.String(), runtime.Version(), version.OSArch(), version.SchemaVersion)
	return ExitOK
}

func runCompletion(args []string) int {
	const helpText = `Usage: coppermind completion <zsh|bash|fish>

Generate shell completion scripts from the live Coppermind command registry.

Examples:
  coppermind completion zsh  > "${fpath[1]}/_coppermind"
  coppermind completion bash > /etc/bash_completion.d/coppermind
  coppermind completion fish > ~/.config/fish/completions/coppermind.fish`

	if isActionHelp(args) || hasHelpFlag(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) < 1 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "shell argument required (zsh, bash, or fish)", "Run 'coppermind completion --help' for usage.", hasJSONFlag(args))
	}
	script, err := GenerateCompletion(args[0])
	if err != nil {
		return exitError(ExitUsage, "INVALID_SHELL", err.Error(), "Supported shells: zsh, bash, fish.", hasJSONFlag(args))
	}
	fmt.Fprint(os.Stdout, script)
	return ExitOK
}

func getDBPath(dataDir, explicitProject string) string {
	vCtx, err := project.ResolveActiveVaultLight(dataDir, explicitProject, "")
	if err != nil {
		if dataDir == "" {
			home, _ := os.UserHomeDir()
			dataDir = filepath.Join(home, ".coppermind")
		}
		return filepath.Join(dataDir, "coppermind.db")
	}
	return vCtx.DBPath
}

func getProfile() string {
	return project.ResolveProfile()
}

func initManager(dataDir, explicitProject string) (*brain.Manager, string, error) {
	vCtx, err := project.ResolveActiveVaultLight(dataDir, explicitProject, "")
	if err != nil {
		return nil, "", err
	}
	projectName := vCtx.VaultName

	embedder := embedding.NewEmbedderFromEnv()
	profile := vCtx.Profile

	if profile == "cluster" {
		pgURL := os.Getenv("COPPERMIND_POSTGRES_URL")
		if pgURL == "" {
			pgPort := os.Getenv("COPPERMIND_PG_PORT")
			if pgPort == "" {
				pgPort = "5433"
			}
			pgURL = fmt.Sprintf("postgres://coppermind:sovereign_secret@localhost:%s/coppermind?sslmode=disable", pgPort)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		store, err := postgres.NewPostgresStore(ctx, postgres.Config{
			URL:       pgURL,
			Dimension: embedder.Dimension(),
		})
		if err != nil {
			return nil, "", fmt.Errorf("failed to open cluster postgres store: %w", err)
		}

		redisAddr := os.Getenv("COPPERMIND_REDIS_ADDR")
		if redisAddr == "" {
			redisAddr = "127.0.0.1:6379"
		}
		sp := scratchpad.NewRedisScratchpad(redisAddr)
		mgr := brain.NewManager(store, embedder, sp)
		if activeEPVPSet {
			mgr.SetPolicy(activeEPVPPolicy)
		}
		return mgr, projectName, nil
	}

	store, err := sqlite.NewSQLiteStore(vCtx.DBPath)
	if err != nil {
		return nil, "", fmt.Errorf("failed to open storage at %s: %w", vCtx.DBPath, err)
	}

	sp := scratchpad.NewMemoryScratchpad()
	mgr := brain.NewManager(store, embedder, sp)
	if activeEPVPSet {
		mgr.SetPolicy(activeEPVPPolicy)
	}
	return mgr, projectName, nil
}

var (
	activeEPVPPolicy epvp.Policy
	activeEPVPSet    bool
)

func loadActivePolicyOrExit(explicitJSON bool) int {
	pol, active, err := epvp.LoadFromEnv()
	if err != nil {
		return exitError(
			ExitPolicyBlocked,
			"POLICY_BLOCKED",
			err.Error(),
			"Validate policy with 'coppermind policy validate --stdin' or unset BONJOSKI_POLICY_COPPERMIND.",
			explicitJSON,
		)
	}
	activeEPVPPolicy = pol
	activeEPVPSet = active
	return -1
}

func enforceSignedCapsulesPolicy(allowUnsigned, explicitJSON bool) int {
	if activeEPVPSet && activeEPVPPolicy.RequireSignedCapsules && allowUnsigned {
		return exitError(
			ExitPolicyBlocked,
			"POLICY_BLOCKED",
			"unsigned capsule operations are denied by BONJOSKI_POLICY_COPPERMIND (require_signed_capsules=true)",
			"Provide a signed ML-DSA-87 capsule or update BONJOSKI_POLICY_COPPERMIND.",
			explicitJSON,
		)
	}
	return -1
}

func initBroker() (queue.Broker, error) {
	amqpURL := os.Getenv("COPPERMIND_RABBITMQ_URL")
	if amqpURL != "" || getProfile() == "cluster" {
		if amqpURL == "" {
			amqpURL = "amqp://guest:guest@localhost:5672/"
		}
		return queue.NewRabbitMQBroker(amqpURL, "coppermind.tasks")
	}
	return queue.NewEmbeddedBroker(256), nil
}

func initRouter() router.ModelRouter {
	if isOfflineMode() {
		return router.NewOfflineRouter()
	}
	dataDir := os.Getenv("COPPERMIND_DATA_DIR")
	pm := project.NewManager(dataDir)
	cfg, _ := pm.LoadConfig()

	provider := strings.ToLower(strings.TrimSpace(os.Getenv("COPPERMIND_PROVIDER")))
	if provider == "" && cfg.Provider != "" {
		provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	}

	endpoint := os.Getenv("COPPERMIND_LITELLM_URL")
	if endpoint == "" && cfg.Endpoint != "" {
		endpoint = cfg.Endpoint
	}

	model := os.Getenv("COPPERMIND_MODEL")
	if model == "" && cfg.Model != "" {
		model = cfg.Model
	}

	apiKey := os.Getenv("COPPERMIND_API_KEY")
	if apiKey == "" && cfg.APIKey != "" {
		apiKey = cfg.APIKey
	}

	ks := keystore.NewLocksmithKeystore()

	if provider == "gemini" {
		if apiKey == "" {
			apiKey = os.Getenv("GEMINI_API_KEY")
			if apiKey == "" {
				apiKey = os.Getenv("GEMINI-API-KEY")
			}
		}
		if apiKey == "" {
			apiKey, _ = ks.GetSecret(context.Background(), "GEMINI-API-KEY")
			if apiKey == "" {
				apiKey, _ = ks.GetSecret(context.Background(), "GEMINI_API_KEY")
			}
		}
		if endpoint == "" {
			endpoint = "https://generativelanguage.googleapis.com/v1beta/openai"
		}
		if model == "" {
			model = "gemini-3.5-flash-lite"
		}
		if apiKey == "" && endpoint == "" {
			return router.NewLiteLLMRouter("", "")
		}
		return router.NewLiteLLMRouterWithModel(endpoint, apiKey, model)
	}

	if apiKey == "" {
		apiKey = os.Getenv("OPENAI_API_KEY")
	}
	if apiKey == "" {
		apiKey = os.Getenv("GEMINI_API_KEY")
		if apiKey == "" {
			apiKey = os.Getenv("GEMINI-API-KEY")
		}
		if apiKey != "" && endpoint == "" {
			endpoint = "https://generativelanguage.googleapis.com/v1beta/openai"
			if model == "" {
				model = "gemini-3.5-flash-lite"
			}
		}
	}

	if endpoint == "" {
		endpoint = os.Getenv("OPENAI_BASE_URL")
	}

	if apiKey == "" {
		apiKey, _ = ks.GetSecret(context.Background(), "GEMINI-API-KEY")
		if apiKey == "" {
			apiKey, _ = ks.GetSecret(context.Background(), "GEMINI_API_KEY")
		}
		if apiKey != "" && endpoint == "" {
			endpoint = "https://generativelanguage.googleapis.com/v1beta/openai"
			if model == "" {
				model = "gemini-3.5-flash-lite"
			}
		} else if apiKey == "" {
			apiKey, _ = ks.GetSecret(context.Background(), "OPENAI_API_KEY")
		}
	}

	if endpoint == "" && apiKey == "" {
		return router.NewLiteLLMRouter("", "")
	}

	return router.NewLiteLLMRouterWithModel(endpoint, apiKey, model)
}

func runMCP(args []string) int {
	fs := newFlagSet("mcp")
	dataDir := fs.String("data-dir", "", "Data directory for database files")
	projectFlag := fs.String("project", "", "Target project vault (e.g. github, personal, work)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind mcp [--project <vault>] [--data-dir <dir>]\n\nStart the Model Context Protocol (MCP) JSON-RPC 2.0 server over STDIO."); code >= 0 {
		return code
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", false)
	}
	defer mgr.Close()

	broker, err := initBroker()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to initialize RabbitMQ broker (%v), using embedded broker\n", err)
		broker = queue.NewEmbeddedBroker(256)
	}
	defer broker.Close()

	rtr := initRouter()
	cw := worker.NewCognitiveWorker(broker, mgr, rtr)
	ctx := context.Background()

	lensCfg, _ := lenses.LoadConfig("")
	if lensCfg == nil {
		lensCfg = lenses.DefaultConfig()
	}
	lensEngine := lenses.NewEngine(lensCfg, broker, mgr, rtr, activeProj, nil)
	_ = lensEngine.Start(ctx)
	defer lensEngine.Stop()
	cw.SetLensEngine(lensEngine)

	if err := cw.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to start cognitive worker: %v\n", err)
	}
	defer cw.Stop()

	if mgr != nil {
		topObs, err := mgr.ListObservations(ctx, "", "", "open", "high", 3)
		if err == nil && len(topObs) > 0 {
			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("Active High-Priority Observations for %q (%d):\n", activeProj, len(topObs)))
			for i, obs := range topObs {
				sb.WriteString(fmt.Sprintf("%d. [%s] (%s): %s\n", i+1, strings.ToUpper(obs.Severity), obs.SourceLens, obs.Content))
			}
			_ = mgr.Scratchpad().Set(ctx, "active_observations", sb.String(), 24*time.Hour)
		}
		if inboxStore, ok := mgr.Store().(storage.InboxStore); ok {
			if tkts, tErr := inboxStore.ListPendingTickets(ctx, "", "pending", 10); tErr == nil && len(tkts) > 0 {
				summary := fmt.Sprintf("%d pending zero-key commit lens ticket(s) — oldest [%s]: %s. Run /coppermind:security-audit or coppermind_lens_prepare(from_inbox=true).",
					len(tkts), tkts[0].LensName, tkts[0].Summary)
				_ = mgr.Scratchpad().Set(ctx, "pending_inbox", summary, 24*time.Hour)
			}
		}
	}

	server := mcp.NewServer(mgr, os.Stdout)
	server.SetWorker(broker, cw)
	server.SetDefaultProject(activeProj)

	if err := server.ServeSTDIO(ctx, os.Stdin); err != nil {
		return exitForError(err, "", false)
	}
	return ExitOK
}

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
	defer mgr.Close()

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
	defer mgr.Close()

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
		nudges, err := mentorLens.MatchContextScoped(context.Background(), query, sdks, resolvedScope, scMode, allowScope, *limit)
		if err != nil {
			return exitForError(err, "", *asJSON)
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
		criteria, err := reqLens.SuggestCriteriaContext(context.Background(), query, nil, *limit)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			out, err := lenses.FormatRequirementsJSON(criteria, *showWhy)
			if err != nil {
				return exitForError(err, "", true)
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

func runScratchpad(args []string) int {
	const helpText = `Usage: coppermind scratchpad <get|set|cas|keys|handoff> [arguments]

Interact with fast in-memory working state and structured CAS handoff packets.

Actions:
  keys                                  List active scratchpad keys
  get <key>                             Read value for a key
  set <key> <value>                     Store a validated scratchpad value
  cas <key> <expected> <new>            Atomic compare-and-swap update
  handoff <set|get> [flags]             Store or retrieve a structured worktree handoff packet`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) < 1 {
		return exitError(ExitUsage, "MISSING_ACTION", "scratchpad action is required (get, set, cas, keys, handoff)", "Run 'coppermind scratchpad --help' for usage.", hasJSONFlag(args))
	}
	action := args[0]
	if hasHelpFlag(args[1:]) {
		return printSubcommandHelp(helpText, nil)
	}

	var rawSP brain.Scratchpad
	if getProfile() == "cluster" {
		redisAddr := os.Getenv("COPPERMIND_REDIS_ADDR")
		if redisAddr == "" {
			redisAddr = "127.0.0.1:6379"
		}
		rawSP = scratchpad.NewRedisScratchpad(redisAddr)
	} else {
		rawSP = scratchpad.NewMemoryScratchpad()
	}
	sp := brain.NewValidatedScratchpad(rawSP, brain.NewMemoryValidator(), "cli-scratchpad", brain.ProvenanceSharedDoc)
	ctx := context.Background()

	switch action {
	case "keys":
		keys := sp.Keys(ctx)
		fmt.Printf("Active keys (%d): %s\n", len(keys), strings.Join(keys, ", "))
	case "get":
		if len(args) < 2 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "key is required", "Usage: coppermind scratchpad get <key>", false)
		}
		val, ok := sp.Get(ctx, args[1])
		if !ok {
			fmt.Printf("Key %q not found\n", args[1])
		} else {
			fmt.Println(val)
		}
	case "set":
		if len(args) < 3 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "key and value are required", "Usage: coppermind scratchpad set <key> <value>", false)
		}
		if err := sp.Set(ctx, args[1], args[2], 0); err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("Set %q\n", args[1])
	case "cas":
		if len(args) < 4 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "key, expected_value, and new_value are required", "Usage: coppermind scratchpad cas <key> <expected> <new>", false)
		}
		swapped, err := sp.CompareAndSwap(ctx, args[1], args[2], args[3], 5*time.Minute)
		if err != nil {
			return exitForError(err, "", false)
		}
		if swapped {
			fmt.Printf("✓ CAS succeeded for %q\n", args[1])
		} else {
			return exitError(ExitRuntime, "CAS_CONFLICT", fmt.Sprintf("CAS conflict for %q (current value did not match expected)", args[1]), "", false)
		}
	case "handoff":
		if len(args) < 2 {
			return exitError(ExitUsage, "MISSING_ACTION", "handoff action required (set or get)", "Usage: coppermind scratchpad handoff <set|get>", false)
		}
		switch args[1] {
		case "set":
			hfs := newFlagSet("scratchpad handoff set")
			wt := hfs.String("worktree", "default", "Worktree identifier")
			agent := hfs.String("agent", "cli", "Agent identifier")
			goal := hfs.String("goal", "", "Current task goal")
			nextStep := hfs.String("next", "", "Next recommended step")
			deadEnd := hfs.String("dead-end", "", "Optional comma-separated dead-ends tried")
			files := hfs.String("files", "", "Optional comma-separated touched files")
			if code := parseFlagsOrExit(hfs, args[2:], "Usage: coppermind scratchpad handoff set --worktree <wt> --goal <g> --next <n>"); code >= 0 {
				return code
			}
			var deadEnds, touched []string
			if strings.TrimSpace(*deadEnd) != "" {
				for _, p := range strings.Split(*deadEnd, ",") {
					if tr := strings.TrimSpace(p); tr != "" {
						deadEnds = append(deadEnds, tr)
					}
				}
			}
			if strings.TrimSpace(*files) != "" {
				for _, p := range strings.Split(*files, ",") {
					if tr := strings.TrimSpace(p); tr != "" {
						touched = append(touched, tr)
					}
				}
			}
			encoded, err := scratchpad.EncodeHandoff(scratchpad.HandoffPacket{
				AgentID:       *agent,
				Worktree:      *wt,
				Goal:          *goal,
				TouchedFiles:  touched,
				DeadEndsTried: deadEnds,
				NextStep:      *nextStep,
				UpdatedAt:     time.Now().UTC(),
			})
			if err != nil {
				return exitForError(err, "", false)
			}
			key := scratchpad.HandoffKey(*wt)
			if err := sp.Set(ctx, key, encoded, 30*time.Minute); err != nil {
				return exitForError(err, "", false)
			}
			fmt.Printf("✓ Stored structured handoff packet at %q\n", key)
		case "get":
			wt := "default"
			if len(args) >= 3 {
				wt = args[2]
			}
			val, ok := sp.Get(ctx, scratchpad.HandoffKey(wt))
			if !ok {
				fmt.Printf("No active handoff packet for worktree %q\n", wt)
				return ExitOK
			}
			fmt.Println(val)
		default:
			return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown handoff subcommand %q (expected set or get)", args[1]), "Run 'coppermind scratchpad --help' for usage.", false)
		}
	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown scratchpad action %q", action), "Run 'coppermind scratchpad --help' for usage.", false)
	}
	return ExitOK
}

func runDispatch(args []string) int {
	fs := newFlagSet("dispatch")
	session := fs.String("session", "", "Target session or worktree (default all)")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind dispatch [--session <sess>] <reflect|summarize_session|deep_reflect|extract_decisions|defrag_memory|index_git_tree>\n\nEnqueue an asynchronous memory or lens reflection task onto the message bus."); code >= 0 {
		return code
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "task_type is required", "Run 'coppermind dispatch --help' for usage.", false)
	}
	taskType := queue.TaskType(rest[0])

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", false)
	}
	defer mgr.Close()

	broker, err := initBroker()
	if err != nil {
		return exitForError(err, "", false)
	}
	defer broker.Close()

	rtr := initRouter()
	cw := worker.NewCognitiveWorker(broker, mgr, rtr)
	ctx := context.Background()

	if taskType == "reflect" {
		rfs := newFlagSet("dispatch reflect")
		lensName := rfs.String("lens", "all", "Target lens to execute (e.g. red-team, security-architect, systems-architect, drift-auditor, synthesizer, devils-advocate, or all)")
		sinceStr := rfs.String("since", "0", "Time window for candidate memories (e.g. 1h, 24h, 7d, or 0 for all)")
		limit := rfs.Int("limit", 100, "Maximum candidate memories to evaluate")
		crossVault := rfs.Bool("cross-vault", false, "Execute across project vaults")
		if code := parseFlagsOrExit(rfs, rest[1:], "Usage: coppermind dispatch reflect [--lens all] [--since 24h] [--limit 100]"); code >= 0 {
			return code
		}

		var sinceDur time.Duration
		if *sinceStr != "" && *sinceStr != "0" && *sinceStr != "all" {
			sinceDur, _ = time.ParseDuration(*sinceStr)
			if sinceDur == 0 && strings.HasSuffix(*sinceStr, "d") {
				days, _ := strconv.Atoi(strings.TrimSuffix(*sinceStr, "d"))
				sinceDur = time.Duration(days) * 24 * time.Hour
			}
		}

		lensCfg, err := lenses.LoadConfig("")
		if err != nil {
			lensCfg = lenses.DefaultConfig()
		}
		engine := lenses.NewEngine(lensCfg, broker, mgr, rtr, activeProj, nil)
		cw.SetLensEngine(engine)

		if err := cw.Start(ctx); err != nil {
			return exitForError(err, "", false)
		}
		defer cw.Stop()

		fmt.Printf("Executing Memory Lens reflection (--lens %s, --since %s, limit=%d) in vault %q...\n", *lensName, *sinceStr, *limit, activeProj)
		res, err := engine.Reflect(ctx, lenses.ReflectRequest{
			Lens:       *lensName,
			Since:      sinceDur,
			CrossVault: *crossVault,
			Project:    activeProj,
			SessionID:  *session,
			Limit:      *limit,
		})
		if err != nil {
			return exitForError(err, "", false)
		}

		fmt.Printf("✓ Reflection completed: %d candidates evaluated, %d skipped by pre-filter, %d observations generated\n\n",
			res.EvaluatedCount, res.SkippedCount, len(res.Observations))
		for i, obs := range res.Observations {
			fmt.Printf("%d. [%s] (%s): %s\n", i+1, strings.ToUpper(obs.Severity), obs.SourceLens, obs.Content)
		}
		return ExitOK
	}

	if err := cw.Start(ctx); err != nil {
		return exitForError(err, "", false)
	}
	defer cw.Stop()

	task := &queue.TaskEnvelope{
		SessionID: *session,
		Type:      taskType,
	}

	topic := fmt.Sprintf("tasks.%s", taskType)
	if err := broker.Publish(ctx, topic, task); err != nil {
		return exitForError(err, "", false)
	}

	time.Sleep(300 * time.Millisecond)
	fmt.Printf("✓ Successfully dispatched cognitive task [%s] (%s) for session %q\n", task.ID, task.Type, *session)
	return ExitOK
}

func runSeed(args []string) int {
	fs := newFlagSet("seed")
	dataDir := fs.String("data-dir", "", "Data directory for database files")
	projectFlag := fs.String("project", "", "Target project vault")
	category := fs.String("category", "documentation", "Default category for ingested documents")
	dryRun := fs.Bool("dry-run", false, "Preview markdown files eligible for seeding without writing to the vault")
	asJSON := fs.Bool("json", false, "Emit seeding summary as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind seed [--category documentation] [--project <vault>] [--dry-run] [--json] [-q] <path>\n\nIngest markdown files or directories into semantic memory."); code >= 0 {
		return code
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "path to markdown file or directory is required", "Run 'coppermind seed --help' for usage.", *asJSON)
	}
	targetPath := rest[0]

	ctx := context.Background()
	info, err := os.Lstat(targetPath)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return exitError(ExitPolicyBlocked, "SYMLINK_REFUSED", fmt.Sprintf("security policy violation: symlink seed path refused fail-closed (%s)", targetPath), "Provide a real file or directory path.", *asJSON)
	}

	if *dryRun {
		vCtx, vErr := project.ResolveActiveVaultLight(*dataDir, *projectFlag, "")
		if vErr != nil {
			return exitForError(vErr, "", *asJSON)
		}
		fileCount := 1
		if info.IsDir() {
			fileCount = 0
			_ = filepath.WalkDir(targetPath, func(_ string, d os.DirEntry, wErr error) error {
				if wErr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
					return nil
				}
				ext := strings.ToLower(filepath.Ext(d.Name()))
				if ext == ".md" || ext == ".markdown" || ext == ".txt" {
					fileCount++
				}
				return nil
			})
		}
		if *asJSON {
			printJSON(map[string]any{
				"project":        vCtx.VaultName,
				"path":           targetPath,
				"category":       *category,
				"dry_run":        true,
				"eligible_files": fileCount,
				"chunks_stored":  0,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Would seed %d file(s) from %s into vault %q (category=%s); zero rows modified.\n", fileCount, targetPath, vCtx.VaultName, *category)
		}
		return ExitOK
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	var count int
	if info.IsDir() {
		if !*quiet && !*asJSON {
			fmt.Printf("Seeding Coppermind vault %q from directory %s...\n", activeProj, targetPath)
		}
		count, err = seeder.IngestDirectory(ctx, mgr, targetPath, *category)
	} else {
		if !*quiet && !*asJSON {
			fmt.Printf("Seeding Coppermind vault %q from file %s...\n", activeProj, targetPath)
		}
		count, err = seeder.IngestFile(ctx, mgr, targetPath, *category)
	}
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	total, _ := mgr.Count(ctx, "")
	if *asJSON {
		printJSON(map[string]any{
			"project":        activeProj,
			"path":           targetPath,
			"category":       *category,
			"dry_run":        false,
			"chunks_stored":  count,
			"total_memories": total,
		})
		return ExitOK
	}
	if !*quiet {
		fmt.Printf("✓ Successfully ingested %d knowledge chunks into vault %q! (Total memories: %d)\n", count, activeProj, total)
	}
	return ExitOK
}

func runIndex(args []string) int {
	fs := newFlagSet("index")
	dataDir := fs.String("data-dir", "", "Data directory for database files")
	projectFlag := fs.String("project", "", "Target project vault")
	targetDir := fs.String("dir", ".", "Codebase directory to index")
	category := fs.String("category", "code", "Category for indexed code chunks")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope for indexed chunks (e.g. platform/payments)")
	scopeFromConfig := fs.Bool("scope-from-config", false, "Resolve per-file scopes from repo-confined .coppermind.yaml")
	maxChunks := fs.Int("max-chunks", 1000, "Maximum chunks to index")
	chunkLines := fs.Int("chunk-lines", 50, "Lines per chunk")
	dryRun := fs.Bool("dry-run", false, "Preview repository indexing without writing chunks to vault")
	asJSON := fs.Bool("json", false, "Emit indexing summary as JSON")
	noProgress := fs.Bool("no-progress", false, "Disable progress meter")
	quiet := fs.Bool("quiet", false, "Suppress progress and status output")
	fs.BoolVar(quiet, "q", false, "Suppress progress and status output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind index [--dir .] [--scope <scope>] [--scope-from-config] [--dry-run] [--json] [-q]\n\nScan, AST-chunk, and incrementally index a codebase repository into semantic memory."); code >= 0 {
		return code
	}

	if *dryRun {
		rootInfo, lErr := os.Lstat(*targetDir)
		if lErr != nil {
			return exitForError(lErr, "", *asJSON)
		}
		if rootInfo.Mode()&os.ModeSymlink != 0 {
			return exitError(ExitPolicyBlocked, "SYMLINK_REFUSED", fmt.Sprintf("security policy violation: symlink index root refused fail-closed (%s)", *targetDir), "Pass a real directory path to --dir.", *asJSON)
		}
		if !rootInfo.IsDir() {
			return exitError(ExitUsage, "NOT_A_DIRECTORY", fmt.Sprintf("index --dir path %q is not a directory", *targetDir), "Pass a directory path to --dir.", *asJSON)
		}
		vCtx, vErr := project.ResolveActiveVaultLight(*dataDir, *projectFlag, "")
		if vErr != nil {
			return exitForError(vErr, "", *asJSON)
		}
		fileCount := 0
		if wErr := filepath.WalkDir(*targetDir, func(walkPath string, d os.DirEntry, wErr error) error {
			if wErr != nil {
				if walkPath == *targetDir {
					return wErr
				}
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "node_modules", "vendor", "dist", "build":
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink == 0 {
				fileCount++
			}
			return nil
		}); wErr != nil {
			return exitForError(wErr, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"project":       vCtx.VaultName,
				"dir":           *targetDir,
				"category":      *category,
				"dry_run":       true,
				"files_scanned": fileCount,
				"chunks_stored": 0,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Would scan ~%d file(s) in %q for vault %q (category=%s, max_chunks=%d); zero chunks written.\n",
				fileCount, *targetDir, vCtx.VaultName, *category, *maxChunks)
		}
		return ExitOK
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	if !*quiet && !*asJSON {
		fmt.Printf("🔍 Indexing codebase at %q into vault %q (category: %q)...\n", *targetDir, activeProj, *category)
	}

	meter := indexer.NewProgressMeter(indexer.MeterOptions{
		Writer:     os.Stdout,
		DisableTTY: *noProgress || *asJSON,
		Quiet:      *quiet || *asJSON,
	})
	defer meter.Close()

	stats, err := indexer.IndexDirectory(context.Background(), mgr, *targetDir, indexer.IndexOptions{
		Category:        *category,
		Scope:           *scopeFlag,
		ScopeFromConfig: *scopeFromConfig,
		MaxChunks:       *maxChunks,
		ChunkLines:      *chunkLines,
		OnProgress:      meter.Update,
	})
	_ = meter.Close()
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(map[string]any{
			"project":       activeProj,
			"dir":           *targetDir,
			"dry_run":       false,
			"files_scanned": stats.FilesScanned,
			"files_indexed": stats.FilesIndexed,
			"files_skipped": stats.FilesSkipped,
			"chunks_stored": stats.ChunksStored,
			"redactions":    stats.Redactions,
			"duration_ms":   stats.Duration.Milliseconds(),
		})
		return ExitOK
	}
	if !*quiet {
		fmt.Printf("✓ Codebase indexing complete in %v:\n", stats.Duration.Round(time.Millisecond))
		fmt.Printf("• Files Scanned: %d\n", stats.FilesScanned)
		fmt.Printf("• Files Indexed: %d (Chunks Stored: %d)\n", stats.FilesIndexed, stats.ChunksStored)
		fmt.Printf("• Files Skipped: %d\n", stats.FilesSkipped)
		if stats.Redactions > 0 {
			fmt.Printf("• Secret Redactions: %d (credentials quarantined)\n", stats.Redactions)
		}
	}
	return ExitOK
}

func runExport(args []string) int {
	fs := newFlagSet("export")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	outPath := fs.String("out", "coppermind.capsule", "Output full-vault snapshot archive path")
	keySpec := fs.String("key", "", "Optional ML-DSA-87 private key file (mldsa87.key) or 32-byte hex seed to sign the snapshot archive")
	asJSON := fs.Bool("json", false, "Emit manifest as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind export [--out coppermind.capsule] [--key <mldsa87.key>] [--json] [-q]\n\nExport a full SQLite vault snapshot archive (for selective mergeable .capsule v2 cartridges, use 'coppermind capsule pack-memories')."); code >= 0 {
		return code
	}

	var privKey *mldsa.PrivateKey
	if strings.TrimSpace(*keySpec) != "" {
		k, err := capsule.LoadMLDSA87PrivateKey(*keySpec)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		privKey = k
	}

	dbPath := getDBPath(*dataDir, *projectFlag)
	manifest, err := capsule.ExportCapsule(context.Background(), dbPath, *outPath, privKey)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(map[string]any{
			"kind":     "vault_snapshot",
			"out_path": *outPath,
			"signed":   manifest.Signature != "",
			"manifest": manifest,
		})
		return ExitOK
	}
	if *quiet {
		fmt.Println(*outPath)
		return ExitOK
	}
	fmt.Printf("✓ Successfully exported SQLite vault snapshot to %s\n", *outPath)
	fmt.Printf("• Total Records: %d\n", manifest.TotalRecords)
	fmt.Printf("• Signed: %t\n", manifest.Signature != "")
	fmt.Printf("• SHA-512 Checksum: %s\n", manifest.DBChecksum)
	return ExitOK
}

func runImport(args []string) int {
	fs := newFlagSet("import")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	pubKeySpec := fs.String("pubkey", "", "ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex string to pin signature verification")
	allowUnsigned := fs.Bool("allow-unsigned", false, "Explicitly bypass fail-closed signature check for local unsigned snapshot archives")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy classical Ed25519 signatures and SHA-256 checksums fail-closed")
	dryRun := fs.Bool("dry-run", false, "Verify integrity & signature without replacing the target vault database")
	yes := fs.Bool("yes", false, "Confirm destructive full-vault replacement in non-interactive mode")
	fs.BoolVar(yes, "y", false, "Confirm destructive full-vault replacement (alias)")
	asJSON := fs.Bool("json", false, "Emit import result as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind import [--pubkey <mldsa87.pub>] [--cnsa2-strict] [--allow-unsigned] [--dry-run] [--yes] [--json] <snapshot.capsule>\n\n[destructive] Restore a full SQLite vault snapshot archive (fails closed with exit 10 if unsigned/tampered; for non-destructive selective .capsule v2 cartridges, use 'coppermind capsule merge')."); code >= 0 {
		return code
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "snapshot archive path is required", "Run 'coppermind import --help' for usage.", *asJSON)
	}
	capsulePath := rest[0]
	if code := enforceSignedCapsulesPolicy(*allowUnsigned, *asJSON); code >= 0 {
		return code
	}
	targetDB := getDBPath(*dataDir, *projectFlag)

	var reqPub pqc.VerifyingKey
	if strings.TrimSpace(*pubKeySpec) != "" {
		loadedPub, err := capsule.LoadVerifyingPublicKey(*pubKeySpec)
		if err != nil {
			return exitError(ExitUsage, "INVALID_PUBKEY", err.Error(), "", *asJSON)
		}
		reqPub = loadedPub
	}

	// Step 1: Always verify path traversal, SHA-512 checksum, and ML-DSA-87/dual signature BEFORE confirmation or DB writes.
	verifiedManifest, err := capsule.ImportCapsuleWithOptions(context.Background(), capsulePath, targetDB, capsule.ImportOptions{
		RequiredPubKey: reqPub,
		AllowUnsigned:  *allowUnsigned,
		CNSA2Strict:    *cnsa2Strict,
		DryRun:         true,
	})
	if err != nil {
		return exitForError(err, "Sign snapshot with 'coppermind export --key <mldsa87.key>' or pass --allow-unsigned for local drafts.", *asJSON)
	}

	if *dryRun {
		if *asJSON {
			printJSON(map[string]any{
				"kind":          "vault_snapshot",
				"dry_run":       true,
				"target_db":     targetDB,
				"signed":        verifiedManifest.Signature != "",
				"signature_alg": verifiedManifest.SignatureAlg,
				"total_records": verifiedManifest.TotalRecords,
				"db_checksum":   verifiedManifest.DBChecksum,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Verified vault snapshot %s (%d records, signed=%t, checksum=%s); target %s unchanged.\n",
				capsulePath, verifiedManifest.TotalRecords, verifiedManifest.Signature != "", verifiedManifest.DBChecksum, targetDB)
		}
		return ExitOK
	}

	// Step 2: Require explicit --yes on non-TTY stdin before destructive vault DB replacement.
	if code := requireNonTTYConfirm("import (full vault DB replacement)", *yes, *dryRun, *asJSON); code >= 0 {
		return code
	}

	manifest, err := capsule.ImportCapsuleWithOptions(context.Background(), capsulePath, targetDB, capsule.ImportOptions{
		RequiredPubKey: reqPub,
		AllowUnsigned:  *allowUnsigned,
		CNSA2Strict:    *cnsa2Strict,
		DryRun:         false,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(map[string]any{
			"kind":          "vault_snapshot",
			"restored":      true,
			"target_db":     targetDB,
			"signed":        manifest.Signature != "",
			"total_records": manifest.TotalRecords,
			"db_checksum":   manifest.DBChecksum,
		})
		return ExitOK
	}
	if *quiet {
		return ExitOK
	}
	fmt.Printf("✓ Successfully restored SQLite vault snapshot from %s\n", capsulePath)
	fmt.Printf("• Target Database: %s\n", targetDB)
	fmt.Printf("• Restored Records: %d\n", manifest.TotalRecords)
	fmt.Printf("• Verified Checksum: %s\n", manifest.DBChecksum)
	return ExitOK
}

func runVerify(args []string) int {
	fs := newFlagSet("verify")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	session := fs.String("session", "", "Session ID to verify (empty for default)")
	migrateV3 := fs.Bool("migrate-v3", false, "Non-destructively seal a legacy v1/v2 session into MERKLE_EPOCH_V3 (SHA-512 / ML-DSA-87 anchored)")
	asJSON := fs.Bool("json", false, "Emit verification result as JSON")
	quiet := fs.Bool("quiet", false, "Suppress output on success (exit code only)")
	fs.BoolVar(quiet, "q", false, "Suppress output on success (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind verify [--session default] [--migrate-v3] [--project <vault>] [--json] [-q]\n\nAudit cryptographic Merkle v2/v3 chain integrity for a session."); code >= 0 {
		return code
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	targetSession := *session
	if targetSession == "" {
		targetSession = "default"
	}

	if *migrateV3 {
		switch st := mgr.Store().(type) {
		case *sqlite.SQLiteStore:
			if _, mErr := st.MigrateSessionToEpochV3(context.Background(), targetSession); mErr != nil {
				return exitError(ExitPolicyBlocked, "MERKLE_MIGRATION_FAILED", mErr.Error(), "Ensure historical Merkle v2 chain is intact before sealing MERKLE_EPOCH_V3.", *asJSON)
			}
		case *postgres.PostgresStore:
			if mErr := st.MigrateSessionToEpochV3(context.Background(), targetSession); mErr != nil {
				return exitError(ExitPolicyBlocked, "MERKLE_MIGRATION_FAILED", mErr.Error(), "Ensure historical Merkle v2 chain is intact before sealing MERKLE_EPOCH_V3.", *asJSON)
			}
		default:
			return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "active storage backend does not support MERKLE_EPOCH_V3 migration", "", *asJSON)
		}
	}

	intact, count, badID, err := mgr.VerifySessionChain(context.Background(), targetSession)
	if *asJSON {
		out := map[string]any{
			"project":        activeProj,
			"session":        targetSession,
			"intact":         intact && err == nil,
			"verified_nodes": count,
			"tampered_node":  badID,
		}
		if err != nil {
			out["error"] = err.Error()
		}
		printJSON(out)
		if err != nil || !intact {
			return ExitPolicyBlocked
		}
		return ExitOK
	}

	if err != nil || !intact {
		return exitError(ExitPolicyBlocked, "MERKLE_TAMPER_DETECTED", fmt.Sprintf("Merkle chain verification failed (node=%s): %v", badID, err), "Inspect tampered record or restore from a signed vault snapshot.", false)
	}
	if *quiet {
		return ExitOK
	}
	fmt.Printf("🔍 Auditing cryptographic Merkle chain for session %q in vault %q...\n", targetSession, activeProj)
	fmt.Printf("✓ Cryptographic Merkle chain verified INTACT!\n• Verified Nodes: %d\n• Tampering: None detected\n", count)
	return ExitOK
}

func runVacuum(args []string) int {
	fs := newFlagSet("vacuum")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	dryRun := fs.Bool("dry-run", false, "Report expired memories and DB size without purging or compacting")
	yes := fs.Bool("yes", false, "Confirm purge and WAL compaction in non-interactive mode")
	fs.BoolVar(yes, "y", false, "Confirm purge and WAL compaction (alias)")
	asJSON := fs.Bool("json", false, "Emit vacuum report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind vacuum [--dry-run] [--yes] [--project <vault>] [--json] [-q]\n\n[destructive] Purge expired TTL memories and compact SQLite WAL storage."); code >= 0 {
		return code
	}

	if code := requireNonTTYConfirm("vacuum", *yes, *dryRun, *asJSON); code >= 0 {
		return code
	}

	vCtx, err := project.ResolveActiveVault(*dataDir, *projectFlag, "")
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *dryRun {
		var expiredCount int
		var dbBytes int64
		if fi, sErr := os.Stat(vCtx.DBPath); sErr == nil {
			dbBytes = fi.Size()
			if db, dErr := sql.Open("sqlite", vCtx.DBPath+"?mode=ro&_pragma=busy_timeout(2000)"); dErr == nil {
				_ = db.QueryRow("SELECT COUNT(*) FROM memory_nodes WHERE expires_at IS NOT NULL AND expires_at <= ?", time.Now().Unix()).Scan(&expiredCount)
				_ = db.Close()
			}
		}
		if *asJSON {
			printJSON(map[string]any{
				"dry_run":       true,
				"project":       vCtx.VaultName,
				"db_path":       vCtx.DBPath,
				"db_size_bytes": dbBytes,
				"would_purge":   expiredCount,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Vault %q (%s, %d bytes): %d expired memories eligible for purge; zero rows modified.\n",
				vCtx.VaultName, vCtx.DBPath, dbBytes, expiredCount)
		}
		return ExitOK
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	purged, err := mgr.PurgeExpired(context.Background())
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if err := mgr.Vacuum(context.Background()); err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(map[string]any{
			"dry_run":   false,
			"project":   activeProj,
			"db_path":   vCtx.DBPath,
			"purged":    purged,
			"compacted": true,
		})
		return ExitOK
	}
	if *quiet {
		return ExitOK
	}
	fmt.Printf("🧹 Ran Coppermind memory purge & WAL compaction for vault %q\n", activeProj)
	if purged > 0 {
		fmt.Printf("• Purged %d expired memory nodes\n", purged)
	}
	fmt.Println("✓ Database compaction and passive WAL checkpoint complete!")
	return ExitOK
}

func parseMaintainAgeDuration(raw string, now time.Time) (time.Duration, error) {
	parsed, err := brain.ParseTemporalBound(raw, now)
	if err != nil {
		return 0, err
	}
	d := now.Sub(parsed)
	if d <= 0 {
		return 0, fmt.Errorf("age bound %q must resolve to a positive duration in the past", raw)
	}
	return d, nil
}

func runMaintain(args []string) int {
	fs := newFlagSet("maintain")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	dryRun := fs.Bool("dry-run", false, "Preview maintenance plan without mutating the vault (default unless --yes is passed)")
	yes := fs.Bool("yes", false, "Apply maintenance mutations (required in non-TTY mode unless --dry-run)")
	fs.BoolVar(yes, "y", false, "Apply maintenance mutations (alias)")
	backfillScopes := fs.Bool("backfill-scopes", false, "Infer canonical scopes for scope='' memories (never overwrites non-empty scopes)")
	pruneInbox := fs.Bool("prune-inbox", false, "Dismiss pending inbox tickets older than --inbox-older-than or on signed 4-lens pre-audited commits")
	inboxOlderThan := fs.String("inbox-older-than", "14d", "Age cutoff for --prune-inbox (e.g. 14d, 7d, 24h)")
	consolidateCommits := fs.Bool("consolidate-commits", false, "Consolidate aged untouched (access_count == 0) git_commit nodes into TIER_3_DERIVED learnings")
	commitTTL := fs.String("commit-ttl", "30d", "Age cutoff for --consolidate-commits (e.g. 30d, 14d)")
	unquarantineSigned := fs.Bool("unquarantine-signed", false, "Re-verify quarantined_observations via VerifyCommitSignatureSafe + clean provenance + zero injection markers")
	sealLegacyUnhashed := fs.Bool("seal-legacy-unhashed", false, "Opt-in: validate intact tails, seal contiguous leading pre-v1 unhashed rows, and re-sign MERKLE_EPOCH_V3 anchors")
	allTasks := fs.Bool("all", false, "Run all four default maintenance tasks (does not enable --seal-legacy-unhashed)")
	orgScope := fs.String("org-scope", "", "Optional top-level org scope prefix for --backfill-scopes")
	repoDir := fs.String("repo", "", "Optional local git repository directory hint for commit verification")
	asJSON := fs.Bool("json", false, "Emit maintenance report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")

	if code := parseFlagsOrExit(fs, args, "Usage: coppermind maintain [--dry-run] [--yes] [--seal-legacy-unhashed] [--backfill-scopes] [--prune-inbox] [--inbox-older-than 14d] [--consolidate-commits] [--commit-ttl 30d] [--unquarantine-signed] [--all] [--org-scope <org>] [--repo <dir>] [--project <vault>] [--json] [-q]\n\n[destructive] Safe-by-default vault maintenance (--dry-run default unless --yes is passed; preserves TIER_0/1/2 immutability and Merkle v3 integrity)."); code >= 0 {
		return code
	}

	if code := requireNonTTYConfirm("maintain", *yes, *dryRun, *asJSON); code >= 0 {
		return code
	}

	if getProfile() == "cluster" {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "coppermind maintain requires local SQLite WAL profile", "Set --profile local (or unset COPPERMIND_PROFILE=cluster).", *asJSON)
	}

	now := time.Now().UTC()
	inboxAge, err := parseMaintainAgeDuration(*inboxOlderThan, now)
	if err != nil {
		return exitError(ExitUsage, "INVALID_TIME_BOUND", fmt.Sprintf("invalid --inbox-older-than %q: %v", *inboxOlderThan, err), "Use relative durations like 14d, 7d, 24h.", *asJSON)
	}
	commitAge, err := parseMaintainAgeDuration(*commitTTL, now)
	if err != nil {
		return exitError(ExitUsage, "INVALID_TIME_BOUND", fmt.Sprintf("invalid --commit-ttl %q: %v", *commitTTL, err), "Use relative durations like 30d, 14d, 24h.", *asJSON)
	}

	vCtx, err := project.ResolveActiveVaultLight(*dataDir, *projectFlag, "")
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	effectiveDryRun := *dryRun || !*yes
	runSealLegacy := *sealLegacyUnhashed
	runBackfill := *backfillScopes || *allTasks
	runPrune := *pruneInbox || *allTasks
	runConsolidate := *consolidateCommits || *allTasks
	runUnquarantine := *unquarantineSigned || *allTasks
	if !runSealLegacy && !runBackfill && !runPrune && !runConsolidate && !runUnquarantine {
		runBackfill = true
		runPrune = true
		runConsolidate = true
		runUnquarantine = true
	}

	rep, err := maintain.RunFromDBPath(context.Background(), vCtx.DBPath, embedding.NewEmbedderFromEnv(), maintain.Options{
		Project:            vCtx.VaultName,
		VaultDir:           filepath.Dir(vCtx.DBPath),
		RepoDir:            *repoDir,
		OrgScope:           *orgScope,
		DryRun:             effectiveDryRun,
		SealLegacyUnhashed: runSealLegacy,
		BackfillScopes:     runBackfill,
		PruneInbox:         runPrune,
		InboxOlderThan:     inboxAge,
		ConsolidateCommits: runConsolidate,
		CommitTTL:          commitAge,
		UnquarantineSigned: runUnquarantine,
		Now:                now,
	})
	if err != nil {
		if strings.Contains(err.Error(), "invalid --org-scope") {
			return exitError(ExitUsage, "INVALID_SCOPE", err.Error(), "Pass a single lowercase org segment such as --org-scope bonjoski.", *asJSON)
		}
		if strings.Contains(err.Error(), maintain.ErrLockContention.Error()) {
			return exitError(ExitRuntime, "MAINTAIN_LOCK_CONTENTION", err.Error(), "Wait for the active maintenance process to finish and release .maintain.lock.", *asJSON)
		}
		if strings.Contains(err.Error(), maintain.ErrUnsafeLockFile.Error()) {
			return exitError(ExitPolicyBlocked, "UNSAFE_LOCK_FILE", err.Error(), "Remove the symlinked or non-regular .maintain.lock file.", *asJSON)
		}
		if strings.Contains(strings.ToLower(err.Error()), "merkle") {
			return exitError(ExitPolicyBlocked, "MERKLE_TAMPER_DETECTED", err.Error(), "Inspect tampered record or restore from a signed vault snapshot.", *asJSON)
		}
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(rep)
		return ExitOK
	}
	if *quiet {
		return ExitOK
	}

	modeTag := "applied"
	if rep.DryRun {
		modeTag = "dry-run"
	}
	fmt.Printf("🛠️  Coppermind Maintenance (%s | vault=%s)\n", modeTag, rep.Project)
	if runSealLegacy {
		fmt.Printf("• Seal Legacy Unhashed: sessions=%d rows=%d\n", rep.LegacySessionsSealed, rep.LegacyRowsSealed)
	}
	if runBackfill {
		fmt.Printf("• Scope Backfill      : evaluated=%d updated=%d ambiguous=%d\n", rep.ScopesEvaluated, rep.ScopesUpdated, rep.AmbiguousCount)
		for i, a := range rep.AmbiguousScopes {
			if i >= 10 {
				fmt.Printf("    ... (+%d more ambiguous records; use --json for full list)\n", len(rep.AmbiguousScopes)-10)
				break
			}
			fmt.Printf("    - ambiguous %s [%s/%s]: %s\n", a.ID, a.SessionID, a.Category, a.Reason)
		}
	}
	if runPrune {
		fmt.Printf("• Inbox Prune         : evaluated=%d pruned=%d (age=%d, pre_audited=%d)\n", rep.InboxEvaluated, rep.InboxPruned, rep.InboxPrunedByAge, rep.InboxPrunedByPreAudit)
	}
	if runConsolidate {
		fmt.Printf("• Commit Consolidate  : evaluated=%d consolidated=%d clusters=%d supersessions=%d\n", rep.CommitsEvaluated, rep.CommitsConsolidated, len(rep.ConsolidationClusters), rep.SupersessionsRecorded)
	}
	if runUnquarantine {
		fmt.Printf("• Unquarantine Signed : evaluated=%d restored=%d skipped=%d\n", rep.QuarantinedEvaluated, rep.UnquarantinedCount, len(rep.UnquarantineSkipped))
	}
	if rep.DryRun {
		fmt.Println("✓ [dry-run] Zero database writes performed. Re-run with --yes to apply.")
	} else {
		fmt.Printf("✓ Maintenance complete; Merkle chain intact across %d session(s).\n", rep.MerkleSessionsChecked)
	}
	return ExitOK
}

func runDaemon(args []string) int {
	const helpText = `Usage: coppermind daemon [start|status|health|stop|restart] [flags]

Manage the background Coppermind UDS/TCP daemon.

Actions:
  start     Start the background daemon on UDS and optional authenticated TCP (default)
  status    Inspect daemon liveness via flock + JSON-RPC ping and clean stale UDS/PID files
  health    Verify daemon health (exits 0 when healthy, 1 otherwise)
  stop      Send SIGTERM to the running flock-backed daemon and clean UDS/PID files
  restart   Stop any running daemon on the target socket and start a fresh instance`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}

	action := "start"
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		flagArgs = args[1:]
	}

	defaultSock := func(dataDir string) string {
		if strings.TrimSpace(dataDir) != "" {
			return filepath.Join(dataDir, "coppermind.sock")
		}
		if envDir := strings.TrimSpace(os.Getenv("COPPERMIND_DATA_DIR")); envDir != "" {
			return filepath.Join(envDir, "coppermind.sock")
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".coppermind", "coppermind.sock")
	}

	switch action {
	case "status", "health":
		fs := newFlagSet("daemon " + action)
		dataDir := fs.String("data-dir", "", "Data directory")
		socketPath := fs.String("socket", "", "Unix Domain Socket path (default: ~/.coppermind/coppermind.sock)")
		cleanup := fs.Bool("cleanup", true, "Remove stale UDS/PID files when no live daemon holds the flock")
		asJSON := fs.Bool("json", false, "Emit daemon status as JSON")
		quiet := fs.Bool("quiet", false, "Suppress output (exit code only)")
		fs.BoolVar(quiet, "q", false, "Suppress output (alias)")
		if code := parseFlagsOrExit(fs, flagArgs, fmt.Sprintf("Usage: coppermind daemon %s [--socket <path>] [--cleanup=true] [--json] [-q]", action)); code >= 0 {
			return code
		}

		sock := *socketPath
		if sock == "" {
			sock = defaultSock(*dataDir)
		}
		info, err := daemon.CheckStatus(sock, *cleanup)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(info)
		} else if !*quiet {
			icon := "•"
			if info.Healthy {
				icon = "✓"
			} else if info.Running {
				icon = "⚠️"
			}
			fmt.Printf("%s %s\n", icon, info.Message)
		}
		if action == "health" && !info.Healthy {
			return ExitRuntime
		}
		return ExitOK

	case "stop":
		fs := newFlagSet("daemon stop")
		dataDir := fs.String("data-dir", "", "Data directory")
		socketPath := fs.String("socket", "", "Unix Domain Socket path (default: ~/.coppermind/coppermind.sock)")
		timeout := fs.Duration("timeout", 3*time.Second, "Graceful shutdown wait timeout")
		asJSON := fs.Bool("json", false, "Emit daemon stop result as JSON")
		quiet := fs.Bool("quiet", false, "Suppress output")
		fs.BoolVar(quiet, "q", false, "Suppress output (alias)")
		if code := parseFlagsOrExit(fs, flagArgs, "Usage: coppermind daemon stop [--socket <path>] [--timeout 3s] [--json] [-q]"); code >= 0 {
			return code
		}

		sock := *socketPath
		if sock == "" {
			sock = defaultSock(*dataDir)
		}
		info, err := daemon.StopDaemonProcess(sock, *timeout)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(info)
		} else if !*quiet {
			fmt.Printf("✓ %s\n", info.Message)
		}
		return ExitOK

	case "start", "restart":
		fs := newFlagSet("daemon " + action)
		dataDir := fs.String("data-dir", "", "Data directory")
		projectFlag := fs.String("project", "", "Target project vault")
		socketPath := fs.String("socket", "", "Unix Domain Socket path (default: ~/.coppermind/coppermind.sock)")
		tcpAddr := fs.String("listen", "", "Optional TCP listen address (loopback auto-generates CSPRNG token; non-loopback requires TLS+token/mTLS)")
		authToken := fs.String("auth-token", "", "Bearer token for TCP authentication (env: COPPERMIND_DAEMON_TOKEN)")
		tlsCert := fs.String("tls-cert", "", "Path to TLS server certificate PEM (required for non-loopback TCP)")
		tlsKey := fs.String("tls-key", "", "Path to TLS server private key PEM (required for non-loopback TCP)")
		tlsClientCA := fs.String("tls-client-ca", "", "Optional mTLS client CA certificate bundle PEM")
		if code := parseFlagsOrExit(fs, flagArgs, helpText); code >= 0 {
			return code
		}

		sock := *socketPath
		if sock == "" {
			sock = defaultSock(*dataDir)
		}
		if action == "restart" {
			if _, sErr := daemon.StopDaemonProcess(sock, 3*time.Second); sErr != nil {
				return exitForError(sErr, "", hasJSONFlag(flagArgs))
			}
		}

		tok := strings.TrimSpace(*authToken)
		if tok == "" {
			tok = strings.TrimSpace(os.Getenv("COPPERMIND_DAEMON_TOKEN"))
		}

		// Fail fast on unsafe non-loopback TCP bind BEFORE initializing DB or worker.
		if strings.TrimSpace(*tcpAddr) != "" {
			loopback, lErr := daemon.IsLoopbackAddr(*tcpAddr)
			hasTLS := strings.TrimSpace(*tlsCert) != "" && strings.TrimSpace(*tlsKey) != ""
			hasClientCA := strings.TrimSpace(*tlsClientCA) != ""
			if lErr != nil || (!loopback && (!hasTLS || (tok == "" && !hasClientCA))) {
				return exitError(
					ExitPolicyBlocked,
					"UNSAFE_TCP_BIND",
					fmt.Sprintf("%v (listen=%s)", daemon.ErrUnsafeTCPBind, *tcpAddr),
					"Bind strictly to 127.0.0.1:<port> or supply --tls-cert, --tls-key, and (--auth-token or --tls-client-ca).",
					hasJSONFlag(flagArgs),
				)
			}
		}

		mgr, activeProj, err := initManager(*dataDir, *projectFlag)
		if err != nil {
			return exitForError(err, "", false)
		}
		defer mgr.Close()

		broker, err := initBroker()
		if err != nil {
			return exitForError(err, "", false)
		}
		defer broker.Close()

		modelRouter := initRouter()
		cognitiveWorker := worker.NewCognitiveWorker(broker, mgr, modelRouter)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := cognitiveWorker.Start(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: worker start: %v\n", err)
		}

		d := daemon.NewDaemon(daemon.Config{
			SocketPath:      sock,
			TCPAddr:         *tcpAddr,
			AuthToken:       tok,
			TLSCertFile:     *tlsCert,
			TLSKeyFile:      *tlsKey,
			TLSClientCAFile: *tlsClientCA,
		}, mgr, broker, cognitiveWorker)

		if err := d.Start(ctx); err != nil {
			return exitForError(err, "", false)
		}

		fmt.Printf("🤖 Coppermind daemon active (vault %q) and listening for MCP connections:\n", activeProj)
		if sock != "" {
			fmt.Printf("• Unix Domain Socket: %s\n", sock)
		}
		if *tcpAddr != "" {
			fmt.Printf("• TCP Address: %s (authenticated)\n", d.BoundTCPAddr())
		}
		fmt.Println("Press Ctrl+C to terminate.")

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh

		fmt.Println("\nShutting down Coppermind daemon...")
		_ = d.Stop()

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown daemon action %q (expected start, status, health, stop, or restart)", action), "Run 'coppermind daemon --help' for usage.", hasJSONFlag(args))
	}
	return ExitOK
}

func runDoctor(args []string) int {
	fs := newFlagSet("doctor")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	fix := fs.Bool("fix", false, "Safely enable WAL mode and repair 0700/0600 permissions")
	strict := fs.Bool("strict", false, "Fail closed (exit 10) on any WARN, INIT, or FALLBACK pillar, or runtime failure (for CI gates)")
	asJSON := fs.Bool("json", false, "Emit structured JSON diagnostic report")
	quiet := fs.Bool("quiet", false, "Suppress output when healthy (exit code only)")
	fs.BoolVar(quiet, "q", false, "Suppress output when healthy (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind doctor [--project <vault>] [--fix] [--strict] [--json] [-q]\n\nExecute the 14-pillar diagnostic suite against the active Coppermind vault."); code >= 0 {
		return code
	}

	rep := doctor.RunDiagnosticsWithOptions(context.Background(), doctor.DoctorOptions{
		DataDir: *dataDir,
		Project: *projectFlag,
		Fix:     *fix,
		Strict:  *strict,
		JSON:    *asJSON,
	})

	strictBlocked := *strict && (rep.HasWarnings || rep.HasInit || rep.HasFallback)
	if *asJSON {
		printJSON(rep)
		if rep.HasFailures {
			return ExitRuntime
		}
		if strictBlocked {
			return ExitPolicyBlocked
		}
		return ExitOK
	}

	if !*quiet || rep.HasFailures || (strictBlocked) || rep.HasWarnings {
		fmt.Printf("🏥 Running Coppermind %d-Pillar Diagnostic Inspection (profile=%s)...\n", len(rep.Pillars), rep.Profile)
		fmt.Printf("• Active Vault: %s (%s)\n", rep.VaultName, rep.DBPath)
		if rep.Scope != "" {
			fmt.Printf("• Active Scope: %s (source: %s)\n", rep.Scope, rep.ScopeSource)
		}
		if len(rep.FixesApplied) > 0 {
			fmt.Printf("• Fixes Applied: %s\n", strings.Join(rep.FixesApplied, "; "))
		}
		fmt.Println()

		for _, p := range rep.Pillars {
			icon := "✓"
			switch p.Status {
			case doctor.StatusInit:
				icon = "○"
			case doctor.StatusFallback:
				icon = "ℹ"
			case doctor.StatusInfo:
				icon = "ℹ"
			case doctor.StatusWarn:
				icon = "⚠️"
			case doctor.StatusFail:
				icon = "❌"
			}
			fmt.Printf("%s [%s] %-42s (%v)\n   %s\n", icon, p.Status, p.Name, p.Latency.Round(time.Microsecond), p.Message)
		}

		fmt.Println()
		if rep.HasFailures {
			fmt.Println("❌ Diagnostic failures detected. Please review the output above.")
		} else if rep.HasWarnings {
			if rep.Profile == "cluster" {
				fmt.Println("⚠️ Diagnostic warnings detected. Some cluster services are offline or unconfigured.")
			} else {
				fmt.Println("⚠️ Diagnostic warnings detected in local vault. Run `coppermind doctor --fix` or review the warnings above.")
			}
		} else if strictBlocked {
			fmt.Println("⚠️ Strict mode blocked (exit 10): vault is in INIT or FALLBACK state (run `coppermind models pull` and `coppermind remember`).")
		} else if rep.HasFallback || rep.HasInit || rep.HasInfo {
			fmt.Println("✓ Coppermind local vault is operational (optional/fallback states shown above; pass --strict for hard CI gating).")
		} else {
			fmt.Println("✓ All Coppermind health pillars PASSED! Memory system is healthy and operating within SLAs.")
		}
	}

	if rep.HasFailures {
		return ExitRuntime
	}
	if strictBlocked {
		return ExitPolicyBlocked
	}
	return ExitOK
}

func runHook(args []string) int {
	const helpText = `Usage: coppermind hook <install|uninstall|status|check|verify-diff|ingest-commit> [flags]

Manage Git episodic capture and in-process pkg/memguard diff integrity hooks.

Actions:
  install         Install post-commit & post-merge hooks into the repository
  uninstall       Remove Coppermind hooks from the repository
  status          Report whether Coppermind git hooks are active
  check           List unresolved high/critical memory lens observations
  verify-diff     Verify a git commit/range diff through pkg/memguard
  ingest-commit   Ingest HEAD commit metadata and diff into episodic memory`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) < 1 {
		return exitError(ExitUsage, "MISSING_ACTION", "hook action is required (install, uninstall, status, check, verify-diff, ingest-commit)", "Run 'coppermind hook --help' for usage.", hasJSONFlag(args))
	}

	action := args[0]
	fs := newFlagSet("hook " + action)
	repo := fs.String("repo", ".", "Repository root directory")
	projectFlag := fs.String("project", "", "Target project vault (e.g. github, personal, work)")
	dataDir := fs.String("data-dir", "", "Data directory for database files")
	ref := fs.String("ref", "HEAD", "Git revision or range to inspect (e.g. HEAD or ORIG_HEAD..HEAD)")
	session := fs.String("session", "default", "Session or repository name for taint tracking")
	provenanceStr := fs.String("provenance", string(brain.ProvenanceSharedDoc), "Provenance taint tier for diff verification")
	fromStdin := fs.Bool("stdin", false, "Read unified git diff content from standard input")
	dryRun := fs.Bool("dry-run", false, "Preview hook mutation without modifying git hooks or vault")
	jsonOut := fs.Bool("json", false, "Emit structured JSON verdict")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args[1:], helpText); code >= 0 {
		return code
	}

	effectiveProject := strings.TrimSpace(*projectFlag)
	if effectiveProject == "" {
		effectiveProject = strings.TrimSpace(os.Getenv("COPPERMIND_PROJECT"))
	}

	switch action {
	case "install":
		if *dryRun {
			if *jsonOut {
				printJSON(map[string]any{"action": "install", "repo": *repo, "project": effectiveProject, "dry_run": true})
				return ExitOK
			}
			if !*quiet {
				fmt.Printf("✓ [dry-run] Would install Coppermind git hooks in %s (project=%q); zero files modified.\n", *repo, effectiveProject)
			}
			return ExitOK
		}
		hookPath, err := hook.InstallGitHookWithOptions(*repo, hook.HookInstallOptions{Project: effectiveProject})
		if err != nil {
			return exitForError(err, "", *jsonOut)
		}
		if *jsonOut {
			printJSON(map[string]any{"action": "install", "repo": *repo, "project": effectiveProject, "hook_path": hookPath})
			return ExitOK
		}
		if !*quiet {
			if effectiveProject != "" {
				fmt.Printf("✓ Successfully installed automated episodic git capture & diff integrity hooks (vault=%s)!\n• Hook Path: %s\n", effectiveProject, hookPath)
			} else {
				fmt.Printf("✓ Successfully installed automated episodic git capture & diff integrity hooks!\n• Hook Path: %s\n", hookPath)
			}
		}
	case "uninstall", "remove":
		if *dryRun {
			if *jsonOut {
				printJSON(map[string]any{"action": "uninstall", "repo": *repo, "dry_run": true})
				return ExitOK
			}
			if !*quiet {
				fmt.Printf("✓ [dry-run] Would uninstall Coppermind git hooks from %s; zero files modified.\n", *repo)
			}
			return ExitOK
		}
		if err := hook.UninstallGitHook(*repo); err != nil {
			return exitForError(err, "", *jsonOut)
		}
		if *jsonOut {
			printJSON(map[string]any{"action": "uninstall", "repo": *repo})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ Successfully uninstalled git commit & merge integrity hooks from %s\n", *repo)
		}
	case "status":
		installed, err := hook.StatusGitHook(*repo)
		if err != nil {
			return exitForError(err, "", *jsonOut)
		}
		if *jsonOut {
			printJSON(map[string]any{"repo": *repo, "installed": installed})
			return ExitOK
		}
		if installed {
			fmt.Printf("✓ Coppermind episodic git hook is ACTIVE in %s\n", *repo)
		} else {
			fmt.Printf("• Coppermind episodic git hook is NOT installed in %s\n", *repo)
		}
	case "ingest-commit":
		if *dryRun {
			if *jsonOut {
				printJSON(map[string]any{"action": "ingest-commit", "repo": *repo, "project": effectiveProject, "dry_run": true})
				return ExitOK
			}
			if !*quiet {
				fmt.Printf("✓ [dry-run] Would ingest HEAD commit metadata/diff from %s into vault %q; zero rows modified.\n", *repo, effectiveProject)
			}
			return ExitOK
		}
		return runHookIngestCommit(*repo, *dataDir, effectiveProject, *jsonOut)
	case "verify-diff":
		prov, provErr := brain.ParseProvenanceTier(*provenanceStr)
		if provErr != nil {
			return exitError(ExitUsage, "INVALID_PROVENANCE", provErr.Error(), "", *jsonOut)
		}

		var diffText string
		signed := false
		if *fromStdin {
			limit := maxVerifyDiffBytes
			data, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
			if err != nil {
				return exitForError(err, "", *jsonOut)
			}
			if int64(len(data)) > limit {
				return exitError(ExitPolicyBlocked, "DIFF_TOO_LARGE", fmt.Sprintf("stdin diff exceeded %d byte safety ceiling (fail-closed)", limit), "Inspect a smaller commit range or split the diff.", *jsonOut)
			}
			diffText = string(data)
		} else {
			spec, err := resolveVerifyDiffSpec(context.Background(), *repo, *ref)
			if err != nil {
				return exitForError(fmt.Errorf("failed to resolve git ref %q in %s: %w", *ref, *repo, err), "", *jsonOut)
			}
			out, err := readVerifyDiffFromGit(context.Background(), spec.absRepo, spec.resolvedRef)
			if err != nil {
				return exitForError(fmt.Errorf("failed to read git diff for %q in %s: %w", *ref, *repo, err), "", *jsonOut)
			}
			diffText = out
			if prov == brain.ProvenanceLocalWorkspace {
				signed = verifyResolvedDiffAllSigned(context.Background(), spec)
			}
		}

		repoName := filepath.Base(*repo)
		validator := brain.NewMemoryValidator()
		verdict, err := validator.VerifyGitDiff(context.Background(), *session, diffText, "", signed, repoName, *ref)
		if err != nil {
			if *jsonOut {
				printJSON(map[string]any{
					"status":     "rejected",
					"error":      err.Error(),
					"provenance": prov,
					"ref":        *ref,
				})
				return ExitPolicyBlocked
			}
			return exitError(ExitPolicyBlocked, "DIFF_REJECTED", fmt.Sprintf("Episodic Memory Integrity Hook REJECTED diff (%s): %v", *ref, err), "", false)
		}

		if *jsonOut {
			printJSON(verdict)
		} else {
			fmt.Printf("✓ Diff verified by in-process pkg/memguard engine (decision=%s taint=%s score=%.2f quarantined=%t digest=%s)\n",
				verdict.GuardDecision, verdict.EffectiveTaint, verdict.TaintScore, verdict.Quarantined, verdict.IntegrityDigest[:12])
		}
	case "check":
		repoRoot := *repo
		mgr, activeProj, err := initManager(*dataDir, effectiveProject)
		if err != nil {
			return exitForError(err, "", *jsonOut)
		}
		defer mgr.Close()

		repoName := filepath.Base(repoRoot)
		obs, err := mgr.ListObservations(context.Background(), repoName, "", "open", "high", 10)
		if err != nil || len(obs) == 0 {
			obs, _ = mgr.ListObservations(context.Background(), "", "", "open", "high", 10)
		}

		if *jsonOut {
			printJSON(map[string]any{"project": activeProj, "count": len(obs), "observations": obs})
			return ExitOK
		}
		if len(obs) == 0 {
			fmt.Printf("✓ No unresolved high or critical observations in vault %q.\n", activeProj)
		} else {
			fmt.Printf("⚠️  Found %d unresolved high/critical observations in vault %q:\n", len(obs), activeProj)
			for _, o := range obs {
				firstLine := strings.Split(o.Content, "\n")[0]
				fmt.Printf("  • [%s] %s: %s (ID: %s)\n", strings.ToUpper(o.Severity), o.SourceLens, firstLine, o.ID)
			}
		}
	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown hook action %q", action), "Run 'coppermind hook --help' for usage.", *jsonOut)
	}
	return ExitOK
}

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
		vaultDir := filepath.Join(pm.RootDataDir(), "projects", name)
		if *dryRun {
			_, statErr := os.Stat(vaultDir)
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
		defer mgr.Close()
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
			_ = db.QueryRow("PRAGMA journal_mode").Scan(&journalMode)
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
			_ = db.QueryRow("PRAGMA user_version").Scan(&schemaVer)
			_ = db.QueryRow("SELECT COUNT(*) FROM memory_nodes").Scan(&total)
			_ = db.QueryRow("SELECT COUNT(*) FROM pending_lens_tickets WHERE status = 'pending'").Scan(&vCtx.PendingInbox)
			_ = db.QueryRow("SELECT COUNT(*) FROM memory_nodes WHERE derived = 1 AND status = 'open'").Scan(&openObservations)
			_ = db.QueryRow("SELECT COUNT(*) FROM memory_nodes WHERE lifecycle_status = 'PROPOSED'").Scan(&vCtx.PendingProposals)
			_ = db.QueryRow("SELECT COUNT(*) FROM memory_nodes WHERE derived = 0 AND authority_tier = 'TIER_3_EPISODIC' AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)").Scan(&episodicAwaitingConsolidate)
			_ = db.QueryRow("SELECT COUNT(*) FROM memory_nodes WHERE expires_at IS NOT NULL AND expires_at > 0 AND expires_at < ?", time.Now().UTC().UnixNano()).Scan(&vacuumableRecords)
			var rawFailures string
			if qErr := db.QueryRow("SELECT value FROM vault_metadata WHERE key = ?", worker.FailureStatsMetadataKey).Scan(&rawFailures); qErr == nil && strings.TrimSpace(rawFailures) != "" {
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

func runRadar(args []string) int {
	const helpText = `Usage: coppermind radar <sync|detect|list|export-capsule> [flags]

Synchronize or inspect industry standards and threat intelligence feeds.

Actions:
  detect          Detect workspace software ecosystems
  list            Display radar configuration and active feed packs
  sync            Synchronize offline capsules (and live feeds with --enable)
  export-capsule  Export current radar baseline snapshot archive`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) == 0 {
		return exitError(ExitUsage, "MISSING_ACTION", "radar action is required (sync, detect, list, export-capsule)", "Run 'coppermind radar --help' for usage.", hasJSONFlag(args))
	}

	action := args[0]
	cmdArgs := args[1:]

	switch action {
	case "detect":
		fs := newFlagSet("radar detect")
		dirFlag := fs.String("dir", ".", "Directory to inspect for ecosystem manifests")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind radar detect [--dir .]"); code >= 0 {
			return code
		}

		ecos := radar.DetectWorkspaceEcosystems(*dirFlag)
		fmt.Printf("Detected active ecosystems in %q:\n", *dirFlag)
		for _, e := range ecos {
			fmt.Printf("  • %s\n", e)
		}

	case "list", "ls":
		fs := newFlagSet("radar list")
		configPath := fs.String("config", "", "Path to radar.yaml")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind radar list [--config radar.yaml]"); code >= 0 {
			return code
		}

		cfg, err := radar.LoadConfig(*configPath)
		if err != nil {
			return exitForError(err, "", false)
		}

		status := "DISABLED (default)"
		if cfg.Settings.Enabled {
			status = "ENABLED"
		}
		fmt.Printf("Radar Status: %s\n", status)
		fmt.Printf("Configured Ecosystem Packs: %s\n\n", strings.Join(cfg.EnabledPacks, ", "))
		if !cfg.Settings.Enabled {
			fmt.Println("Notice: Radar is disabled by default. Pass --enable to sync or set 'settings.enabled: true' in radar.yaml to activate.")
		} else {
			fmt.Println("Active Feeds:")
			for _, f := range cfg.ActiveFeeds() {
				fmt.Printf("  • [%s] %s (Ecosystem: %s, Adapter: %s)\n    URL: %s\n", f.ID, f.Name, f.Ecosystem, f.Adapter, f.URL)
			}
		}

	case "sync":
		fs := newFlagSet("radar sync")
		configPath := fs.String("config", "", "Path to radar.yaml")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectFlag := fs.String("project", "", "Target project vault")
		enableFlag := fs.Bool("enable", false, "Enable radar for this sync run")
		offlineFlag := fs.Bool("offline", false, "Fail closed if live network feeds are enabled")
		asJSON := fs.Bool("json", false, "Emit JSON report")
		quiet := fs.Bool("quiet", false, "Suppress non-essential output")
		fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind radar sync [--enable] [--offline] [--config radar.yaml] [--json] [-q]"); code >= 0 {
			return code
		}

		cfg, err := radar.LoadConfig(*configPath)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}

		if *enableFlag {
			cfg.Settings.Enabled = true
		}
		if cfg.Settings.Enabled && (*offlineFlag || isOfflineMode()) {
			return exitError(
				ExitPolicyBlocked,
				"OFFLINE_MODE_BLOCKED",
				"blocked 'radar sync --enable' live feed fetch in --offline mode (fail-closed network denial)",
				"Omit --enable to ingest local offline radar capsules only, or unset COPPERMIND_OFFLINE / --offline.",
				*asJSON,
			)
		}

		if !cfg.Settings.Enabled && !*quiet && !*asJSON {
			fmt.Println("Notice: Industry radar live feeds are disabled by default. Running in offline capsule-only ingestion mode.")
			fmt.Println("To enable live external feeds, pass --enable or set 'settings.enabled: true' in radar.yaml.")
		}

		mgr, activeProj, err := initManager(*dataDir, *projectFlag)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		defer mgr.Close()

		ctx := context.Background()
		if !*quiet && !*asJSON {
			if cfg.Settings.Enabled {
				fmt.Printf("Starting radar sync across %d active feeds into vault %q...\n", len(cfg.ActiveFeeds()), activeProj)
			} else {
				fmt.Printf("Starting offline capsule-only sync into vault %q...\n", activeProj)
			}
		}
		syncer := radar.NewSyncer(cfg, mgr)
		res, err := syncer.SyncPass(ctx)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}

		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "live_enabled": cfg.Settings.Enabled, "result": res})
			return ExitOK
		}
		if *quiet {
			return ExitOK
		}
		fmt.Printf("\n✓ Radar sync completed in %dms\n", res.DurationMillis)
		if len(res.CapsulesChecked) > 0 {
			fmt.Printf("  • Capsules Checked: %d (Ingested Facts: %d)\n", len(res.CapsulesChecked), res.CapsuleIngestedCount)
		}
		if cfg.Settings.Enabled {
			fmt.Printf("  • Total Feeds: %d\n", res.TotalFeeds)
			fmt.Printf("  • Raw Items Fetched: %d\n", res.TotalItems)
		} else {
			fmt.Println("  • Live Feeds: Skipped (radar disabled; offline capsule-only mode)")
		}
		fmt.Printf("  • Total Ingested Facts: %d\n", res.IngestedCount)
		if len(res.Errors) > 0 {
			fmt.Printf("  • Warnings/Errors (%d):\n", len(res.Errors))
			for _, e := range res.Errors {
				fmt.Printf("    - %s\n", e)
			}
		}

	case "export-capsule":
		fs := newFlagSet("radar export-capsule")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectFlag := fs.String("project", "", "Target project vault")
		outPath := fs.String("out", "radar-baseline.capsule", "Output capsule path")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind radar export-capsule [--out radar-baseline.capsule]"); code >= 0 {
			return code
		}

		dbPath := getDBPath(*dataDir, *projectFlag)
		manifest, err := capsule.ExportCapsule(context.Background(), dbPath, *outPath, nil)
		if err != nil {
			return exitForError(err, "", false)
		}

		fmt.Printf("✓ Successfully exported radar capsule to %s\n", *outPath)
		fmt.Printf("  • Total Records: %d\n", manifest.TotalRecords)
		fmt.Printf("  • SHA-512 Checksum: %s\n", manifest.DBChecksum)

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown radar action %q (expected sync, detect, list, export-capsule)", action), "Run 'coppermind radar --help' for usage.", hasJSONFlag(args))
	}
	return ExitOK
}

func runCapsule(args []string) int {
	const helpText = `Usage: coppermind capsule <action> [flags]

Manage signed Security Mentor / PO Requirements capsules and portable .capsule v2 memory cartridges.

Actions:
  keygen         Generate an ML-DSA-87 (CNSA 2.0) capsule signing keypair
  sign           Sign a Mentor or Requirements manifest JSON into .capsule or .json
  pack           Pack a Mentor or Requirements manifest into a .capsule archive
  pack-memories  Export selective memories into a portable mergeable .capsule v2 cartridge
  export         Export a Mentor capsule or selective .capsule v2 cartridge
  inspect        Inspect metadata, Merkle root, and signature of a .capsule v2 cartridge
  merge          Verify and merge a .capsule v2 cartridge into the active vault (--dry-run, --yes)
  import         Import a signed Mentor or Requirements capsule into the active vault
  list           List imported Mentor/Requirements capsules
  verify         Verify signature and Merkle integrity of a capsule file`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) == 0 {
		return exitError(ExitUsage, "MISSING_ACTION", "capsule action is required", "Run 'coppermind capsule --help' for usage.", hasJSONFlag(args))
	}

	action := args[0]
	cmdArgs := args[1:]

	switch action {
	case "pack-memories":
		return runCapsuleCartridgePack(cmdArgs)
	case "merge":
		return runCapsuleCartridgeMerge(cmdArgs)
	case "inspect":
		return runCapsuleCartridgeInspect(cmdArgs)
	case "keygen":
		fs := newFlagSet("capsule keygen")
		outDir := fs.String("out", "", "Output directory for mldsa87.key (0600) and mldsa87.pub")
		force := fs.Bool("force", false, "Overwrite existing regular key files (symlinks are always refused)")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule keygen --out <dir> [--force]"); code >= 0 {
			return code
		}

		if strings.TrimSpace(*outDir) == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--out <dir> is required", "Usage: coppermind capsule keygen --out <dir> [--force]", false)
		}
		kp, err := capsule.GenerateMLDSA87Keypair(*outDir, *force)
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Generated local ML-DSA-87 (FIPS 204 / CNSA 2.0) capsule signing keypair\n")
		fmt.Printf("  • Algorithm         : %s\n", kp.Algorithm)
		fmt.Printf("  • Private Key (0600): %s\n", kp.PrivateKeyPath)
		fmt.Printf("  • Public Key  (0644): %s\n", kp.PublicKeyPath)
		fmt.Printf("  • Public Key Hex    : %s\n", kp.PublicKeyHex)

	case "sign":
		fs := newFlagSet("capsule sign")
		inPath := fs.String("in", "", "Input Mentor (bonjoski-mentor-v1) or Requirements (bonjoski-requirements-v1) manifest JSON")
		keyPath := fs.String("key", "", "Path to ML-DSA-87 private key file (mldsa87.key) or 32-byte hex seed")
		outPath := fs.String("out", "", "Output path (.capsule tar.gz archive or signed .json manifest)")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule sign --in <manifest.json> --key <mldsa87.key> [--out <signed.capsule>]"); code >= 0 {
			return code
		}

		if strings.TrimSpace(*inPath) == "" || strings.TrimSpace(*keyPath) == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--in and --key are required", "Usage: coppermind capsule sign --in <manifest.json> --key <mldsa87.key>", false)
		}
		res, err := capsule.SignCapsuleFile(*inPath, *keyPath, *outPath)
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Signed %s capsule %s@%s (%d items) -> %s\n", res.SchemaVersion, res.Name, res.Version, res.ItemCount, res.OutputPath)
		fmt.Printf("  • Algorithm: %s\n", res.SignatureAlg)
		fmt.Printf("  • Format: %s\n", res.Format)
		fmt.Printf("  • Provenance: %s\n", res.Provenance)
		fmt.Printf("  • Authority Tier: %s\n", res.AuthorityTier)
		fmt.Printf("  • Merkle Root: %s\n", res.MerkleRoot)

	case "pack":
		fs := newFlagSet("capsule pack")
		inPath := fs.String("in", "", "Input Mentor or Requirements manifest JSON")
		keyPath := fs.String("key", "", "Optional ML-DSA-87 private key file (mldsa87.key) or 32-byte hex seed to sign while packing")
		outPath := fs.String("out", "", "Output .capsule tar.gz archive path")
		allowUnsigned := fs.Bool("allow-unsigned", false, "Allow packing an unsigned local draft capsule (tagged TAINT_UNVERIFIED_DRAFT)")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule pack --in <manifest.json> [--key <mldsa87.key>] [--allow-unsigned] [--out <out.capsule>]"); code >= 0 {
			return code
		}

		if strings.TrimSpace(*inPath) == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--in is required", "Usage: coppermind capsule pack --in <manifest.json> [--key <mldsa87.key>]", false)
		}
		if code := enforceSignedCapsulesPolicy(*allowUnsigned, false); code >= 0 {
			return code
		}
		res, err := capsule.PackCapsuleFile(*inPath, *keyPath, *outPath, *allowUnsigned)
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Packed %s capsule %s@%s (%d items) -> %s\n", res.SchemaVersion, res.Name, res.Version, res.ItemCount, res.OutputPath)
		fmt.Printf("  • Provenance: %s\n", res.Provenance)
		fmt.Printf("  • Authority Tier: %s\n", res.AuthorityTier)
		fmt.Printf("  • Merkle Root: %s\n", res.MerkleRoot)

	case "import":
		fs := newFlagSet("capsule import")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectName := fs.String("project", "", "Target project vault")
		allowUnsigned := fs.Bool("allow-unsigned", false, "Allow importing an unsigned local draft capsule (tagged TAINT_UNVERIFIED_DRAFT)")
		cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256 Merkle roots fail-closed")
		pubKeySpec := fs.String("pubkey", "", "Optional ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex string to require for signature verification")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule import [--allow-unsigned] [--cnsa2-strict] [--pubkey <mldsa87.pub|hex>] <capsule.mentor.json|.capsule>"); code >= 0 {
			return code
		}

		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "capsule file path is required", "Usage: coppermind capsule import [--allow-unsigned] <file>", false)
		}
		capsulePath := rest[0]
		if code := enforceSignedCapsulesPolicy(*allowUnsigned, false); code >= 0 {
			return code
		}

		var reqPub pqc.VerifyingKey
		if strings.TrimSpace(*pubKeySpec) != "" {
			loadedPub, err := capsule.LoadVerifyingPublicKey(*pubKeySpec)
			if err != nil {
				return exitError(ExitUsage, "INVALID_PUBKEY", err.Error(), "", false)
			}
			reqPub = loadedPub
		}

		mgr, activeProj, err := initManager(*dataDir, *projectName)
		if err != nil {
			return exitForError(err, "", false)
		}
		defer mgr.Close()

		accessor, ok := mgr.Store().(capsule.SQLiteAccessor)
		if !ok {
			return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "mentor capsules require local SQLite WAL storage (COPPERMIND_PROFILE=local)", "", false)
		}

		var imported *capsule.ImportedMentorCapsule
		if capsule.DetectCapsuleSchema(capsulePath) == capsule.RequirementsSchemaVersion {
			imported, err = capsule.ImportRequirementsCapsuleFileToStore(context.Background(), accessor, capsulePath, capsule.MentorImportOptions{
				RequiredPubKey: reqPub,
				AllowUnsigned:  *allowUnsigned,
				CNSA2Strict:    *cnsa2Strict,
			})
		} else {
			imported, err = capsule.ImportMentorCapsuleFileToStore(context.Background(), accessor, capsulePath, capsule.MentorImportOptions{
				RequiredPubKey: reqPub,
				AllowUnsigned:  *allowUnsigned,
				CNSA2Strict:    *cnsa2Strict,
			})
		}
		if err != nil {
			return exitForError(err, "", false)
		}

		prefix := imported.MerkleRoot
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		fmt.Printf("✓ Imported Security Mentor Capsule %s@%s into vault %q\n", imported.Name, imported.Version, activeProj)
		fmt.Printf("  • Cards: %d\n", imported.CardCount)
		fmt.Printf("  • Authority Tier: %s (advisory; cannot override TIER_0/TIER_1)\n", imported.AuthorityTier)
		fmt.Printf("  • Provenance: %s\n", imported.Provenance)
		fmt.Printf("  • Merkle Root: %s...\n", prefix)

	case "list", "ls":
		fs := newFlagSet("capsule list")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectName := fs.String("project", "", "Target project vault")
		asJSON := fs.Bool("json", false, "Emit capsules list as JSON")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule list [--project <vault>] [--json]"); code >= 0 {
			return code
		}

		mgr, activeProj, err := initManager(*dataDir, *projectName)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		defer mgr.Close()

		accessor, ok := mgr.Store().(capsule.SQLiteAccessor)
		if !ok {
			return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "mentor capsules require local SQLite WAL storage (COPPERMIND_PROFILE=local)", "", *asJSON)
		}

		caps, err := capsule.ListMentorCapsules(context.Background(), accessor)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "count": len(caps), "capsules": caps})
			return ExitOK
		}
		if len(caps) == 0 {
			fmt.Printf("No custom Security Mentor Capsules imported in vault %q (18 embedded v1.0 mentor cards + 10 PO criteria are active zero-config).\n", activeProj)
			return ExitOK
		}
		fmt.Printf("Imported Security Mentor Capsules in vault %q (%d):\n", activeProj, len(caps))
		for _, c := range caps {
			prefix := c.MerkleRoot
			if len(prefix) > 12 {
				prefix = prefix[:12]
			}
			fmt.Printf("  • %s@%s (%d cards) [%s | %s | merkle:%s]\n",
				c.Name, c.Version, c.CardCount, c.AuthorityTier, c.Provenance, prefix)
		}

	case "verify":
		fs := newFlagSet("capsule verify")
		allowUnsigned := fs.Bool("allow-unsigned", false, "Allow verifying an unsigned local draft capsule")
		cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256 Merkle roots fail-closed")
		pubKeySpec := fs.String("pubkey", "", "Optional ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex string to require for verification")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule verify [--allow-unsigned] [--cnsa2-strict] [--pubkey <mldsa87.pub|hex>] <file>"); code >= 0 {
			return code
		}

		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "capsule file path is required", "Usage: coppermind capsule verify <file>", false)
		}
		if code := enforceSignedCapsulesPolicy(*allowUnsigned, false); code >= 0 {
			return code
		}

		var reqPub pqc.VerifyingKey
		if strings.TrimSpace(*pubKeySpec) != "" {
			loadedPub, err := capsule.LoadVerifyingPublicKey(*pubKeySpec)
			if err != nil {
				return exitError(ExitUsage, "INVALID_PUBKEY", err.Error(), "", false)
			}
			reqPub = loadedPub
		}

		ver, err := capsule.VerifyCapsuleFile(rest[0], capsule.MentorImportOptions{
			RequiredPubKey: reqPub,
			AllowUnsigned:  *allowUnsigned,
			CNSA2Strict:    *cnsa2Strict,
		})
		if err != nil {
			return exitForError(err, "", false)
		}
		kindLabel := "Security Mentor Capsule"
		itemLabel := "cards"
		if ver.SchemaVersion == capsule.RequirementsSchemaVersion {
			kindLabel = "Requirements Capsule"
			itemLabel = "criteria"
		}
		fmt.Printf("✓ Verified %s %s@%s (%d %s)\n", kindLabel, ver.Name, ver.Version, ver.ItemCount, itemLabel)
		fmt.Printf("  • Provenance: %s\n", ver.Provenance)
		fmt.Printf("  • Authority Tier: %s\n", ver.AuthorityTier)
		fmt.Printf("  • Merkle Root: %s\n", ver.MerkleRoot)

	case "export":
		isCartridgeExport := false
		for _, a := range cmdArgs {
			if a == "--repo" || strings.HasPrefix(a, "--repo=") ||
				a == "--tier" || strings.HasPrefix(a, "--tier=") ||
				a == "--category" || strings.HasPrefix(a, "--category=") ||
				a == "--scope" || strings.HasPrefix(a, "--scope=") ||
				a == "--scope-mode" || strings.HasPrefix(a, "--scope-mode=") ||
				a == "--since" || strings.HasPrefix(a, "--since=") ||
				a == "--key" || strings.HasPrefix(a, "--key=") {
				isCartridgeExport = true
				break
			}
		}
		if isCartridgeExport {
			return runCapsuleCartridgePack(cmdArgs)
		}
		fs := newFlagSet("capsule export")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectName := fs.String("project", "", "Target project vault")
		name := fs.String("name", "", "Imported mentor capsule name to export from SQLite")
		fromPath := fs.String("from", "", "Optional source .mentor.json path to package/sign into .capsule")
		outPath := fs.String("out", "", "Output path (.capsule or .mentor.json)")
		signKeySpec := fs.String("sign-key", "", "Optional ML-DSA-87 private key file path or 32-byte hex seed")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule export (--name <capsule> | --from <file>) --out <out.capsule>"); code >= 0 {
			return code
		}

		if *outPath == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--out is required", "Usage: coppermind capsule export (--name <capsule> | --from <file>) --out <out.capsule>", false)
		}

		var privKey *mldsa.PrivateKey
		if strings.TrimSpace(*signKeySpec) != "" {
			loadedPriv, err := capsule.LoadMLDSA87PrivateKey(*signKeySpec)
			if err != nil {
				return exitError(ExitUsage, "INVALID_KEY", err.Error(), "", false)
			}
			privKey = loadedPriv
		}

		var (
			manifest *capsule.MentorCapsuleManifest
			err      error
		)
		if *fromPath != "" {
			manifest, err = capsule.ReadMentorCapsuleFile(*fromPath)
			if err != nil {
				return exitForError(err, "", false)
			}
		} else if *name != "" {
			mgr, _, initErr := initManager(*dataDir, *projectName)
			if initErr != nil {
				return exitForError(initErr, "", false)
			}
			defer mgr.Close()
			accessor, ok := mgr.Store().(capsule.SQLiteAccessor)
			if !ok {
				return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "mentor capsules require local SQLite WAL storage", "", false)
			}
			manifest, err = capsule.GetMentorCapsuleManifestFromStore(context.Background(), accessor, *name)
			if err != nil {
				return exitForError(err, "", false)
			}
		} else {
			return exitError(ExitUsage, "MISSING_FLAGS", "either --name or --from is required", "Run 'coppermind capsule export --help' for usage.", false)
		}

		if strings.HasSuffix(strings.ToLower(*outPath), ".json") {
			err = capsule.ExportMentorCapsuleJSON(manifest, *outPath, privKey)
		} else {
			err = capsule.ExportMentorCapsule(manifest, *outPath, privKey)
		}
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Exported verified Security Mentor Capsule %s@%s to %s\n", manifest.Name, manifest.Version, *outPath)
		fmt.Printf("  • Merkle Root: %s\n", manifest.MerkleRoot)

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown capsule action %q", action), "Run 'coppermind capsule --help' for usage.", hasJSONFlag(args))
	}
	return ExitOK
}

func runMentor(args []string) int {
	const helpText = `Usage: coppermind mentor distill [--scope <scope>] [--scope-mode ancestors|exact|subtree|lineage|all] [--min-occurrences 2] [--max-cards 50] [--capsule-name local-distilled-v1] [--dry-run] [--project <vault>] [--json] [-q]

Distill recurring resolved CRITICAL/HIGH observations (>=2 distinct occurrences) into draft TIER_2_MENTOR_CAPSULE guardrail cards tagged derived=true and local-distilled-v1.`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}

	action := "distill"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	if action != "distill" {
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("unknown mentor action %q", action), "Run 'coppermind mentor distill --help' for usage.", hasJSONFlag(args))
	}

	fs := newFlagSet("mentor distill")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Target project vault")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope filter")
	scopeMode := fs.String("scope-mode", "", "Scope matching mode when --scope is set (ancestors|exact|subtree|lineage|all)")
	minOcc := fs.Int("min-occurrences", lenses.MinDistillClusterOccurrences, "Minimum distinct resolved occurrences per cluster (floor: 2)")
	maxCards := fs.Int("max-cards", lenses.DefaultMaxDistilledCards, "Maximum guardrail cards to emit (max: 100)")
	capsuleName := fs.String("capsule-name", lenses.DistilledMentorCapsuleName, "Local distilled capsule name (must match local-distilled-<slug>)")
	dryRun := fs.Bool("dry-run", false, "Preview distilled guardrail cards without persisting")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON report")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, rest, helpText); code >= 0 {
		return code
	}

	if getProfile() == "cluster" {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "coppermind mentor distill requires local SQLite WAL profile", "Set --profile local (or unset COPPERMIND_PROFILE=cluster).", *asJSON)
	}

	var scMode scope.Mode
	if strings.TrimSpace(*scopeMode) != "" {
		parsed, err := scope.ParseMode(*scopeMode)
		if err != nil {
			return exitError(ExitUsage, "INVALID_SCOPE_MODE", err.Error(), "Valid --scope-mode values: ancestors, exact, subtree, lineage, all.", *asJSON)
		}
		scMode = parsed
	}

	mgr, vaultName, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	rep, err := lenses.DistillMentors(context.Background(), mgr, lenses.DistillMentorsOptions{
		Project:        vaultName,
		CapsuleName:    *capsuleName,
		Scope:          *scopeFlag,
		ScopeMode:      scMode,
		MinOccurrences: *minOcc,
		MaxCards:       *maxCards,
		DryRun:         *dryRun,
	})
	if err != nil {
		switch {
		case errors.Is(err, lenses.ErrDistillMinOccurrences), errors.Is(err, lenses.ErrDistillInvalidCapsuleName):
			return exitError(ExitUsage, "INVALID_MENTOR_DISTILL_ARGS", err.Error(), "Use --min-occurrences >= 2 and --capsule-name local-distilled-<slug>.", *asJSON)
		case errors.Is(err, capsule.ErrMentorTierEscalation), errors.Is(err, capsule.ErrMentorFirewallBlocked), errors.Is(err, capsule.ErrMentorSecretDetected), errors.Is(err, capsule.ErrMentorValidation):
			return exitError(ExitPolicyBlocked, "MENTOR_DISTILL_DENIED", err.Error(), "Inspect offending observations or run with --dry-run.", *asJSON)
		default:
			return exitForError(err, "", *asJSON)
		}
	}

	if *asJSON {
		printJSON(rep)
		return ExitOK
	}
	if *quiet {
		return ExitOK
	}
	modeTag := "persisted"
	if rep.DryRun {
		modeTag = "dry-run"
	} else if !rep.Persisted {
		modeTag = "no-clusters"
	}
	fmt.Printf("Coppermind Mentor Distill (%s | vault=%s | capsule=%s)\n", modeTag, rep.Project, rep.CapsuleName)
	fmt.Printf("  Authority Tier : %s (derived=%t, provenance=%s)\n", rep.AuthorityTier, rep.Derived, rep.Provenance)
	fmt.Printf("  Observations   : scanned=%d eligible=%d skipped_injection=%d skipped_secret=%d skipped_dup=%d\n",
		rep.ScannedCount, rep.EligibleCount, rep.SkippedInjectionCount, rep.SkippedSecretCount, rep.SkippedDuplicateCount)
	fmt.Printf("  Clusters       : matched=%d distilled=%d\n", rep.ClusterCount, rep.DistilledCount)
	if rep.MerkleRoot != "" {
		fmt.Printf("  Merkle Root    : %s\n", rep.MerkleRoot)
	}
	for _, c := range rep.Cards {
		scLabel := c.ScopeOrOrg
		if scLabel == "" {
			scLabel = "global"
		}
		fmt.Printf("  - [%s] %s (scope=%s, occ=%dx, ~%d tok)\n", c.CardID, c.Title, scLabel, c.Occurrences, c.EstTokens)
		fmt.Printf("      Default: %s\n", c.SecureDefault)
	}
	return ExitOK
}

func runDistill(args []string) int {
	fs := newFlagSet("distill")
	fromFile := fs.String("from-file", "", "Path to sanitized lesson-to-capsule.md file (or '-' to read from stdin; bounded 256KB)")
	id := fs.String("id", "", "Kebab-case MentorCard ID slug (e.g. ai-tool-07-negative-refund)")
	domain := fs.String("domain", "", "Domain (deterministic-web | ai-app-rag | mcp-tools | secrets)")
	title := fs.String("title", "", "Plain-English title (<= 120 chars)")
	pattern := fs.String("pattern", "", "What broke (1 generic sentence, zero proprietary info)")
	analogy := fs.String("analogy", "", "Deterministic engineering analogy (<= 160 chars)")
	fix := fs.String("fix", "", "Actionable secure default / 1-line fix-forward pattern (<= 180 chars)")
	why := fs.String("why", "", "Concise 1-sentence reason / impact (<= 200 chars)")
	triggersCSV := fs.String("triggers", "", "Comma-separated keywords/triggers (e.g. refund,mcp,tool)")
	reqTriggersCSV := fs.String("req-triggers", "", "Optional 5-Q trigger flags (auth_data_money,ai_rag_context,ai_state_mutation,supply_chain_mcp,secrets_pii)")
	given := fs.String("given", "", "Optional explicit Given clause for AbuseCaseCriterion")
	when := fs.String("when", "", "Optional explicit When clause for AbuseCaseCriterion")
	then := fs.String("then", "", "Optional explicit Then clause for AbuseCaseCriterion")
	verifyCmd := fs.String("verify-cmd", "", "Allowlisted local bonjoski verify_cmd (e.g. aegisbox test --ai-safety)")
	kataRef := fs.String("kata-ref", "", "Optional local aegisbox kata reference")
	cwe := fs.String("cwe", "", "Optional CWE or OWASP identifier (e.g. OWASP-LLM01)")
	probeCategory := fs.String("probe-category", "", "Optional aegisbox probe category")
	probePayload := fs.String("probe-payload", "", "Optional minimal sanitized reproducer payload")
	expectedSignal := fs.String("expected-signal", "", "Optional expected signal for aegisbox custom probe")
	noProbe := fs.Bool("no-probe", false, "Omit the optional aegisbox custom probe stub")
	outDir := fs.String("out-dir", "", "Optional output directory to write mentor-card, abuse-case, and aegisbox-probe JSON files")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind distill [--from-file <lesson.md | -> | -] [--title ...] [--fix ...] [--out-dir <dir>]\n\nDistill a sanitized post-mortem lesson into MentorCard, AbuseCaseCriterion, and Aegisbox probe JSON. Pass '-' or '--from-file -' to read markdown from stdin."); code >= 0 {
		return code
	}

	in := capsule.DistillInput{IncludeProbe: !*noProbe}
	readStdin := strings.TrimSpace(*fromFile) == "-" || (fs.NArg() == 1 && fs.Arg(0) == "-")
	if readStdin {
		parsed, err := capsule.ParseLessonMarkdown(os.Stdin)
		if err != nil {
			return exitForError(err, "", false)
		}
		in = parsed
		in.IncludeProbe = !*noProbe
	} else if strings.TrimSpace(*fromFile) != "" {
		parsed, err := capsule.ParseLessonMarkdownFile(*fromFile)
		if err != nil {
			return exitForError(err, "", false)
		}
		in = parsed
		in.IncludeProbe = !*noProbe
	}

	if strings.TrimSpace(*id) != "" {
		in.ID = *id
	}
	if strings.TrimSpace(*domain) != "" {
		in.Domain = *domain
	}
	if strings.TrimSpace(*title) != "" {
		in.Title = *title
	}
	if strings.TrimSpace(*pattern) != "" {
		in.Pattern = *pattern
	}
	if strings.TrimSpace(*analogy) != "" {
		in.Analogy = *analogy
	}
	if strings.TrimSpace(*fix) != "" {
		in.Fix = *fix
	}
	if strings.TrimSpace(*why) != "" {
		in.Why = *why
	}
	if strings.TrimSpace(*triggersCSV) != "" {
		var trigs []string
		for _, part := range strings.Split(*triggersCSV, ",") {
			if t := strings.TrimSpace(part); t != "" {
				trigs = append(trigs, t)
			}
		}
		in.Triggers = trigs
	}
	if strings.TrimSpace(*reqTriggersCSV) != "" {
		parsedFlags, err := capsule.ParseTriggerFlags(*reqTriggersCSV)
		if err != nil {
			return exitForError(err, "", false)
		}
		in.ReqTriggers = parsedFlags
	}
	if strings.TrimSpace(*given) != "" {
		in.Given = *given
	}
	if strings.TrimSpace(*when) != "" {
		in.When = *when
	}
	if strings.TrimSpace(*then) != "" {
		in.Then = *then
	}
	if strings.TrimSpace(*verifyCmd) != "" {
		in.VerifyCmd = *verifyCmd
	}
	if strings.TrimSpace(*kataRef) != "" {
		in.KataRef = *kataRef
	}
	if strings.TrimSpace(*cwe) != "" {
		in.CWEOrOWASP = *cwe
	}
	if strings.TrimSpace(*probeCategory) != "" {
		in.ProbeCategory = *probeCategory
	}
	if strings.TrimSpace(*probePayload) != "" {
		in.ProbePayload = *probePayload
	}
	if strings.TrimSpace(*expectedSignal) != "" {
		in.ExpectedSignal = *expectedSignal
	}

	res, err := capsule.DistillLesson(in)
	if err != nil {
		return exitForError(err, "", false)
	}

	if strings.TrimSpace(*outDir) != "" {
		written, err := capsule.WriteDistillArtifacts(*outDir, res)
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Distilled sanitized lesson %q into flywheel artifacts:\n", res.MentorCard.ID)
		fmt.Printf("  • MentorCard         : %s\n", written.MentorCardPath)
		fmt.Printf("  • AbuseCaseCriterion : %s\n", written.AbuseCasePath)
		if written.ProbeStubPath != "" {
			fmt.Printf("  • Aegisbox Probe Stub: %s\n", written.ProbeStubPath)
		}
		return ExitOK
	}

	printJSON(res)
	return ExitOK
}

func runRequirements(args []string) int {
	fs := newFlagSet("requirements")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectName := fs.String("project", "", "Target project vault")
	story := fs.String("story", "", "User story or feature description text (ephemeral; never persisted)")
	storyFile := fs.String("story-file", "", "Path to local PRD or story file (strict 256KB cap; ephemeral; never persisted)")
	triggersCSV := fs.String("triggers", "", "Optional comma-separated 5-Q triggers (auth_data_money,ai_rag_context,ai_state_mutation,supply_chain_mcp,secrets_pii)")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")
	includeWhy := fs.Bool("why", false, "Include 1-sentence plain-English business impact and optional kata reference")
	limit := fs.Int("limit", capsule.MaxRequirementsCriteria, "Maximum criteria to return (hard ceiling: 3)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind requirements [--story \"...\"] [--story-file ./prd.md] [--triggers ai_rag_context] [--json] [--why]\n\nGenerate <=3 sprint-ready Given/When/Then abuse-case acceptance criteria (strictly ephemeral)."); code >= 0 {
		return code
	}

	storyText := strings.TrimSpace(*story)
	if *storyFile != "" {
		fileContent, err := capsule.ReadStoryFileBounded(*storyFile)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if storyText != "" {
			storyText = storyText + "\n" + fileContent
		} else {
			storyText = fileContent
		}
	}
	if storyText == "" && len(fs.Args()) > 0 {
		storyText = strings.Join(fs.Args(), " ")
	}

	triggers, err := capsule.ParseTriggerFlags(*triggersCSV)
	if err != nil {
		return exitError(ExitUsage, "INVALID_TRIGGERS", err.Error(), "", *asJSON)
	}

	if strings.TrimSpace(storyText) == "" && len(triggers) == 0 {
		return exitError(ExitUsage, "MISSING_INPUT", "provide --story, --story-file, or --triggers", "Run 'coppermind requirements --help' for usage.", *asJSON)
	}

	var store brain.MemoryStore
	if getProfile() != "cluster" {
		dbPath := getDBPath(*dataDir, *projectName)
		if info, statErr := os.Stat(dbPath); statErr == nil && !info.IsDir() {
			if st, openErr := sqlite.NewSQLiteStore(dbPath); openErr == nil {
				store = st
				defer st.Close()
			}
		}
	}

	reqLens := lenses.NewSQLiteRequirementsLens(store, embedding.NewLocalHashEmbedder(128))
	criteria, err := reqLens.SuggestCriteriaContext(context.Background(), storyText, triggers, *limit)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		out, err := lenses.FormatRequirementsJSON(criteria, *includeWhy)
		if err != nil {
			return exitForError(err, "", true)
		}
		fmt.Println(out)
		return ExitOK
	}

	fmt.Println(lenses.FormatRequirementsMarkdown(criteria, *includeWhy))
	return ExitOK
}
