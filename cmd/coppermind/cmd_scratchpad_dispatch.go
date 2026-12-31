package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/worker"
)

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
	defer func() { _ = mgr.Close() }()

	broker, err := initBroker()
	if err != nil {
		return exitForError(err, "", false)
	}
	defer func() { _ = broker.Close() }()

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

		if sErr := cw.Start(ctx); sErr != nil {
			return exitForError(sErr, "", false)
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
