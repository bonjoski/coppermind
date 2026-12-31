package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/storage"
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
		defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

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
