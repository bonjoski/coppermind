package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func runCoverage(args []string) int {
	if len(args) == 0 || isActionHelp(args) {
		printCoverageHelp()
		return ExitOK
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	subArgs := args[1:]
	switch sub {
	case "ingest":
		return runCoverageIngest(subArgs)
	case "diff":
		return runCoverageDiff(subArgs)
	default:
		return exitError(
			ExitUsage,
			"UNKNOWN_ACTION",
			fmt.Sprintf("unknown coverage action: %q", args[0]),
			"Supported actions: ingest, diff. Run 'coppermind coverage --help' for usage.",
			hasJSONFlag(args),
		)
	}
}

func printCoverageHelp() {
	fmt.Println("Usage: coppermind coverage <ingest|diff> [flags]")
	fmt.Println("\nActions:")
	fmt.Println("  ingest   Ingest a local Go coverprofile or LCOV file (<=16 MiB, O_NOFOLLOW) and compute baseline + diff-line deltas")
	fmt.Println("  diff     Inspect latest coverage delta vs. baseline/prev and diff-line coverage for the active scope")
	fmt.Println("\nExamples:")
	fmt.Println("  coppermind coverage ingest --profile cover.out --base-ref HEAD~1 --baseline --json")
	fmt.Println("  coppermind coverage diff --base-ref main --json")
}

func runCoverageIngest(args []string) int {
	fs := newFlagSet("coverage ingest")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	profileFlag := fs.String("profile", "", "Path to local Go coverprofile or LCOV file (confined via os.OpenRoot + O_NOFOLLOW, 16 MiB cap)")
	formatFlag := fs.String("format", "auto", "Coverage profile format: auto, go, or lcov")
	baseRefFlag := fs.String("base-ref", "", "Git base ref for diff-line coverage (defaults to HEAD when inside git)")
	baselineFlag := fs.Bool("baseline", false, "Mark snapshot as immutable adoption baseline for (scope, repo_root_sha256)")
	resetBaseline := fs.Bool("reset-baseline", false, "Allow replacing an existing immutable baseline (requires --baseline --confirm)")
	confirmReset := fs.Bool("confirm", false, "Confirm replacing an existing immutable baseline")
	repoFlag := fs.String("repo", "", "Repository root directory (defaults to git root or cwd)")
	commitFlag := fs.String("commit", "", "Optional commit SHA override (defaults to git HEAD)")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope override")
	asJSON := fs.Bool("json", false, "Emit ingestion report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind coverage ingest --profile <path> [--format auto|go|lcov] [--base-ref <ref>] [--baseline] [--reset-baseline --confirm] [--repo <dir>] [--scope <scope>] [--json] [-q]\n\nIngest a local Go coverprofile or LCOV report into SQLite WAL coverage_snapshots."); code >= 0 {
		return code
	}

	profilePath := strings.TrimSpace(*profileFlag)
	if fs.NArg() > 1 {
		return exitError(ExitUsage, "TOO_MANY_ARGUMENTS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "Run 'coppermind coverage ingest --help' for usage.", *asJSON)
	}
	if fs.NArg() == 1 {
		if profilePath != "" {
			return exitError(ExitUsage, "CONFLICTING_ARGUMENTS", "cannot combine positional profile path with --profile", "Pass either --profile <path> or a positional path.", *asJSON)
		}
		profilePath = strings.TrimSpace(fs.Arg(0))
	}
	if profilePath == "" {
		return exitError(ExitUsage, "MISSING_PROFILE", "--profile <path> is required", "Run 'coppermind coverage ingest --help' for usage.", *asJSON)
	}
	if *resetBaseline && !*baselineFlag {
		return exitError(ExitUsage, "INVALID_FLAGS", "--reset-baseline requires --baseline", "Pass --baseline --reset-baseline --confirm to replace an existing baseline.", *asJSON)
	}
	if *resetBaseline && !*confirmReset {
		return exitError(ExitUsage, "CONFIRMATION_REQUIRED", "--reset-baseline requires --confirm", "Pass --confirm to explicitly replace the immutable baseline snapshot.", *asJSON)
	}

	fmtMode := coverage.CoverageFormat(strings.ToLower(strings.TrimSpace(*formatFlag)))
	switch fmtMode {
	case "", coverage.FormatAuto, coverage.FormatGo, coverage.FormatLCOV:
	default:
		return exitError(ExitUsage, "INVALID_FORMAT", fmt.Sprintf("unsupported coverage format %q", *formatFlag), "Use --format auto, go, or lcov.", *asJSON)
	}

	resolvedScope, _, scErr := coverage.ResolveScopeAndGit(context.Background(), *scopeFlag, strings.TrimSpace(*repoFlag))
	if scErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "Scopes must be slash-delimited lowercase segments.", *asJSON)
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	if pol, ok := mgr.Policy(); ok {
		if !pol.ScopeAllowed(resolvedScope) {
			return exitForError(fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, resolvedScope), "", *asJSON)
		}
	}

	covStore, ok := mgr.Store().(storage.CoverageStore)
	if !ok {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "coverage ingestion requires local SQLite WAL storage (Profile A)", "Use --profile local for local coverage ingestion.", *asJSON)
	}

	res, err := coverage.IngestFile(context.Background(), covStore, profilePath, coverage.IngestOptions{
		Scope:         resolvedScope,
		RepoRoot:      strings.TrimSpace(*repoFlag),
		CommitSHA:     strings.TrimSpace(*commitFlag),
		BaseRef:       strings.TrimSpace(*baseRefFlag),
		Format:        fmtMode,
		IsBaseline:    *baselineFlag,
		ResetBaseline: *resetBaseline,
		ConfirmReset:  *confirmReset,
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

	s := res.Snapshot
	diffStr := "n/a (0 executable diff lines)"
	if s.DiffLinePct != nil {
		diffStr = fmt.Sprintf("%.2f%% (%d/%d lines)", *s.DiffLinePct, s.DiffLinesCovered, s.DiffLinesTotal)
	}
	baseDeltaStr := "n/a"
	if s.DeltaVsBasePct != nil {
		baseDeltaStr = fmt.Sprintf("%+.2f pp", *s.DeltaVsBasePct)
	}
	prevDeltaStr := "n/a"
	if s.DeltaVsPrevPct != nil {
		prevDeltaStr = fmt.Sprintf("%+.2f pp", *s.DeltaVsPrevPct)
	}
	fmt.Printf("✓ Ingested %s coverage snapshot into vault %q (scope=%q, baseline=%t)\n", s.Format, activeProj, s.Scope, s.IsBaseline)
	fmt.Printf("  • Total: %.2f%% (%d/%d lines) | Files: %d | vs Baseline: %s | vs Prev: %s\n",
		s.TotalLinePct, s.TotalLinesHit, s.TotalLinesTotal, res.FilesRecorded, baseDeltaStr, prevDeltaStr)
	fmt.Printf("  • Diff-Line Coverage (%s): %s\n", nonEmptyOr(s.BaseRef, "none"), diffStr)
	return ExitOK
}

func runCoverageDiff(args []string) int {
	fs := newFlagSet("coverage diff")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	baseRefFlag := fs.String("base-ref", "", "Filter by git base ref (or compute live diff coverage when --profile is set)")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope override")
	scopeModeFlag := fs.String("scope-mode", "exact", "Scope matching mode (exact|ancestors|subtree|lineage|all)")
	repoFlag := fs.String("repo", "", "Repository root directory")
	profileFlag := fs.String("profile", "", "Optional local profile path for ephemeral diff-line coverage check (no write)")
	formatFlag := fs.String("format", "auto", "Optional profile format when --profile is set: auto, go, or lcov")
	limitFlag := fs.Int("limit", 10, "Maximum recent snapshots to include (1..50)")
	asJSON := fs.Bool("json", false, "Emit coverage diff summary as JSON")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind coverage diff [--base-ref <ref>] [--scope <scope>] [--scope-mode exact|ancestors|subtree|lineage|all] [--repo <dir>] [--profile <path>] [--json]\n\nInspect latest coverage delta vs. baseline/prev and diff-line coverage."); code >= 0 {
		return code
	}

	if fs.NArg() > 0 {
		return exitError(ExitUsage, "TOO_MANY_ARGUMENTS", fmt.Sprintf("unexpected positional argument %q", fs.Arg(0)), "Run 'coppermind coverage diff --help' for usage.", *asJSON)
	}
	fmtMode := coverage.CoverageFormat(strings.ToLower(strings.TrimSpace(*formatFlag)))
	switch fmtMode {
	case "", coverage.FormatAuto, coverage.FormatGo, coverage.FormatLCOV:
	default:
		return exitError(ExitUsage, "INVALID_FORMAT", fmt.Sprintf("unsupported coverage format %q", *formatFlag), "Use --format auto, go, or lcov.", *asJSON)
	}

	scMode, mErr := scope.ParseMode(*scopeModeFlag)
	if mErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE_MODE", mErr.Error(), "Use exact, ancestors, subtree, lineage, or all.", *asJSON)
	}
	resolvedScope, _, scErr := coverage.ResolveScopeAndGit(context.Background(), *scopeFlag, strings.TrimSpace(*repoFlag))
	if scErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "Scopes must be slash-delimited lowercase segments.", *asJSON)
	}

	mgr, _, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer mgr.Close()

	var allowScope func(string) bool
	if pol, ok := mgr.Policy(); ok {
		if !pol.ScopeAllowed(resolvedScope) {
			return exitForError(fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, resolvedScope), "", *asJSON)
		}
		if scMode == scope.ModeAll && !pol.ScopeAllowed("") {
			return exitForError(fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied), "", *asJSON)
		}
		allowScope = pol.ScopeAllowed
	}

	covStore, ok := mgr.Store().(storage.CoverageStore)
	if !ok {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "coverage queries require local SQLite WAL storage (Profile A)", "Use --profile local.", *asJSON)
	}

	summary, err := coverage.GetSummary(context.Background(), covStore, coverage.SummaryOptions{
		Scope:       resolvedScope,
		ScopeMode:   scMode,
		AllowScope:  allowScope,
		RepoRoot:    strings.TrimSpace(*repoFlag),
		BaseRef:     strings.TrimSpace(*baseRefFlag),
		ProfilePath: strings.TrimSpace(*profileFlag),
		Format:      fmtMode,
		Limit:       *limitFlag,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(summary)
		return ExitOK
	}
	fmt.Print(formatCoverageSummaryText(summary))
	return ExitOK
}

func formatCoverageSummaryText(s *coverage.CoverageSummary) string {
	if s == nil || s.Latest == nil {
		return fmt.Sprintf("No coverage snapshots found for scope %q (mode=%s). Run `coppermind coverage ingest --profile cover.out --baseline`.\n",
			safeSummaryScope(s), safeSummaryMode(s))
	}
	latest := s.Latest
	diffStr := "null (0 executable diff lines)"
	if latest.DiffLinePct != nil {
		diffStr = fmt.Sprintf("%.2f%% (%d/%d lines)", *latest.DiffLinePct, latest.DiffLinesCovered, latest.DiffLinesTotal)
	}
	baseDeltaStr := "n/a"
	if latest.DeltaVsBasePct != nil {
		baseDeltaStr = fmt.Sprintf("%+.2f pp", *latest.DeltaVsBasePct)
	}
	prevDeltaStr := "n/a"
	if latest.DeltaVsPrevPct != nil {
		prevDeltaStr = fmt.Sprintf("%+.2f pp", *latest.DeltaVsPrevPct)
	}
	baseMeta := "none"
	if s.HasExplicitBaseline && s.BaselineLinePct != nil {
		baseMeta = fmt.Sprintf("%.2f%% @ %s", *s.BaselineLinePct, nonEmptyOr(s.BaselineCommitSHA, "unknown"))
	}
	return fmt.Sprintf(
		"Coverage Summary (scope=%q, mode=%s, snapshots=%d):\n"+
			"  • Latest (%s): %.2f%% (%d/%d lines) | vs Baseline: %s | vs Prev: %s\n"+
			"  • Diff-Line Coverage (%s): %s\n"+
			"  • Adoption Baseline: %s\n",
		s.Scope, s.ScopeMode, s.SnapshotsCount,
		latest.Format, latest.TotalLinePct, latest.TotalLinesHit, latest.TotalLinesTotal, baseDeltaStr, prevDeltaStr,
		nonEmptyOr(latest.BaseRef, "none"), diffStr,
		baseMeta,
	)
}

func safeSummaryScope(s *coverage.CoverageSummary) string {
	if s == nil {
		return ""
	}
	return s.Scope
}

func safeSummaryMode(s *coverage.CoverageSummary) string {
	if s == nil {
		return "exact"
	}
	return s.ScopeMode
}

func nonEmptyOr(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}
