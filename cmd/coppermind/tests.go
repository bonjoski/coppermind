package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/scope"
)

func runTests(args []string) int {
	if len(args) == 0 || isActionHelp(args) {
		printTestsHelp()
		return ExitOK
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	subArgs := args[1:]
	switch sub {
	case "gaps":
		return runTestsGaps(subArgs)
	default:
		return exitError(
			ExitUsage,
			"UNKNOWN_ACTION",
			fmt.Sprintf("unknown tests action: %q", args[0]),
			"Supported actions: gaps. Run 'coppermind tests --help' for usage.",
			hasJSONFlag(args),
		)
	}
}

func printTestsHelp() {
	fmt.Println("Usage: coppermind tests <gaps> [flags]")
	fmt.Println("\nActions:")
	fmt.Println("  gaps     Audit recurring resolved CRIT/HIGH finding classes lacking regression proofs, resilience traits, or coverage")
	fmt.Println("\nExamples:")
	fmt.Println("  coppermind tests gaps --json")
	fmt.Println("  coppermind tests gaps --scope bonjoski/coppermind --limit 20")
}

func runTestsGaps(args []string) int {
	fs := newFlagSet("tests gaps")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope override")
	scopeModeFlag := fs.String("scope-mode", "exact", "Scope matching mode (exact|ancestors|subtree|lineage|all)")
	repoFlag := fs.String("repo", "", "Repository root directory (defaults to git root or cwd)")
	limitFlag := fs.Int("limit", 20, "Maximum gap clusters to return (1..100)")
	includeCovered := fs.Bool("include-covered", false, "Include recurring clusters that currently have verified proofs and adequate coverage")
	asJSON := fs.Bool("json", false, "Emit test gap audit report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind tests gaps [--scope <scope>] [--scope-mode exact|ancestors|subtree|lineage|all] [--repo <dir>] [--limit 20] [--include-covered] [--json] [-q]\n\nAudit risk-weighted recurring-class regression test gaps across resolved CRITICAL/HIGH findings."); code >= 0 {
		return code
	}

	if fs.NArg() > 0 {
		return exitError(ExitUsage, "TOO_MANY_ARGUMENTS", fmt.Sprintf("unexpected positional argument %q", fs.Arg(0)), "Run 'coppermind tests gaps --help' for usage.", *asJSON)
	}
	if *limitFlag < 1 || *limitFlag > 100 {
		return exitError(ExitUsage, "INVALID_LIMIT", fmt.Sprintf("limit must be between 1 and 100, got %d", *limitFlag), "Pass --limit between 1 and 100.", *asJSON)
	}

	scMode, mErr := scope.ParseMode(*scopeModeFlag)
	if mErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE_MODE", mErr.Error(), "Use exact, ancestors, subtree, lineage, or all.", *asJSON)
	}

	explicitRepo := strings.TrimSpace(*repoFlag)
	explicitScope := strings.TrimSpace(*scopeFlag)
	bindRepo := explicitRepo != "" || (explicitScope == "" && scMode == scope.ModeExact)

	var (
		resolvedScope string
		repoRoot      string
		scErr         error
	)
	if bindRepo {
		var gitInfo coverage.GitRepoInfo
		resolvedScope, gitInfo, scErr = coverage.ResolveScopeAndGit(context.Background(), explicitScope, explicitRepo)
		if scErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "Scopes must be slash-delimited lowercase segments.", *asJSON)
		}
		if explicitRepo != "" {
			repoRoot = explicitRepo
		} else if gitInfo.IsGit {
			repoRoot = gitInfo.RepoRoot
		}
	} else {
		resolvedScope, scErr = scope.Normalize(explicitScope)
		if scErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "Scopes must be slash-delimited lowercase segments.", *asJSON)
		}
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

	rep, err := coverage.AuditTestGaps(context.Background(), mgr.Store(), coverage.TestGapsOptions{
		Scope:          resolvedScope,
		ScopeMode:      scMode,
		AllowScope:     allowScope,
		RepoRoot:       repoRoot,
		Limit:          *limitFlag,
		IncludeCovered: *includeCovered,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}

	if *asJSON {
		printJSON(rep)
		return ExitOK
	}
	if *quiet && rep.GapClustersCount == 0 {
		return ExitOK
	}
	fmt.Print(formatTestGapsText(rep))
	return ExitOK
}

func formatTestGapsText(rep *coverage.TestGapsReport) string {
	if rep == nil || len(rep.Gaps) == 0 {
		sc := ""
		md := "exact"
		if rep != nil {
			sc = rep.Scope
			md = rep.ScopeMode
		}
		return fmt.Sprintf("No recurring-class regression test gaps found (scope=%q, mode=%s).\n", nonEmptyOr(sc, "global"), md)
	}

	var sb strings.Builder
	covNote := "coverage=unavailable"
	if rep.CoverageAvailable && rep.RepoMedianCoveragePct != nil {
		covNote = fmt.Sprintf("median_cov=%.2f%%", *rep.RepoMedianCoveragePct)
	}
	sb.WriteString(fmt.Sprintf("Test Gap Audit (scope=%q, mode=%s, scanned=%d, gaps=%d, %s):\n",
		nonEmptyOr(rep.Scope, "global"), rep.ScopeMode, rep.ScannedObservations, len(rep.Gaps), covNote))
	for i, g := range rep.Gaps {
		covStr := "cov=n/a"
		if g.LowestCoveragePct != nil {
			covStr = fmt.Sprintf("min_cov=%.1f%%", *g.LowestCoveragePct)
		}
		sb.WriteString(fmt.Sprintf("  %d. [risk=%.2f] %s (scope=%s, occ=%dx [%dc/%dh], proofs=v:%d/w:%d/m:%d, %s)\n",
			i+1, g.RiskScore, g.PatternKey, nonEmptyOr(g.Scope, "global"), g.Occurrences,
			g.CriticalCount, g.HighCount, g.VerifiedProofCount, g.WaivedProofCount, g.MissingProofCount+g.InvalidProofCount, covStr))
		if len(g.SourceFiles) > 0 {
			sb.WriteString(fmt.Sprintf("     Files  : %s\n", strings.Join(g.SourceFiles, ", ")))
		}
		if len(g.GapReasons) > 0 {
			sb.WriteString(fmt.Sprintf("     Gaps   : %s\n", strings.Join(g.GapReasons, ", ")))
		}
		sb.WriteString(fmt.Sprintf("     Action : %s\n", g.Recommendation))
	}
	return sb.String()
}
