package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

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
	defer func() { _ = mgr.Close() }()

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
				defer func() { _ = st.Close() }()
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
