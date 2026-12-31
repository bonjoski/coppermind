package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/hook"
	"github.com/bonjoski/coppermind/pkg/lenses"
)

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
		defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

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
