package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/flightdeck"
	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scope"
)

func runIngestFlightdeck(args []string) int {
	fs := newFlagSet("ingest-tinmind")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	session := fs.String("session", "tinmind", "Target session ID")
	repo := fs.String("repo", "", "Optional git_repo metadata override")
	dryRun := fs.Bool("dry-run", false, "Validate trace path and inspect metadata without writing to the vault")
	asJSON := fs.Bool("json", false, "Emit ingestion report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind ingest-tinmind [--project <vault>] [--repo <name>] [--dry-run] [--json] [-q] <trace-id | trace.jsonl | trace.jsonl.zst>\n\nIngest Tinmind traces (64 MiB bounded zstd decompression cap, TAINT_EXTERNAL_USER provenance)."); code >= 0 {
		return code
	}

	if fs.NArg() == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "trace ID or path is required", "Run 'coppermind ingest-tinmind --help' for usage.", *asJSON)
	}
	tracePath := fs.Arg(0)

	if *dryRun {
		resolvedPath, sizeBytes, rErr := flightdeck.ResolveAndValidateTracePath(tracePath, 0)
		if rErr != nil {
			return exitForError(rErr, "", *asJSON)
		}
		vCtx, vErr := project.ResolveActiveVaultLight(*dataDir, *projectFlag, "")
		if vErr != nil {
			return exitForError(vErr, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"project":    vCtx.VaultName,
				"trace":      resolvedPath,
				"session":    *session,
				"size_bytes": sizeBytes,
				"dry_run":    true,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Would ingest Tinmind trace %q (%d bytes) into vault %q (session=%s); zero rows modified.\n",
				resolvedPath, sizeBytes, vCtx.VaultName, *session)
		}
		return ExitOK
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer func() { _ = mgr.Close() }()

	res, err := flightdeck.IngestTrace(context.Background(), mgr, tracePath, flightdeck.IngestOptions{
		SessionID: *session,
		RepoName:  *repo,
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
	fmt.Printf("✓ Ingested Tinmind trace into vault %q\n  • Events: %d | Failures: %d | Failure→Fix Pairs Linked: %d | Dead Ends: %d | Quarantined: %d\n",
		activeProj, res.EventsRead, res.FailuresFound, res.PairsLinked, len(res.DeadEndIDs), res.QuarantinedCount)
	return ExitOK
}

func runIngestDebrief(args []string) int {
	fs := newFlagSet("ingest-debrief")
	dataDir := fs.String("data-dir", "", "Data directory")
	projectFlag := fs.String("project", "", "Project vault")
	fileFlag := fs.String("file", "", "Path to tinmind debrief --json file (confined via os.OpenRoot + O_NOFOLLOW, 16 MiB cap)")
	useStdin := fs.Bool("stdin", false, "Read tinmind debrief --json from bounded stdin (16 MiB cap)")
	session := fs.String("session", "", "Optional fallback session ID override")
	repo := fs.String("repo", "", "Optional git_repo metadata override")
	scopeFlag := fs.String("scope", "", "Optional hierarchical scope override")
	dedup := fs.Bool("deduplicate", false, "Enable semantic near-duplicate deduplication")
	dryRun := fs.Bool("dry-run", false, "Validate debrief input and inspect metadata without writing to the vault")
	asJSON := fs.Bool("json", false, "Emit ingestion report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind ingest-debrief [--file <path> | --stdin] [--project <vault>] [--session <id>] [--repo <name>] [--scope <scope>] [--deduplicate] [--dry-run] [--json] [-q]\n\nIngest Tinmind debrief --json compound chain findings as TIER_3_EPISODIC memories (category: security_chain_finding, 16 MiB cap)."); code >= 0 {
		return code
	}

	targetFile := strings.TrimSpace(*fileFlag)
	stdinMode := *useStdin
	if fs.NArg() > 1 {
		return exitError(ExitUsage, "TOO_MANY_ARGUMENTS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "Run 'coppermind ingest-debrief --help' for usage.", *asJSON)
	}
	if fs.NArg() == 1 {
		arg := strings.TrimSpace(fs.Arg(0))
		if targetFile != "" || stdinMode {
			return exitError(ExitUsage, "CONFLICTING_ARGUMENTS", "cannot combine positional argument with --file or --stdin", "Run 'coppermind ingest-debrief --help' for usage.", *asJSON)
		}
		if arg == "-" {
			stdinMode = true
		} else {
			targetFile = arg
		}
	}

	if targetFile != "" && stdinMode {
		return exitError(ExitUsage, "CONFLICTING_FLAGS", "cannot combine --file and --stdin", "Pass either --file <path> or --stdin.", *asJSON)
	}
	if targetFile == "" && !stdinMode {
		return exitError(ExitUsage, "MISSING_INPUT", "either --file <path> or --stdin is required", "Run 'coppermind ingest-debrief --help' for usage.", *asJSON)
	}

	gitCtx := gitscope.Detect("")
	resolvedScope, scErr := scope.Resolve(*scopeFlag, "", gitCtx.RepoPath)
	if scErr != nil {
		return exitError(ExitUsage, "INVALID_SCOPE", scErr.Error(), "Scopes must be slash-delimited lowercase segments (e.g. 'platform/payments').", *asJSON)
	}

	if *dryRun {
		vCtx, vErr := project.ResolveActiveVaultLight(*dataDir, *projectFlag, "")
		if vErr != nil {
			return exitForError(vErr, "", *asJSON)
		}
		if stdinMode {
			raw, rErr := io.ReadAll(io.LimitReader(os.Stdin, digest.MaxDebriefBytes+1))
			if rErr != nil {
				return exitForError(rErr, "", *asJSON)
			}
			if int64(len(raw)) > digest.MaxDebriefBytes {
				return exitForError(digest.ErrDebriefTooLarge, "", *asJSON)
			}
			report, pErr := digest.ParseDebriefReport(raw)
			if pErr != nil {
				return exitForError(pErr, "", *asJSON)
			}
			if *asJSON {
				printJSON(map[string]any{
					"project":        vCtx.VaultName,
					"scope":          resolvedScope,
					"source":         "stdin",
					"schema_version": report.SchemaVersion,
					"session_id":     report.SessionID,
					"findings":       len(report.Findings),
					"size_bytes":     len(raw),
					"dry_run":        true,
				})
				return ExitOK
			}
			if !*quiet {
				fmt.Printf("✓ [dry-run] Validated debrief stream (%d bytes, findings=%d) for vault %q; zero rows modified.\n",
					len(raw), len(report.Findings), vCtx.VaultName)
			}
			return ExitOK
		}

		resolvedPath, sizeBytes, vFileErr := digest.ValidateDebriefFile(targetFile, digest.MaxDebriefBytes)
		if vFileErr != nil {
			return exitForError(vFileErr, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{
				"project":    vCtx.VaultName,
				"scope":      resolvedScope,
				"file":       resolvedPath,
				"size_bytes": sizeBytes,
				"dry_run":    true,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Would ingest Tinmind debrief %q (%d bytes) into vault %q; zero rows modified.\n",
				resolvedPath, sizeBytes, vCtx.VaultName)
		}
		return ExitOK
	}

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer func() { _ = mgr.Close() }()

	opts := digest.IngestOptions{
		SessionID:   *session,
		RepoName:    *repo,
		Scope:       resolvedScope,
		MaxBytes:    digest.MaxDebriefBytes,
		Deduplicate: *dedup,
	}

	var res *digest.IngestResult
	if stdinMode {
		res, err = digest.IngestDebriefReader(context.Background(), mgr, os.Stdin, opts)
	} else {
		res, err = digest.IngestDebriefFile(context.Background(), mgr, targetFile, opts)
	}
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
	fmt.Printf("✓ Ingested Tinmind debrief into vault %q (session=%s)\n  • Findings Read: %d | Stored (TIER_3_EPISODIC): %d | Redacted: %d | Quarantined: %d | Clean Skipped: %v\n",
		activeProj, res.SessionID, res.FindingsRead, res.StoredCount, res.RedactedCount, res.QuarantinedCount, res.SkippedClean)
	return ExitOK
}
