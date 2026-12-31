package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/doctor"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/maintain"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/storage/postgres"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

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
	defer func() { _ = mgr.Close() }()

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
				_ = db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM memory_nodes WHERE expires_at IS NOT NULL AND expires_at <= ?", time.Now().Unix()).Scan(&expiredCount)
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
	defer func() { _ = mgr.Close() }()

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
