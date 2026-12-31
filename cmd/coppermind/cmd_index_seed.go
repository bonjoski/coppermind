package main

import (
	"context"
	"crypto/mldsa"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/indexer"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/seeder"
)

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
	defer func() { _ = mgr.Close() }()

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
	defer func() { _ = mgr.Close() }()

	if !*quiet && !*asJSON {
		fmt.Printf("🔍 Indexing codebase at %q into vault %q (category: %q)...\n", *targetDir, activeProj, *category)
	}

	meter := indexer.NewProgressMeter(indexer.MeterOptions{
		Writer:     os.Stdout,
		DisableTTY: *noProgress || *asJSON,
		Quiet:      *quiet || *asJSON,
	})
	defer func() { _ = meter.Close() }()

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
