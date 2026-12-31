package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func runCapsuleCartridgePack(args []string) int {
	fs := newFlagSet("capsule pack-memories")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	outPath := fs.String("out", "knowledge.capsule", "Output cartridge path")
	name := fs.String("name", "", "Cartridge name")
	repo := fs.String("repo", "", "Filter by git_repo metadata")
	category := fs.String("category", "", "Filter by category")
	tier := fs.String("tier", "", "Filter by authority_tier")
	scopeFlag := fs.String("scope", "", "Filter by hierarchical scope (e.g. platform/payments)")
	scopeMode := fs.String("scope-mode", "subtree", "Scope matching mode for export (subtree|ancestors|exact|lineage|all)")
	since := fs.String("since", "", "Filter created since (e.g. 30d or YYYY-MM-DD)")
	keySpec := fs.String("key", "", "Optional ML-DSA-87 private key file (mldsa87.key) or 32-byte hex seed for signing")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind capsule pack-memories [--out knowledge.capsule] [--scope <scope>] [--scope-mode subtree] [--key <mldsa87.key>]\n\nExport selective portable .capsule v2 memory cartridge."); code >= 0 {
		return code
	}

	mgr, _, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", false)
	}
	defer func() { _ = mgr.Close() }()

	capStore, ok := mgr.Store().(storage.CartridgeStore)
	if !ok {
		return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "active storage backend does not support cartridge export", "", false)
	}

	var parsedMode scope.Mode
	if strings.TrimSpace(*scopeFlag) != "" {
		m, mErr := scope.ParseMode(*scopeMode)
		if mErr != nil {
			return exitError(ExitUsage, "INVALID_SCOPE_MODE", mErr.Error(), "Valid modes: subtree, ancestors, exact, lineage, all.", false)
		}
		parsedMode = m
	}

	opts := capsule.CartridgeExportOptions{
		Name:      *name,
		Repo:      *repo,
		Category:  *category,
		Tier:      *tier,
		Scope:     *scopeFlag,
		ScopeMode: parsedMode,
	}
	if strings.TrimSpace(*since) != "" {
		t, pErr := brain.ResolveTemporalBound(*since, "", time.Now().UTC())
		if pErr != nil {
			return exitError(ExitUsage, "INVALID_TEMPORAL_BOUND", pErr.Error(), "", false)
		}
		opts.Since = &t
	}
	if strings.TrimSpace(*keySpec) != "" {
		priv, kErr := capsule.LoadMLDSA87PrivateKey(*keySpec)
		if kErr != nil {
			return exitForError(kErr, "", false)
		}
		opts.PrivateKey = priv
	}

	manifest, err := capsule.ExportCartridge(context.Background(), capStore, *outPath, opts)
	if err != nil {
		return exitForError(err, "", false)
	}
	fmt.Printf("✓ Exported mergeable cartridge %q to %s\n  • Records: %d | Edges: %d | Signed: %t\n  • Merkle:  %s\n",
		manifest.Name, *outPath, manifest.RecordCount, manifest.EdgeCount, manifest.Signature != "", manifest.MerkleRoot)
	return ExitOK
}

func runCapsuleCartridgeMerge(args []string) int {
	fs := newFlagSet("capsule merge")
	dataDir := fs.String("data-dir", "", "Data directory")
	project := fs.String("project", "", "Project vault")
	pubKeySpec := fs.String("pubkey", "", "ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex")
	allowUnsigned := fs.Bool("allow-unsigned", false, "Allow merging an unsigned local cartridge (capped at TIER_2_MENTOR_CAPSULE / PROPOSED)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256 Merkle roots fail-closed")
	scopePrefix := fs.String("scope-prefix", "", "Optional hierarchical scope prefix to mount imported records beneath")
	dryRun := fs.Bool("dry-run", false, "Verify and preview merge without writing to the vault")
	yes := fs.Bool("yes", false, "Confirm non-interactive merge")
	fs.BoolVar(yes, "y", false, "Confirm non-interactive merge (alias)")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind capsule merge [--pubkey <key>] [--cnsa2-strict] [--allow-unsigned] [--dry-run] [--yes] [--json] <file.capsule>\n\nVerify and merge a portable .capsule v2 cartridge into the active vault."); code >= 0 {
		return code
	}

	if fs.NArg() == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "cartridge file path is required", "Run 'coppermind capsule merge --help' for usage.", *asJSON)
	}
	inPath := fs.Arg(0)
	if code := enforceSignedCapsulesPolicy(*allowUnsigned, *asJSON); code >= 0 {
		return code
	}

	var pub pqc.VerifyingKey
	if strings.TrimSpace(*pubKeySpec) != "" {
		p, pErr := capsule.LoadVerifyingPublicKey(*pubKeySpec)
		if pErr != nil {
			return exitForError(pErr, "", *asJSON)
		}
		pub = p
	}

	// Pre-flight inspection enforces signature & integrity fail-closed before confirmation or DB writes.
	insp, err := capsule.InspectCartridgeWithStrict(inPath, pub, *cnsa2Strict)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if !*allowUnsigned && (!insp.Signed || !insp.SignatureValid) {
		return exitError(ExitPolicyBlocked, "UNSIGNED_CARTRIDGE", "cartridge is unsigned or failed signature verification (fail-closed)", "Pass --pubkey <mldsa87.pub> for signed cartridges or --allow-unsigned for local drafts.", *asJSON)
	}

	if *dryRun {
		if *asJSON {
			printJSON(map[string]any{
				"dry_run":       true,
				"cartridge":     insp.Manifest.Name,
				"record_count":  insp.Manifest.RecordCount,
				"edge_count":    insp.EdgeCount,
				"signed":        insp.Signed,
				"signature_ok":  insp.SignatureValid,
				"signature_alg": insp.SignatureAlg,
				"scope_prefix":  *scopePrefix,
				"merkle_valid":  insp.MerkleValid,
			})
			return ExitOK
		}
		if !*quiet {
			fmt.Printf("✓ [dry-run] Cartridge %q verified (%d records, %d edges, signed=%t, verified=%t); zero vault rows modified.\n",
				insp.Manifest.Name, insp.Manifest.RecordCount, insp.EdgeCount, insp.Signed, insp.SignatureValid)
		}
		return ExitOK
	}

	if code := requireNonTTYConfirm("capsule merge", *yes, *dryRun, *asJSON); code >= 0 {
		return code
	}

	mgr, activeProj, err := initManager(*dataDir, *project)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	defer func() { _ = mgr.Close() }()

	res, err := capsule.MergeCartridge(context.Background(), mgr, inPath, capsule.CartridgeMergeOptions{
		RequiredPubKey: pub,
		AllowUnsigned:  *allowUnsigned,
		CNSA2Strict:    *cnsa2Strict,
		ScopePrefix:    *scopePrefix,
	})
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if *asJSON {
		printJSON(res)
		return ExitOK
	}
	if !*quiet {
		fmt.Printf("✓ Merged cartridge %q into vault %q (signed=%t)\n  • Imported: %d | Deduplicated: %d | Quarantined: %d | Edges: %d\n",
			res.Manifest.Name, activeProj, res.SignedVerified, res.ImportedCount, res.DeduplicatedSkip, res.QuarantinedSkip, res.EdgesRestored)
	}
	return ExitOK
}

func runCapsuleCartridgeInspect(args []string) int {
	fs := newFlagSet("capsule inspect")
	pubKeySpec := fs.String("pubkey", "", "Optional ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex to verify signature against")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256 Merkle roots fail-closed")
	asJSON := fs.Bool("json", false, "Emit inspection report as JSON")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind capsule inspect [--pubkey <mldsa87.pub|hex>] [--cnsa2-strict] [--json] <file.capsule>\n\nInspect metadata, Merkle root, and signature of a .capsule v2 cartridge."); code >= 0 {
		return code
	}

	if fs.NArg() == 0 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "cartridge file path is required", "Run 'coppermind capsule inspect --help' for usage.", *asJSON)
	}
	inPath := fs.Arg(0)

	var pub pqc.VerifyingKey
	if strings.TrimSpace(*pubKeySpec) != "" {
		p, pErr := capsule.LoadVerifyingPublicKey(*pubKeySpec)
		if pErr != nil {
			return exitForError(pErr, "", *asJSON)
		}
		pub = p
	}

	res, err := capsule.InspectCartridgeWithStrict(inPath, pub, *cnsa2Strict)
	if err != nil {
		return exitForError(err, "", *asJSON)
	}
	if *asJSON {
		printJSON(res)
		return ExitOK
	}
	fmt.Printf("✓ Cartridge %q (%s)\n", res.Manifest.Name, res.Manifest.SchemaVersion)
	fmt.Printf("  • Records:   %d | Edges: %d\n", res.Manifest.RecordCount, res.EdgeCount)
	fmt.Printf("  • Merkle:    %s (valid=%t)\n", res.Manifest.MerkleRoot, res.MerkleValid)
	fmt.Printf("  • Signature: signed=%t verified=%t\n", res.Signed, res.SignatureValid)
	if res.Manifest.FilterRepo != "" || res.Manifest.FilterTier != "" || res.Manifest.FilterCat != "" || res.Manifest.FilterScope != "" {
		fmt.Printf("  • Filters:   repo=%q tier=%q category=%q scope=%q mode=%q\n",
			res.Manifest.FilterRepo, res.Manifest.FilterTier, res.Manifest.FilterCat, res.Manifest.FilterScope, res.Manifest.FilterScopeMode)
	}
	if len(res.SampleRecords) > 0 {
		fmt.Printf("  • Sample Previews (%d):\n", len(res.SampleRecords))
		for i, rec := range res.SampleRecords {
			snippet := strings.Join(strings.Fields(rec.Content), " ")
			if len(snippet) > 100 {
				snippet = snippet[:97] + "..."
			}
			fmt.Printf("    %d. [%s | %s] %s\n", i+1, rec.AuthorityTier, rec.Category, snippet)
		}
	}
	return ExitOK
}
