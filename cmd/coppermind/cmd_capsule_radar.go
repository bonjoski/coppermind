package main

import (
	"context"
	"crypto/mldsa"
	"fmt"
	"strings"

	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/radar"
)

func runRadar(args []string) int {
	const helpText = `Usage: coppermind radar <sync|detect|list|export-capsule> [flags]

Synchronize or inspect industry standards and threat intelligence feeds.

Actions:
  detect          Detect workspace software ecosystems
  list            Display radar configuration and active feed packs
  sync            Synchronize offline capsules (and live feeds with --enable)
  export-capsule  Export current radar baseline snapshot archive`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) == 0 {
		return exitError(ExitUsage, "MISSING_ACTION", "radar action is required (sync, detect, list, export-capsule)", "Run 'coppermind radar --help' for usage.", hasJSONFlag(args))
	}

	action := args[0]
	cmdArgs := args[1:]

	switch action {
	case "detect":
		fs := newFlagSet("radar detect")
		dirFlag := fs.String("dir", ".", "Directory to inspect for ecosystem manifests")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind radar detect [--dir .]"); code >= 0 {
			return code
		}

		ecos := radar.DetectWorkspaceEcosystems(*dirFlag)
		fmt.Printf("Detected active ecosystems in %q:\n", *dirFlag)
		for _, e := range ecos {
			fmt.Printf("  • %s\n", e)
		}

	case "list", "ls":
		fs := newFlagSet("radar list")
		configPath := fs.String("config", "", "Path to radar.yaml")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind radar list [--config radar.yaml]"); code >= 0 {
			return code
		}

		cfg, err := radar.LoadConfig(*configPath)
		if err != nil {
			return exitForError(err, "", false)
		}

		status := "DISABLED (default)"
		if cfg.Settings.Enabled {
			status = "ENABLED"
		}
		fmt.Printf("Radar Status: %s\n", status)
		fmt.Printf("Configured Ecosystem Packs: %s\n\n", strings.Join(cfg.EnabledPacks, ", "))
		if !cfg.Settings.Enabled {
			fmt.Println("Notice: Radar is disabled by default. Pass --enable to sync or set 'settings.enabled: true' in radar.yaml to activate.")
		} else {
			fmt.Println("Active Feeds:")
			for _, f := range cfg.ActiveFeeds() {
				fmt.Printf("  • [%s] %s (Ecosystem: %s, Adapter: %s)\n    URL: %s\n", f.ID, f.Name, f.Ecosystem, f.Adapter, f.URL)
			}
		}

	case "sync":
		fs := newFlagSet("radar sync")
		configPath := fs.String("config", "", "Path to radar.yaml")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectFlag := fs.String("project", "", "Target project vault")
		enableFlag := fs.Bool("enable", false, "Enable radar for this sync run")
		offlineFlag := fs.Bool("offline", false, "Fail closed if live network feeds are enabled")
		asJSON := fs.Bool("json", false, "Emit JSON report")
		quiet := fs.Bool("quiet", false, "Suppress non-essential output")
		fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind radar sync [--enable] [--offline] [--config radar.yaml] [--json] [-q]"); code >= 0 {
			return code
		}

		cfg, err := radar.LoadConfig(*configPath)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}

		if *enableFlag {
			cfg.Settings.Enabled = true
		}
		if cfg.Settings.Enabled && (*offlineFlag || isOfflineMode()) {
			return exitError(
				ExitPolicyBlocked,
				"OFFLINE_MODE_BLOCKED",
				"blocked 'radar sync --enable' live feed fetch in --offline mode (fail-closed network denial)",
				"Omit --enable to ingest local offline radar capsules only, or unset COPPERMIND_OFFLINE / --offline.",
				*asJSON,
			)
		}

		if !cfg.Settings.Enabled && !*quiet && !*asJSON {
			fmt.Println("Notice: Industry radar live feeds are disabled by default. Running in offline capsule-only ingestion mode.")
			fmt.Println("To enable live external feeds, pass --enable or set 'settings.enabled: true' in radar.yaml.")
		}

		mgr, activeProj, err := initManager(*dataDir, *projectFlag)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		defer func() { _ = mgr.Close() }()

		ctx := context.Background()
		if !*quiet && !*asJSON {
			if cfg.Settings.Enabled {
				fmt.Printf("Starting radar sync across %d active feeds into vault %q...\n", len(cfg.ActiveFeeds()), activeProj)
			} else {
				fmt.Printf("Starting offline capsule-only sync into vault %q...\n", activeProj)
			}
		}
		syncer := radar.NewSyncer(cfg, mgr)
		res, err := syncer.SyncPass(ctx)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}

		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "live_enabled": cfg.Settings.Enabled, "result": res})
			return ExitOK
		}
		if *quiet {
			return ExitOK
		}
		fmt.Printf("\n✓ Radar sync completed in %dms\n", res.DurationMillis)
		if len(res.CapsulesChecked) > 0 {
			fmt.Printf("  • Capsules Checked: %d (Ingested Facts: %d)\n", len(res.CapsulesChecked), res.CapsuleIngestedCount)
		}
		if cfg.Settings.Enabled {
			fmt.Printf("  • Total Feeds: %d\n", res.TotalFeeds)
			fmt.Printf("  • Raw Items Fetched: %d\n", res.TotalItems)
		} else {
			fmt.Println("  • Live Feeds: Skipped (radar disabled; offline capsule-only mode)")
		}
		fmt.Printf("  • Total Ingested Facts: %d\n", res.IngestedCount)
		if len(res.Errors) > 0 {
			fmt.Printf("  • Warnings/Errors (%d):\n", len(res.Errors))
			for _, e := range res.Errors {
				fmt.Printf("    - %s\n", e)
			}
		}

	case "export-capsule":
		fs := newFlagSet("radar export-capsule")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectFlag := fs.String("project", "", "Target project vault")
		outPath := fs.String("out", "radar-baseline.capsule", "Output capsule path")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind radar export-capsule [--out radar-baseline.capsule]"); code >= 0 {
			return code
		}

		dbPath := getDBPath(*dataDir, *projectFlag)
		manifest, err := capsule.ExportCapsule(context.Background(), dbPath, *outPath, nil)
		if err != nil {
			return exitForError(err, "", false)
		}

		fmt.Printf("✓ Successfully exported radar capsule to %s\n", *outPath)
		fmt.Printf("  • Total Records: %d\n", manifest.TotalRecords)
		fmt.Printf("  • SHA-512 Checksum: %s\n", manifest.DBChecksum)

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown radar action %q (expected sync, detect, list, export-capsule)", action), "Run 'coppermind radar --help' for usage.", hasJSONFlag(args))
	}
	return ExitOK
}

func runCapsule(args []string) int {
	const helpText = `Usage: coppermind capsule <action> [flags]

Manage signed Security Mentor / PO Requirements capsules and portable .capsule v2 memory cartridges.

Actions:
  keygen         Generate an ML-DSA-87 (CNSA 2.0) capsule signing keypair
  sign           Sign a Mentor or Requirements manifest JSON into .capsule or .json
  pack           Pack a Mentor or Requirements manifest into a .capsule archive
  pack-memories  Export selective memories into a portable mergeable .capsule v2 cartridge
  export         Export a Mentor capsule or selective .capsule v2 cartridge
  inspect        Inspect metadata, Merkle root, and signature of a .capsule v2 cartridge
  merge          Verify and merge a .capsule v2 cartridge into the active vault (--dry-run, --yes)
  import         Import a signed Mentor or Requirements capsule into the active vault
  list           List imported Mentor/Requirements capsules
  verify         Verify signature and Merkle integrity of a capsule file`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) == 0 {
		return exitError(ExitUsage, "MISSING_ACTION", "capsule action is required", "Run 'coppermind capsule --help' for usage.", hasJSONFlag(args))
	}

	action := args[0]
	cmdArgs := args[1:]

	switch action {
	case "pack-memories":
		return runCapsuleCartridgePack(cmdArgs)
	case "merge":
		return runCapsuleCartridgeMerge(cmdArgs)
	case "inspect":
		return runCapsuleCartridgeInspect(cmdArgs)
	case "keygen":
		fs := newFlagSet("capsule keygen")
		outDir := fs.String("out", "", "Output directory for mldsa87.key (0600) and mldsa87.pub")
		force := fs.Bool("force", false, "Overwrite existing regular key files (symlinks are always refused)")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule keygen --out <dir> [--force]"); code >= 0 {
			return code
		}

		if strings.TrimSpace(*outDir) == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--out <dir> is required", "Usage: coppermind capsule keygen --out <dir> [--force]", false)
		}
		kp, err := capsule.GenerateMLDSA87Keypair(*outDir, *force)
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Generated local ML-DSA-87 (FIPS 204 / CNSA 2.0) capsule signing keypair\n")
		fmt.Printf("  • Algorithm         : %s\n", kp.Algorithm)
		fmt.Printf("  • Private Key (0600): %s\n", kp.PrivateKeyPath)
		fmt.Printf("  • Public Key  (0644): %s\n", kp.PublicKeyPath)
		fmt.Printf("  • Public Key Hex    : %s\n", kp.PublicKeyHex)

	case "sign":
		fs := newFlagSet("capsule sign")
		inPath := fs.String("in", "", "Input Mentor (bonjoski-mentor-v1) or Requirements (bonjoski-requirements-v1) manifest JSON")
		keyPath := fs.String("key", "", "Path to ML-DSA-87 private key file (mldsa87.key) or 32-byte hex seed")
		outPath := fs.String("out", "", "Output path (.capsule tar.gz archive or signed .json manifest)")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule sign --in <manifest.json> --key <mldsa87.key> [--out <signed.capsule>]"); code >= 0 {
			return code
		}

		if strings.TrimSpace(*inPath) == "" || strings.TrimSpace(*keyPath) == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--in and --key are required", "Usage: coppermind capsule sign --in <manifest.json> --key <mldsa87.key>", false)
		}
		res, err := capsule.SignCapsuleFile(*inPath, *keyPath, *outPath)
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Signed %s capsule %s@%s (%d items) -> %s\n", res.SchemaVersion, res.Name, res.Version, res.ItemCount, res.OutputPath)
		fmt.Printf("  • Algorithm: %s\n", res.SignatureAlg)
		fmt.Printf("  • Format: %s\n", res.Format)
		fmt.Printf("  • Provenance: %s\n", res.Provenance)
		fmt.Printf("  • Authority Tier: %s\n", res.AuthorityTier)
		fmt.Printf("  • Merkle Root: %s\n", res.MerkleRoot)

	case "pack":
		fs := newFlagSet("capsule pack")
		inPath := fs.String("in", "", "Input Mentor or Requirements manifest JSON")
		keyPath := fs.String("key", "", "Optional ML-DSA-87 private key file (mldsa87.key) or 32-byte hex seed to sign while packing")
		outPath := fs.String("out", "", "Output .capsule tar.gz archive path")
		allowUnsigned := fs.Bool("allow-unsigned", false, "Allow packing an unsigned local draft capsule (tagged TAINT_UNVERIFIED_DRAFT)")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule pack --in <manifest.json> [--key <mldsa87.key>] [--allow-unsigned] [--out <out.capsule>]"); code >= 0 {
			return code
		}

		if strings.TrimSpace(*inPath) == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--in is required", "Usage: coppermind capsule pack --in <manifest.json> [--key <mldsa87.key>]", false)
		}
		if code := enforceSignedCapsulesPolicy(*allowUnsigned, false); code >= 0 {
			return code
		}
		res, err := capsule.PackCapsuleFile(*inPath, *keyPath, *outPath, *allowUnsigned)
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Packed %s capsule %s@%s (%d items) -> %s\n", res.SchemaVersion, res.Name, res.Version, res.ItemCount, res.OutputPath)
		fmt.Printf("  • Provenance: %s\n", res.Provenance)
		fmt.Printf("  • Authority Tier: %s\n", res.AuthorityTier)
		fmt.Printf("  • Merkle Root: %s\n", res.MerkleRoot)

	case "import":
		fs := newFlagSet("capsule import")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectName := fs.String("project", "", "Target project vault")
		allowUnsigned := fs.Bool("allow-unsigned", false, "Allow importing an unsigned local draft capsule (tagged TAINT_UNVERIFIED_DRAFT)")
		cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256 Merkle roots fail-closed")
		pubKeySpec := fs.String("pubkey", "", "Optional ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex string to require for signature verification")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule import [--allow-unsigned] [--cnsa2-strict] [--pubkey <mldsa87.pub|hex>] <capsule.mentor.json|.capsule>"); code >= 0 {
			return code
		}

		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "capsule file path is required", "Usage: coppermind capsule import [--allow-unsigned] <file>", false)
		}
		capsulePath := rest[0]
		if code := enforceSignedCapsulesPolicy(*allowUnsigned, false); code >= 0 {
			return code
		}

		var reqPub pqc.VerifyingKey
		if strings.TrimSpace(*pubKeySpec) != "" {
			loadedPub, err := capsule.LoadVerifyingPublicKey(*pubKeySpec)
			if err != nil {
				return exitError(ExitUsage, "INVALID_PUBKEY", err.Error(), "", false)
			}
			reqPub = loadedPub
		}

		mgr, activeProj, err := initManager(*dataDir, *projectName)
		if err != nil {
			return exitForError(err, "", false)
		}
		defer func() { _ = mgr.Close() }()

		accessor, ok := mgr.Store().(capsule.SQLiteAccessor)
		if !ok {
			return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "mentor capsules require local SQLite WAL storage (COPPERMIND_PROFILE=local)", "", false)
		}

		var imported *capsule.ImportedMentorCapsule
		if capsule.DetectCapsuleSchema(capsulePath) == capsule.RequirementsSchemaVersion {
			imported, err = capsule.ImportRequirementsCapsuleFileToStore(context.Background(), accessor, capsulePath, capsule.MentorImportOptions{
				RequiredPubKey: reqPub,
				AllowUnsigned:  *allowUnsigned,
				CNSA2Strict:    *cnsa2Strict,
			})
		} else {
			imported, err = capsule.ImportMentorCapsuleFileToStore(context.Background(), accessor, capsulePath, capsule.MentorImportOptions{
				RequiredPubKey: reqPub,
				AllowUnsigned:  *allowUnsigned,
				CNSA2Strict:    *cnsa2Strict,
			})
		}
		if err != nil {
			return exitForError(err, "", false)
		}

		prefix := imported.MerkleRoot
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		fmt.Printf("✓ Imported Security Mentor Capsule %s@%s into vault %q\n", imported.Name, imported.Version, activeProj)
		fmt.Printf("  • Cards: %d\n", imported.CardCount)
		fmt.Printf("  • Authority Tier: %s (advisory; cannot override TIER_0/TIER_1)\n", imported.AuthorityTier)
		fmt.Printf("  • Provenance: %s\n", imported.Provenance)
		fmt.Printf("  • Merkle Root: %s...\n", prefix)

	case "list", "ls":
		fs := newFlagSet("capsule list")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectName := fs.String("project", "", "Target project vault")
		asJSON := fs.Bool("json", false, "Emit capsules list as JSON")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule list [--project <vault>] [--json]"); code >= 0 {
			return code
		}

		mgr, activeProj, err := initManager(*dataDir, *projectName)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		defer func() { _ = mgr.Close() }()

		accessor, ok := mgr.Store().(capsule.SQLiteAccessor)
		if !ok {
			return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "mentor capsules require local SQLite WAL storage (COPPERMIND_PROFILE=local)", "", *asJSON)
		}

		caps, err := capsule.ListMentorCapsules(context.Background(), accessor)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(map[string]any{"project": activeProj, "count": len(caps), "capsules": caps})
			return ExitOK
		}
		if len(caps) == 0 {
			fmt.Printf("No custom Security Mentor Capsules imported in vault %q (18 embedded v1.0 mentor cards + 10 PO criteria are active zero-config).\n", activeProj)
			return ExitOK
		}
		fmt.Printf("Imported Security Mentor Capsules in vault %q (%d):\n", activeProj, len(caps))
		for _, c := range caps {
			prefix := c.MerkleRoot
			if len(prefix) > 12 {
				prefix = prefix[:12]
			}
			fmt.Printf("  • %s@%s (%d cards) [%s | %s | merkle:%s]\n",
				c.Name, c.Version, c.CardCount, c.AuthorityTier, c.Provenance, prefix)
		}

	case "verify":
		fs := newFlagSet("capsule verify")
		allowUnsigned := fs.Bool("allow-unsigned", false, "Allow verifying an unsigned local draft capsule")
		cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256 Merkle roots fail-closed")
		pubKeySpec := fs.String("pubkey", "", "Optional ML-DSA-87 (mldsa87.pub) or legacy Ed25519 public key file or hex string to require for verification")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule verify [--allow-unsigned] [--cnsa2-strict] [--pubkey <mldsa87.pub|hex>] <file>"); code >= 0 {
			return code
		}

		rest := fs.Args()
		if len(rest) == 0 {
			return exitError(ExitUsage, "MISSING_ARGUMENT", "capsule file path is required", "Usage: coppermind capsule verify <file>", false)
		}
		if code := enforceSignedCapsulesPolicy(*allowUnsigned, false); code >= 0 {
			return code
		}

		var reqPub pqc.VerifyingKey
		if strings.TrimSpace(*pubKeySpec) != "" {
			loadedPub, err := capsule.LoadVerifyingPublicKey(*pubKeySpec)
			if err != nil {
				return exitError(ExitUsage, "INVALID_PUBKEY", err.Error(), "", false)
			}
			reqPub = loadedPub
		}

		ver, err := capsule.VerifyCapsuleFile(rest[0], capsule.MentorImportOptions{
			RequiredPubKey: reqPub,
			AllowUnsigned:  *allowUnsigned,
			CNSA2Strict:    *cnsa2Strict,
		})
		if err != nil {
			return exitForError(err, "", false)
		}
		kindLabel := "Security Mentor Capsule"
		itemLabel := "cards"
		if ver.SchemaVersion == capsule.RequirementsSchemaVersion {
			kindLabel = "Requirements Capsule"
			itemLabel = "criteria"
		}
		fmt.Printf("✓ Verified %s %s@%s (%d %s)\n", kindLabel, ver.Name, ver.Version, ver.ItemCount, itemLabel)
		fmt.Printf("  • Provenance: %s\n", ver.Provenance)
		fmt.Printf("  • Authority Tier: %s\n", ver.AuthorityTier)
		fmt.Printf("  • Merkle Root: %s\n", ver.MerkleRoot)

	case "export":
		isCartridgeExport := false
		for _, a := range cmdArgs {
			if a == "--repo" || strings.HasPrefix(a, "--repo=") ||
				a == "--tier" || strings.HasPrefix(a, "--tier=") ||
				a == "--category" || strings.HasPrefix(a, "--category=") ||
				a == "--scope" || strings.HasPrefix(a, "--scope=") ||
				a == "--scope-mode" || strings.HasPrefix(a, "--scope-mode=") ||
				a == "--since" || strings.HasPrefix(a, "--since=") ||
				a == "--key" || strings.HasPrefix(a, "--key=") {
				isCartridgeExport = true
				break
			}
		}
		if isCartridgeExport {
			return runCapsuleCartridgePack(cmdArgs)
		}
		fs := newFlagSet("capsule export")
		dataDir := fs.String("data-dir", "", "Data directory")
		projectName := fs.String("project", "", "Target project vault")
		name := fs.String("name", "", "Imported mentor capsule name to export from SQLite")
		fromPath := fs.String("from", "", "Optional source .mentor.json path to package/sign into .capsule")
		outPath := fs.String("out", "", "Output path (.capsule or .mentor.json)")
		signKeySpec := fs.String("sign-key", "", "Optional ML-DSA-87 private key file path or 32-byte hex seed")
		if code := parseFlagsOrExit(fs, cmdArgs, "Usage: coppermind capsule export (--name <capsule> | --from <file>) --out <out.capsule>"); code >= 0 {
			return code
		}

		if *outPath == "" {
			return exitError(ExitUsage, "MISSING_FLAGS", "--out is required", "Usage: coppermind capsule export (--name <capsule> | --from <file>) --out <out.capsule>", false)
		}

		var privKey *mldsa.PrivateKey
		if strings.TrimSpace(*signKeySpec) != "" {
			loadedPriv, err := capsule.LoadMLDSA87PrivateKey(*signKeySpec)
			if err != nil {
				return exitError(ExitUsage, "INVALID_KEY", err.Error(), "", false)
			}
			privKey = loadedPriv
		}

		var (
			manifest *capsule.MentorCapsuleManifest
			err      error
		)
		if *fromPath != "" {
			manifest, err = capsule.ReadMentorCapsuleFile(*fromPath)
			if err != nil {
				return exitForError(err, "", false)
			}
		} else if *name != "" {
			mgr, _, initErr := initManager(*dataDir, *projectName)
			if initErr != nil {
				return exitForError(initErr, "", false)
			}
			defer func() { _ = mgr.Close() }()
			accessor, ok := mgr.Store().(capsule.SQLiteAccessor)
			if !ok {
				return exitError(ExitRuntime, "UNSUPPORTED_BACKEND", "mentor capsules require local SQLite WAL storage", "", false)
			}
			manifest, err = capsule.GetMentorCapsuleManifestFromStore(context.Background(), accessor, *name)
			if err != nil {
				return exitForError(err, "", false)
			}
		} else {
			return exitError(ExitUsage, "MISSING_FLAGS", "either --name or --from is required", "Run 'coppermind capsule export --help' for usage.", false)
		}

		if strings.HasSuffix(strings.ToLower(*outPath), ".json") {
			err = capsule.ExportMentorCapsuleJSON(manifest, *outPath, privKey)
		} else {
			err = capsule.ExportMentorCapsule(manifest, *outPath, privKey)
		}
		if err != nil {
			return exitForError(err, "", false)
		}
		fmt.Printf("✓ Exported verified Security Mentor Capsule %s@%s to %s\n", manifest.Name, manifest.Version, *outPath)
		fmt.Printf("  • Merkle Root: %s\n", manifest.MerkleRoot)

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown capsule action %q", action), "Run 'coppermind capsule --help' for usage.", hasJSONFlag(args))
	}
	return ExitOK
}
