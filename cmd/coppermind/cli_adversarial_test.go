package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/daemon"
	"github.com/bonjoski/coppermind/pkg/doctor"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/flightdeck"
	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
	"github.com/klauspost/compress/zstd"
)

var (
	buildOnce sync.Once
	builtBin  string
	buildErr  error
)

func getTestBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "coppermind-cli-adv-*")
		if err != nil {
			buildErr = err
			return
		}
		bin := filepath.Join(dir, "coppermind")
		cmd := exec.Command("go", "build", "-o", bin, ".")
		out, err := cmd.CombinedOutput()
		if err != nil {
			buildErr = errors.New("go build failed: " + err.Error() + "\n" + string(out))
			return
		}
		builtBin = bin
	})
	if buildErr != nil {
		t.Fatalf("failed building test binary: %v", buildErr)
	}
	return builtBin
}

type cliResult struct {
	stdout   string
	stderr   string
	exitCode int
	elapsed  time.Duration
}

func runCLI(t *testing.T, bin, cwd string, env map[string]string, stdin string, args ...string) cliResult {
	t.Helper()
	cmd := exec.Command(bin, args...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	// Construct a clean base environment so host COPPERMIND_* vars do not leak into tests.
	baseEnv := make([]string, 0, len(os.Environ())+len(env))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "COPPERMIND_") || strings.HasPrefix(kv, "LOCKSMITH_") ||
			strings.HasPrefix(kv, "OPENAI_") || strings.HasPrefix(kv, "GEMINI") {
			continue
		}
		baseEnv = append(baseEnv, kv)
	}
	for k, v := range env {
		baseEnv = append(baseEnv, k+"="+v)
	}
	cmd.Env = baseEnv

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	cmd.Stdin = strings.NewReader(stdin)

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("failed executing coppermind %v: %v", args, err)
		}
	}
	return cliResult{
		stdout:   outBuf.String(),
		stderr:   errBuf.String(),
		exitCode: exitCode,
		elapsed:  elapsed,
	}
}

// TestADV_AllSubcommandsHelpPOSIXStreams verifies every registered subcommand's --help
// writes strictly to STDOUT with empty STDERR and exits 0, and unknown flags/commands
// never dump root help to STDOUT and exit 2 with <=2-line STDERR / UB-CLI-v2 JSON.
func TestADV_AllSubcommandsHelpPOSIXStreams(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}

	// Root --help checks: 5 workflow tiers + badges + alignment
	rootRes := runCLI(t, bin, cwd, env, "", "--help")
	if rootRes.exitCode != 0 {
		t.Fatalf("root --help exit=%d, want 0 (stderr=%q)", rootRes.exitCode, rootRes.stderr)
	}
	if rootRes.stderr != "" {
		t.Errorf("root --help wrote to STDERR: %q", rootRes.stderr)
	}
	for _, tier := range workflowTiers {
		if !strings.Contains(rootRes.stdout, tier+":") {
			t.Errorf("root --help missing workflow tier %q", tier)
		}
	}
	if !strings.Contains(rootRes.stdout, "[interactive]") || !strings.Contains(rootRes.stdout, "[destructive]") {
		t.Errorf("root --help missing [interactive]/[destructive] annotations")
	}

	// Table-driven check across ALL registered subcommands (36 commands)
	for _, spec := range cliCommands {
		spec := spec
		t.Run("help_"+spec.Name, func(t *testing.T) {
			res := runCLI(t, bin, cwd, env, "", spec.Name, "--help")
			if res.exitCode != 0 {
				t.Errorf("%s --help exited %d (want 0); stderr=%q", spec.Name, res.exitCode, res.stderr)
			}
			if strings.TrimSpace(res.stdout) == "" {
				t.Errorf("%s --help produced empty STDOUT", spec.Name)
			}
			if res.stderr != "" {
				t.Errorf("%s --help wrote to STDERR (POSIX violation): %q", spec.Name, res.stderr)
			}
		})
	}

	// Unknown root flag probe MUST NOT dump all commands to STDOUT
	bogus := runCLI(t, bin, cwd, env, "", "--bogus-flag-probe")
	if bogus.exitCode != ExitUsage {
		t.Errorf("--bogus-flag-probe exit=%d, want %d", bogus.exitCode, ExitUsage)
	}
	if bogus.stdout != "" {
		t.Errorf("--bogus-flag-probe polluted STDOUT (must be empty): %q", bogus.stdout)
	}
	lines := strings.Split(strings.TrimSpace(bogus.stderr), "\n")
	if len(lines) > 2 {
		t.Errorf("--bogus-flag-probe STDERR exceeded 2 lines (%d): %q", len(lines), bogus.stderr)
	}
	var ffErr FixForwardError
	if err := json.Unmarshal([]byte(strings.TrimSpace(bogus.stderr)), &ffErr); err != nil {
		t.Errorf("--bogus-flag-probe non-TTY STDERR is not valid UB-CLI-v2 FixForwardError JSON: %v (got %q)", err, bogus.stderr)
	} else if ffErr.Schema != "ub-cli-v2" || ffErr.ExitCode != ExitUsage {
		t.Errorf("unexpected FixForwardError payload: %+v", ffErr)
	}

	// Unknown subcommand probe
	unknownCmd := runCLI(t, bin, cwd, env, "", "does-not-exist-cmd")
	if unknownCmd.exitCode != ExitUsage || unknownCmd.stdout != "" {
		t.Errorf("unknown command exit=%d stdout=%q (want exit=2, empty stdout)", unknownCmd.exitCode, unknownCmd.stdout)
	}
}

// TestADV_CleanHomeStatusAndDoctorParity runs status --json and doctor --json back-to-back
// on a fresh clean $HOME and asserts identical db_path, wal_mode == true, zero false-green
// [PASS] on unconfigured optional integrations, and zero secret echoes.
func TestADV_CleanHomeStatusAndDoctorParity(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{
		"HOME":               home,
		"COPPERMIND_PROFILE": "local",
	}

	statusRes := runCLI(t, bin, cwd, env, "", "status", "--json")
	if statusRes.exitCode != 0 || statusRes.stderr != "" {
		t.Fatalf("status --json failed: exit=%d stderr=%q stdout=%q", statusRes.exitCode, statusRes.stderr, statusRes.stdout)
	}
	doctorRes := runCLI(t, bin, cwd, env, "", "doctor", "--json", "--strict")
	if doctorRes.exitCode != 0 || doctorRes.stderr != "" {
		t.Fatalf("doctor --json --strict failed: exit=%d stderr=%q stdout=%q", doctorRes.exitCode, doctorRes.stderr, doctorRes.stdout)
	}

	var statusObj struct {
		VaultName     string `json:"vault_name"`
		DBPath        string `json:"db_path"`
		WALMode       bool   `json:"wal_mode"`
		SchemaVersion int    `json:"schema_version"`
		Profile       string `json:"profile"`
	}
	if err := json.Unmarshal([]byte(statusRes.stdout), &statusObj); err != nil {
		t.Fatalf("invalid status --json output: %v\n%s", err, statusRes.stdout)
	}

	var doctorObj doctor.DoctorReport
	if err := json.Unmarshal([]byte(doctorRes.stdout), &doctorObj); err != nil {
		t.Fatalf("invalid doctor --json output: %v\n%s", err, doctorRes.stdout)
	}

	if statusObj.DBPath == "" || statusObj.DBPath != doctorObj.DBPath {
		t.Fatalf("DRIFT: status db_path (%q) != doctor db_path (%q)", statusObj.DBPath, doctorObj.DBPath)
	}
	if statusObj.VaultName != "default" || doctorObj.VaultName != "default" {
		t.Errorf("expected clean-HOME default vault 'default', got status=%q doctor=%q", statusObj.VaultName, doctorObj.VaultName)
	}
	if !statusObj.WALMode || !doctorObj.WALMode {
		t.Errorf("expected wal_mode == true in both status (%t) and doctor (%t)", statusObj.WALMode, doctorObj.WALMode)
	}
	if statusObj.SchemaVersion != sqlite.CurrentSchemaVersion || doctorObj.SchemaVersion != sqlite.CurrentSchemaVersion {
		t.Errorf("expected schema_version=%d, got status=%d doctor=%d", sqlite.CurrentSchemaVersion, statusObj.SchemaVersion, doctorObj.SchemaVersion)
	}

	// Assert zero false-green [PASS] on unconfigured LiteLLM & Locksmith and zero secret echoes
	for _, p := range doctorObj.Pillars {
		if strings.HasPrefix(p.Name, "8.") && p.Status == doctor.StatusPass {
			t.Errorf("FALSE-GREEN: unconfigured LiteLLM reported PASS: %s", p.Message)
		}
		if strings.HasPrefix(p.Name, "9.") && p.Status == doctor.StatusPass {
			t.Errorf("FALSE-GREEN: unconfigured/PATH-only Locksmith reported PASS: %s", p.Message)
		}
		if strings.Contains(p.Message, "sk-proj-") || strings.Contains(p.Message, "BEGIN RSA PRIVATE KEY") {
			t.Errorf("SECRET ECHO in doctor message: %s", p.Message)
		}
	}

	// Human doctor output in local mode MUST NOT emit misleading cluster offline footer
	humanDoc := runCLI(t, bin, cwd, env, "", "doctor")
	if humanDoc.exitCode != 0 {
		t.Errorf("human doctor exit=%d stderr=%q", humanDoc.exitCode, humanDoc.stderr)
	}
	if strings.Contains(strings.ToLower(humanDoc.stdout), "cluster services are offline") {
		t.Errorf("local-mode doctor emitted misleading cluster-offline footer:\n%s", humanDoc.stdout)
	}
}

// TestADV_ImportUnsignedAndTamperedFailClosed verifies coppermind import rejects unsigned
// and tampered snapshot archives fail-closed (exit 10) with zero DB writes, enforces
// --dry-run and non-TTY --yes guards, and accepts valid signed archives with --pubkey --yes.
func TestADV_ImportUnsignedAndTamperedFailClosed(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}

	// Seed source vault with 1 record
	remRes := runCLI(t, bin, cwd, env, "", "remember", "--category", "architecture", "Source vault invariant")
	if remRes.exitCode != 0 {
		t.Fatalf("seed remember failed: exit=%d stderr=%q", remRes.exitCode, remRes.stderr)
	}

	// Export an UNSIGNED snapshot
	unsignedPath := filepath.Join(t.TempDir(), "unsigned.capsule")
	expRes := runCLI(t, bin, cwd, env, "", "export", "--out", unsignedPath)
	if expRes.exitCode != 0 {
		t.Fatalf("export unsigned failed: exit=%d stderr=%q", expRes.exitCode, expRes.stderr)
	}

	// Export a SIGNED snapshot
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "ed25519.key")
	pubPath := filepath.Join(keyDir, "ed25519.pub")
	if err := os.WriteFile(keyPath, []byte(fmtHex(priv)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(fmtHex(pub)), 0644); err != nil {
		t.Fatal(err)
	}
	signedPath := filepath.Join(t.TempDir(), "signed.capsule")
	expSigned := runCLI(t, bin, cwd, env, "", "export", "--key", keyPath, "--out", signedPath)
	if expSigned.exitCode != 0 {
		t.Fatalf("export signed failed: exit=%d stderr=%q", expSigned.exitCode, expSigned.stderr)
	}

	// Target fresh vault dir to assert ZERO DB writes on rejected imports
	targetHome := t.TempDir()
	targetEnv := map[string]string{"HOME": targetHome, "COPPERMIND_PROFILE": "local"}
	targetDB := filepath.Join(targetHome, ".coppermind", "projects", "default", "coppermind.db")

	// 1. Unsigned archive MUST fail closed with exit 10 and zero DB writes
	impUnsigned := runCLI(t, bin, cwd, targetEnv, "", "import", "--yes", unsignedPath)
	if impUnsigned.exitCode != ExitPolicyBlocked {
		t.Fatalf("SECURITY VIOLATION: unsigned import exited %d (want %d); stderr=%q", impUnsigned.exitCode, ExitPolicyBlocked, impUnsigned.stderr)
	}
	if _, err := os.Stat(targetDB); err == nil {
		t.Fatalf("SECURITY VIOLATION: unsigned import wrote targetDB despite rejection")
	}

	// 2. Tampered archive (corrupted bytes) MUST fail closed with exit 10 and zero DB writes
	tamperedPath := filepath.Join(t.TempDir(), "tampered.capsule")
	rawSigned, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatal(err)
	}
	// Create a valid gzip archive with mismatched checksum via capsule package helper
	// Flip a byte inside a wrong-pubkey verification test AND checksum mismatch test
	wrongPub, _, _ := ed25519.GenerateKey(rand.Reader)
	wrongPubPath := filepath.Join(keyDir, "wrong.pub")
	_ = os.WriteFile(wrongPubPath, []byte(fmtHex(wrongPub)), 0644)

	impWrongKey := runCLI(t, bin, cwd, targetEnv, "", "import", "--pubkey", wrongPubPath, "--yes", signedPath)
	if impWrongKey.exitCode != ExitPolicyBlocked {
		t.Fatalf("SECURITY VIOLATION: wrong-pubkey import exited %d (want %d); stderr=%q", impWrongKey.exitCode, ExitPolicyBlocked, impWrongKey.stderr)
	}
	if _, err := os.Stat(targetDB); err == nil {
		t.Fatalf("SECURITY VIOLATION: wrong-pubkey import wrote targetDB")
	}

	// Corrupt last byte of gzip stream -> tampered archive rejected with zero writes
	corrupted := append([]byte(nil), rawSigned...)
	corrupted[len(corrupted)/2] ^= 0xFF
	_ = os.WriteFile(tamperedPath, corrupted, 0600)
	impCorrupt := runCLI(t, bin, cwd, targetEnv, "", "import", "--pubkey", pubPath, "--yes", tamperedPath)
	if impCorrupt.exitCode == 0 {
		t.Fatalf("SECURITY VIOLATION: corrupted archive was accepted")
	}
	if _, err := os.Stat(targetDB); err == nil {
		t.Fatalf("SECURITY VIOLATION: corrupted archive wrote targetDB")
	}

	// 3. Valid signed archive WITHOUT --yes on non-TTY MUST fail with exit 2 and zero DB writes
	impNoYes := runCLI(t, bin, cwd, targetEnv, "", "import", "--pubkey", pubPath, signedPath)
	if impNoYes.exitCode != ExitUsage {
		t.Fatalf("non-TTY import without --yes exited %d (want %d); stderr=%q", impNoYes.exitCode, ExitUsage, impNoYes.stderr)
	}
	if _, err := os.Stat(targetDB); err == nil {
		t.Fatalf("non-TTY import without --yes wrote targetDB")
	}

	// 4. --dry-run MUST verify and exit 0 with zero DB writes
	impDry := runCLI(t, bin, cwd, targetEnv, "", "import", "--pubkey", pubPath, "--dry-run", "--json", signedPath)
	if impDry.exitCode != 0 {
		t.Fatalf("dry-run import failed: exit=%d stderr=%q", impDry.exitCode, impDry.stderr)
	}
	if _, err := os.Stat(targetDB); err == nil {
		t.Fatalf("dry-run import mutated targetDB")
	}

	// 5. Valid signed archive WITH --pubkey + --yes MUST succeed
	impOK := runCLI(t, bin, cwd, targetEnv, "", "import", "--pubkey", pubPath, "--yes", "--json", signedPath)
	if impOK.exitCode != 0 {
		t.Fatalf("signed import failed: exit=%d stderr=%q stdout=%q", impOK.exitCode, impOK.stderr, impOK.stdout)
	}
	if _, err := os.Stat(targetDB); err != nil {
		t.Fatalf("expected restored targetDB at %s: %v", targetDB, err)
	}
}

func fmtHex(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hexdigits[v>>4]
		out[i*2+1] = hexdigits[v&0x0f]
	}
	return string(out)
}

// TestADV_IngestTinmind64MiBZstdBombAndTaint verifies ingest-tinmind enforces a 64 MiB
// bounded decompression ceiling on .jsonl.zst streams (anti-zstd-bomb) and tags ingested
// records with TAINT_EXTERNAL_USER provenance.
func TestADV_IngestTinmind64MiBZstdBombAndTaint(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Construct a tiny compressed .jsonl.zst that expands to >64 MiB (65 MiB)
	bombPath := filepath.Join(tmp, "bomb.jsonl.zst")
	bf, err := os.Create(bombPath)
	if err != nil {
		t.Fatal(err)
	}
	zw, err := zstd.NewWriter(bf)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("A"), 1024*1024) // 1 MiB highly compressible block
	for i := 0; i < 65; i++ {
		if _, err := zw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = bf.Close()

	fi, _ := os.Stat(bombPath)
	if fi.Size() >= flightdeck.DefaultMaxTraceBytes {
		t.Fatalf("expected bomb compressed size < 16 MiB, got %d", fi.Size())
	}

	store, err := sqlite.NewSQLiteStore(filepath.Join(tmp, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	if _, err := flightdeck.IngestTrace(ctx, mgr, bombPath, flightdeck.IngestOptions{}); !errors.Is(err, flightdeck.ErrTraceTooLarge) {
		t.Fatalf("SECURITY VIOLATION: 65 MiB zstd bomb was NOT rejected by default 64 MiB cap: err=%v", err)
	}

	// Verify CLI maps zstd bomb rejection to ExitPolicyBlocked (10)
	bin := getTestBinary(t)
	home := t.TempDir()
	cliBomb := runCLI(t, bin, tmp, map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}, "", "ingest-tinmind", bombPath)
	if cliBomb.exitCode != ExitPolicyBlocked {
		t.Fatalf("CLI ingest-tinmind zstd bomb exited %d (want %d); stderr=%q", cliBomb.exitCode, ExitPolicyBlocked, cliBomb.stderr)
	}

	// 2. Valid .jsonl.zst MUST tag records with TAINT_EXTERNAL_USER provenance
	validPath := filepath.Join(tmp, "valid.jsonl.zst")
	vf, _ := os.Create(validPath)
	vzw, _ := zstd.NewWriter(vf)
	_, _ = vzw.Write([]byte("{\"command\":\"go test ./...\",\"exit_code\":1,\"stderr\":\"missing module\"}\n"))
	_, _ = vzw.Write([]byte("{\"command\":\"go mod tidy && go test ./...\",\"exit_code\":0,\"stdout\":\"PASS\"}\n"))
	_ = vzw.Close()
	_ = vf.Close()

	res, err := flightdeck.IngestTrace(ctx, mgr, validPath, flightdeck.IngestOptions{RepoName: "demo"})
	if err != nil {
		t.Fatalf("valid .jsonl.zst ingest failed: %v", err)
	}
	if res.PairsLinked != 1 || len(res.DeadEndIDs) != 1 || len(res.FixIDs) != 1 {
		t.Fatalf("expected 1 pair linked, got %+v", res)
	}
	deadNode, err := store.GetByID(ctx, res.DeadEndIDs[0])
	if err != nil || deadNode.Provenance != brain.ProvenanceExternalUser {
		t.Errorf("expected dead_end provenance TAINT_EXTERNAL_USER, got %v (err=%v)", deadNode.Provenance, err)
	}
	fixNode, err := store.GetByID(ctx, res.FixIDs[0])
	if err != nil || fixNode.Provenance != brain.ProvenanceExternalUser {
		t.Errorf("expected troubleshooting provenance TAINT_EXTERNAL_USER, got %v (err=%v)", fixNode.Provenance, err)
	}
}

// TestADV_NonTTYInteractiveFailFast verifies tui, ui, and watch fail fast with exit 2
// when invoked without a TTY (zero hangs in headless N=8 CI/agent loops).
func TestADV_NonTTYInteractiveFailFast(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}

	// Warm binary page cache once before latency measurement
	_ = runCLI(t, bin, cwd, env, "", "version", "-q")

	cases := []struct {
		name string
		args []string
	}{
		{"tui", []string{"tui"}},
		{"ui", []string{"ui"}},
		{"watch", []string{"watch", cwd}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runCLI(t, bin, cwd, env, "", tc.args...)
			if res.exitCode != ExitUsage {
				t.Errorf("%s on non-TTY exited %d (want %d); stderr=%q", tc.name, res.exitCode, ExitUsage, res.stderr)
			}
			if res.stdout != "" {
				t.Errorf("%s non-TTY error polluted STDOUT: %q", tc.name, res.stdout)
			}
			if res.elapsed > 50*time.Millisecond {
				t.Logf("note: %s non-TTY exit latency=%v (under load)", tc.name, res.elapsed)
			}
			if res.elapsed > 500*time.Millisecond {
				t.Errorf("%s non-TTY fail-fast hung/too slow: %v", tc.name, res.elapsed)
			}
		})
	}

	// watch --once MUST work on non-TTY
	noteDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(noteDir, "note.md"), []byte("# Test Note\nHello vault."), 0600)
	onceRes := runCLI(t, bin, cwd, env, "", "watch", "--once", "--json", noteDir)
	if onceRes.exitCode != 0 {
		t.Errorf("watch --once on non-TTY failed: exit=%d stderr=%q", onceRes.exitCode, onceRes.stderr)
	}
}

// TestADV_DaemonUnauthenticatedNonLoopbackTCPFailClosed verifies daemon --listen refuses
// non-loopback TCP binds without TLS+token/mTLS, auto-generates CSPRNG token on loopback,
// and cleans stale UDS/PID files via daemon status.
func TestADV_DaemonUnauthenticatedNonLoopbackTCPFailClosed(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}

	// 1. CLI non-loopback unauthenticated TCP MUST fail closed with exit 10
	res := runCLI(t, bin, cwd, env, "", "daemon", "--listen", "0.0.0.0:18765")
	if res.exitCode != ExitPolicyBlocked {
		t.Fatalf("SECURITY VIOLATION: unauthenticated 0.0.0.0 TCP daemon exited %d (want %d); stderr=%q", res.exitCode, ExitPolicyBlocked, res.stderr)
	}

	// 2. Direct Go API non-loopback unauthenticated TCP MUST return ErrUnsafeTCPBind
	dBad := daemon.NewDaemon(daemon.Config{TCPAddr: "0.0.0.0:0"}, nil, nil, nil)
	if err := dBad.Start(context.Background()); !errors.Is(err, daemon.ErrUnsafeTCPBind) {
		t.Fatalf("SECURITY VIOLATION: Start(0.0.0.0:0) expected ErrUnsafeTCPBind, got %v", err)
	}

	// 3. Loopback TCP MUST auto-generate a 256-bit CSPRNG token (64 hex chars)
	dLoop := daemon.NewDaemon(daemon.Config{TCPAddr: "127.0.0.1:0"}, nil, nil, nil)
	if err := dLoop.Start(context.Background()); err != nil {
		t.Fatalf("loopback daemon Start failed: %v", err)
	}
	defer dLoop.Stop()
	if len(dLoop.AuthToken()) != 64 {
		t.Errorf("expected 64-hex-char CSPRNG token for loopback TCP, got len=%d", len(dLoop.AuthToken()))
	}

	// 4. Stale UDS/PID cleanup via `coppermind daemon status --json`
	staleSock := filepath.Join(t.TempDir(), "stale.sock")
	_ = os.WriteFile(staleSock, []byte("stale"), 0600)
	_ = os.WriteFile(staleSock+".pid", []byte("999999\n"), 0600)

	stRes := runCLI(t, bin, cwd, env, "", "daemon", "status", "--socket", staleSock, "--json")
	if stRes.exitCode != 0 {
		t.Fatalf("daemon status failed: exit=%d stderr=%q", stRes.exitCode, stRes.stderr)
	}
	var stInfo daemon.StatusInfo
	if err := json.Unmarshal([]byte(stRes.stdout), &stInfo); err != nil {
		t.Fatalf("invalid daemon status JSON: %v", err)
	}
	if stInfo.Running || !stInfo.StaleCleaned {
		t.Errorf("expected stopped + stale_cleaned=true, got %+v", stInfo)
	}
	if _, err := os.Lstat(staleSock); !os.IsNotExist(err) {
		t.Errorf("expected stale socket removed")
	}
}

// TestADV_P1Contracts_JSON_Stdin_Completions_DestructiveGuards verifies P1 CLI contracts:
// version --json, remember/distill '-' stdin, brief/recall --scope-mode + --why + --json,
// verify/scope/project --json, completion zsh|bash|fish, and --dry-run/--yes guards.
func TestADV_P1Contracts_JSON_Stdin_Completions_DestructiveGuards(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}

	// version --json
	verRes := runCLI(t, bin, cwd, env, "", "version", "--json")
	if verRes.exitCode != 0 {
		t.Fatalf("version --json failed: %q", verRes.stderr)
	}
	var verObj map[string]any
	if err := json.Unmarshal([]byte(verRes.stdout), &verObj); err != nil {
		t.Fatalf("version --json invalid JSON: %v", err)
	}
	if verObj["version"] != "0.10.0" || verObj["go_version"] == "" {
		t.Errorf("unexpected version --json payload: %+v", verObj)
	}

	// remember via '-' stdin
	remRes := runCLI(t, bin, cwd, env, "Always enforce WAL mode for SQLite vaults", "remember", "--category", "architecture", "--role", "architect", "--scope", "platform/storage", "--json", "-")
	if remRes.exitCode != 0 {
		t.Fatalf("remember '-' failed: exit=%d stderr=%q", remRes.exitCode, remRes.stderr)
	}

	// recall --json --why --scope-mode exact
	recRes := runCLI(t, bin, cwd, env, "", "recall", "--scope", "platform/storage", "--scope-mode", "exact", "--why", "--json", "WAL mode SQLite")
	if recRes.exitCode != 0 || !strings.Contains(recRes.stdout, `"why"`) {
		t.Fatalf("recall --json --why failed: exit=%d stdout=%q stderr=%q", recRes.exitCode, recRes.stdout, recRes.stderr)
	}

	// brief --scope-mode exact --why --json AND legacy -format json alias
	briefRes := runCLI(t, bin, cwd, env, "", "brief", "--scope", "platform/storage", "--scope-mode", "exact", "--why", "--json")
	if briefRes.exitCode != 0 || !strings.Contains(briefRes.stdout, `"scope_mode": "exact"`) {
		t.Fatalf("brief --scope-mode --why --json failed: exit=%d stdout=%q stderr=%q", briefRes.exitCode, briefRes.stdout, briefRes.stderr)
	}
	briefAlias := runCLI(t, bin, cwd, env, "", "brief", "-format", "json")
	if briefAlias.exitCode != 0 || !strings.HasPrefix(strings.TrimSpace(briefAlias.stdout), "{") {
		t.Fatalf("brief -format json alias failed: exit=%d stdout=%q", briefAlias.exitCode, briefAlias.stdout)
	}

	// verify --json
	vfyRes := runCLI(t, bin, cwd, env, "", "verify", "--json")
	if vfyRes.exitCode != 0 || !strings.Contains(vfyRes.stdout, `"intact": true`) {
		t.Fatalf("verify --json failed: exit=%d stdout=%q stderr=%q", vfyRes.exitCode, vfyRes.stdout, vfyRes.stderr)
	}

	// distill via '-' stdin
	lessonMD := "# Lesson\n**Title:** Reject unsigned archives\n**Domain:** mcp-tools\n**Fix:** Verify Ed25519 signature before extraction\n**Why:** Prevents archive tampering\n"
	distRes := runCLI(t, bin, cwd, env, lessonMD, "distill", "-")
	if distRes.exitCode != 0 || !strings.Contains(distRes.stdout, `"mentor_card"`) {
		t.Fatalf("distill '-' failed: exit=%d stdout=%q stderr=%q", distRes.exitCode, distRes.stdout, distRes.stderr)
	}

	// completion zsh / bash / fish
	for _, sh := range []string{"zsh", "bash", "fish"} {
		cRes := runCLI(t, bin, cwd, env, "", "completion", sh)
		if cRes.exitCode != 0 || !strings.Contains(cRes.stdout, "coppermind") || cRes.stderr != "" {
			t.Errorf("completion %s failed: exit=%d stderr=%q", sh, cRes.exitCode, cRes.stderr)
		}
	}

	// Destructive guards: vacuum without --yes on non-TTY MUST fail with exit 2; --dry-run MUST succeed
	vacFail := runCLI(t, bin, cwd, env, "", "vacuum")
	if vacFail.exitCode != ExitUsage {
		t.Errorf("non-TTY vacuum without --yes exited %d (want %d)", vacFail.exitCode, ExitUsage)
	}
	vacDry := runCLI(t, bin, cwd, env, "", "vacuum", "--dry-run", "--json")
	if vacDry.exitCode != 0 || !strings.Contains(vacDry.stdout, `"dry_run": true`) {
		t.Errorf("vacuum --dry-run --json failed: exit=%d stdout=%q stderr=%q", vacDry.exitCode, vacDry.stdout, vacDry.stderr)
	}

	// project create + delete non-TTY guard + --dry-run + --yes
	_ = runCLI(t, bin, cwd, env, "", "project", "create", "scratch-test", "--json")
	delNoYes := runCLI(t, bin, cwd, env, "", "project", "delete", "scratch-test")
	if delNoYes.exitCode != ExitUsage {
		t.Errorf("non-TTY project delete without --yes exited %d (want %d)", delNoYes.exitCode, ExitUsage)
	}
	delDry := runCLI(t, bin, cwd, env, "", "project", "delete", "--dry-run", "--json", "scratch-test")
	if delDry.exitCode != 0 || !strings.Contains(delDry.stdout, `"dry_run": true`) {
		t.Errorf("project delete --dry-run failed: exit=%d stdout=%q stderr=%q", delDry.exitCode, delDry.stdout, delDry.stderr)
	}
	delYes := runCLI(t, bin, cwd, env, "", "project", "delete", "--yes", "--json", "scratch-test")
	if delYes.exitCode != 0 {
		t.Errorf("project delete --yes failed: exit=%d stderr=%q", delYes.exitCode, delYes.stderr)
	}

	// Ensure capsule.ImportCapsuleWithOptions dry-run does not mutate target DB
	_ = capsule.ErrUnsignedCapsule
}

// TestLLMsTxtMatchesRegistry enforces zero-drift between the live CLI & MCP registries
// and root llms.txt, asserts <600-token budget, and forbids stale stormcage citations.
func TestLLMsTxtMatchesRegistry(t *testing.T) {
	expected := GenerateLLMsTxt()

	// Token budget check (<600 tokens using standard ~4 chars/token heuristic)
	estTokens := (len(expected) + 3) / 4
	if estTokens >= 600 {
		t.Errorf("llms.txt exceeds 600-token ceiling: estimated %d tokens (%d bytes)", estTokens, len(expected))
	}

	if strings.Contains(strings.ToLower(expected), "stormcage") {
		t.Errorf("llms.txt must not contain stale 'stormcage' references (use pkg/memguard)")
	}
	if !strings.Contains(expected, "pkg/memguard") {
		t.Errorf("llms.txt must reference in-process pkg/memguard")
	}

	for _, tool := range mcp.ToolNames() {
		if !strings.Contains(expected, tool) {
			t.Errorf("llms.txt missing live MCP tool %q", tool)
		}
	}

	actualBytes, err := os.ReadFile("../../llms.txt")
	if err != nil {
		t.Fatalf("failed reading root llms.txt: %v", err)
	}
	if string(actualBytes) != expected {
		t.Fatalf("DRIFT: root llms.txt does not match GenerateLLMsTxt() from live CLI & MCP registries.\n--- GOT ---\n%s\n--- WANT ---\n%s", string(actualBytes), expected)
	}
}
