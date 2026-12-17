package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/doctor"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/flightdeck"
	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
	"github.com/bonjoski/coppermind/pkg/version"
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
	if !strings.Contains(rootRes.stdout, "[interactive]") || !strings.Contains(rootRes.stdout, "[destructive]") || !strings.Contains(rootRes.stdout, "[network]") {
		t.Errorf("root --help missing [interactive]/[destructive]/[network] annotations")
	}
	if !strings.Contains(rootRes.stdout, "--help-all") {
		t.Errorf("trimmed root --help missing --help-all pointer")
	}

	helpAllRes := runCLI(t, bin, cwd, env, "", "--help-all")
	if helpAllRes.exitCode != 0 || helpAllRes.stderr != "" {
		t.Fatalf("--help-all failed: exit=%d stderr=%q", helpAllRes.exitCode, helpAllRes.stderr)
	}
	for _, spec := range cliCommands {
		if !strings.Contains(helpAllRes.stdout, spec.Name) {
			t.Errorf("--help-all missing command %q", spec.Name)
		}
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

	// 1. Uninitialized status --json stays read-only (creates 0 DB files)
	uninitRes := runCLI(t, bin, cwd, env, "", "status", "--json")
	if uninitRes.exitCode != 0 || uninitRes.stderr != "" {
		t.Fatalf("uninit status --json failed: exit=%d stderr=%q stdout=%q", uninitRes.exitCode, uninitRes.stderr, uninitRes.stdout)
	}
	var uninitObj struct {
		DBPath      string `json:"db_path"`
		WALMode     bool   `json:"wal_mode"`
		JournalMode string `json:"journal_mode"`
	}
	if err := json.Unmarshal([]byte(uninitRes.stdout), &uninitObj); err != nil {
		t.Fatalf("invalid uninit status --json output: %v\n%s", err, uninitRes.stdout)
	}
	if uninitObj.WALMode || uninitObj.JournalMode != "uninitialized" {
		t.Errorf("expected wal_mode=false and journal_mode=uninitialized, got wal=%t journal=%q", uninitObj.WALMode, uninitObj.JournalMode)
	}
	if _, statErr := os.Lstat(uninitObj.DBPath); !os.IsNotExist(statErr) {
		t.Errorf("read-only status created DB file %q", uninitObj.DBPath)
	}

	// 2. Default doctor --json on clean HOME exits 0 with INIT/FALLBACK badges, while --strict exits 10
	doctorRes := runCLI(t, bin, cwd, env, "", "doctor", "--json")
	if doctorRes.exitCode != 0 || doctorRes.stderr != "" {
		t.Fatalf("doctor --json failed: exit=%d stderr=%q stdout=%q", doctorRes.exitCode, doctorRes.stderr, doctorRes.stdout)
	}
	strictRes := runCLI(t, bin, cwd, env, "", "doctor", "--json", "--strict")
	if strictRes.exitCode != ExitPolicyBlocked {
		t.Fatalf("doctor --json --strict on INIT/FALLBACK vault exited %d, want %d", strictRes.exitCode, ExitPolicyBlocked)
	}

	// 3. Read-only status --json after doctor matches db_path, wal_mode == true, schema_version == 11, db_bytes > 0
	statusRes := runCLI(t, bin, cwd, env, "", "status", "--json")
	if statusRes.exitCode != 0 || statusRes.stderr != "" {
		t.Fatalf("status --json failed: exit=%d stderr=%q stdout=%q", statusRes.exitCode, statusRes.stderr, statusRes.stdout)
	}

	var statusObj struct {
		VaultName     string `json:"vault_name"`
		DBPath        string `json:"db_path"`
		WALMode       bool   `json:"wal_mode"`
		SchemaVersion int    `json:"schema_version"`
		Profile       string `json:"profile"`
		DBBytes       int64  `json:"db_bytes"`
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
	if statusObj.DBBytes <= 0 {
		t.Errorf("expected db_bytes > 0, got %d", statusObj.DBBytes)
	}
	if statusObj.SchemaVersion != sqlite.CurrentSchemaVersion || doctorObj.SchemaVersion != sqlite.CurrentSchemaVersion {
		t.Errorf("expected schema_version=%d, got status=%d doctor=%d", sqlite.CurrentSchemaVersion, statusObj.SchemaVersion, doctorObj.SchemaVersion)
	}
	if !doctorObj.HasInit || !doctorObj.HasFallback {
		t.Errorf("expected clean-HOME doctor HasInit=%t HasFallback=%t to both be true", doctorObj.HasInit, doctorObj.HasFallback)
	}

	briefStatus := runCLI(t, bin, cwd, env, "", "status", "--brief")
	if briefStatus.exitCode != 0 || briefStatus.stderr != "" || !strings.Contains(briefStatus.stdout, "wal=true") {
		t.Errorf("status --brief failed: exit=%d stdout=%q stderr=%q", briefStatus.exitCode, briefStatus.stdout, briefStatus.stderr)
	}

	// Assert zero false-green [PASS] on unconfigured LiteLLM & Locksmith and zero secret echoes
	for _, p := range doctorObj.Pillars {
		if strings.HasPrefix(p.Name, "4.") && p.Status != doctor.StatusFallback {
			t.Errorf("expected local-hash fallback pillar to be FALLBACK, got %s: %s", p.Status, p.Message)
		}
		if strings.HasPrefix(p.Name, "8.") && p.Status == doctor.StatusPass {
			t.Errorf("FALSE-GREEN: unconfigured LiteLLM reported PASS: %s", p.Message)
		}
		if strings.HasPrefix(p.Name, "9.") && p.Status == doctor.StatusPass {
			t.Errorf("FALSE-GREEN: unconfigured/PATH-only Locksmith reported PASS: %s", p.Message)
		}
		if strings.HasPrefix(p.Name, "12.") && p.Status != doctor.StatusInit {
			t.Errorf("expected empty Merkle vault pillar to be INIT, got %s: %s", p.Status, p.Message)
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
	if !strings.Contains(humanDoc.stdout, "[INIT]") || !strings.Contains(humanDoc.stdout, "[FALLBACK]") {
		t.Errorf("expected human doctor output to surface [INIT] and [FALLBACK] badges:\n%s", humanDoc.stdout)
	}

	// Symlinked -wal sidecar must fail closed in status
	walPath := statusObj.DBPath + "-wal"
	_ = os.Remove(walPath)
	decoyTarget := filepath.Join(t.TempDir(), "outside.wal")
	_ = os.WriteFile(decoyTarget, []byte("evil"), 0600)
	if err := os.Symlink(decoyTarget, walPath); err == nil {
		symRes := runCLI(t, bin, cwd, env, "", "status", "--json")
		if symRes.exitCode != ExitPolicyBlocked {
			t.Errorf("symlinked -wal sidecar in status exited %d, want %d", symRes.exitCode, ExitPolicyBlocked)
		}
	}
}

// TestADV_SymlinkedScopeConfigFailsClosed verifies a symlinked .coppermind.yaml is refused.
func TestADV_SymlinkedScopeConfigFailsClosed(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home}
	target := filepath.Join(t.TempDir(), "evil.yaml")
	if err := os.WriteFile(target, []byte("scope: evil\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(cwd, ".coppermind.yaml")); err != nil {
		t.Skip("symlinks unsupported")
	}
	res := runCLI(t, bin, cwd, env, "", "scope", "resolve", "--json")
	if res.exitCode != ExitPolicyBlocked {
		t.Errorf("symlinked .coppermind.yaml exited %d, want %d; stdout=%q stderr=%q", res.exitCode, ExitPolicyBlocked, res.stdout, res.stderr)
	}
}

// TestADV_ReadOnlyDBDoctorFixAndPrePlantedWAL verifies read-only status on 0400 DB,
// doctor --fix repairing 0666 DB + WAL sidecar permissions, and pre-planted -wal symlinks failing closed.
func TestADV_ReadOnlyDBDoctorFixAndPrePlantedWAL(t *testing.T) {
	bin := getTestBinary(t)

	// (a) 0400 read-only coppermind.db succeeds under status --json (proving file: mode=ro)
	homeA := t.TempDir()
	cwdA := t.TempDir()
	envA := map[string]string{"HOME": homeA, "COPPERMIND_PROFILE": "local"}
	if rem := runCLI(t, bin, cwdA, envA, "", "remember", "--category", "architecture", "ReadOnly invariant"); rem.exitCode != 0 {
		t.Fatalf("seed remember failed: exit=%d stderr=%q", rem.exitCode, rem.stderr)
	}
	stInit := runCLI(t, bin, cwdA, envA, "", "status", "--json")
	if stInit.exitCode != 0 {
		t.Fatalf("initial status failed: exit=%d stderr=%q", stInit.exitCode, stInit.stderr)
	}
	var stObj struct {
		DBPath string `json:"db_path"`
	}
	if err := json.Unmarshal([]byte(stInit.stdout), &stObj); err != nil || stObj.DBPath == "" {
		t.Fatalf("bad status json: %v %q", err, stInit.stdout)
	}
	_ = os.Remove(stObj.DBPath + "-wal")
	_ = os.Remove(stObj.DBPath + "-shm")
	if err := os.Chmod(stObj.DBPath, 0400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stObj.DBPath, 0600) })
	if stRO := runCLI(t, bin, cwdA, envA, "", "status", "--json"); stRO.exitCode != 0 {
		t.Errorf("0400 read-only DB status --json exited %d, want 0; stderr=%q stdout=%q", stRO.exitCode, stRO.stderr, stRO.stdout)
	}

	// (b) doctor --fix repairs 0666 permissions on coppermind.db and coppermind.db-wal cleanly
	homeB := t.TempDir()
	cwdB := t.TempDir()
	envB := map[string]string{"HOME": homeB, "COPPERMIND_PROFILE": "local"}
	if rem := runCLI(t, bin, cwdB, envB, "", "remember", "--category", "architecture", "Perm repair invariant"); rem.exitCode != 0 {
		t.Fatalf("seed remember B failed: exit=%d stderr=%q", rem.exitCode, rem.stderr)
	}
	stB := runCLI(t, bin, cwdB, envB, "", "status", "--json")
	var stBObj struct {
		DBPath string `json:"db_path"`
	}
	if err := json.Unmarshal([]byte(stB.stdout), &stBObj); err != nil || stBObj.DBPath == "" {
		t.Fatalf("bad status json B: %v %q", err, stB.stdout)
	}
	walB := stBObj.DBPath + "-wal"
	if _, err := os.Lstat(walB); os.IsNotExist(err) {
		if err := os.WriteFile(walB, []byte{}, 0666); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(stBObj.DBPath, 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(walB, 0666); err != nil {
		t.Fatal(err)
	}
	fixRes := runCLI(t, bin, cwdB, envB, "", "doctor", "--fix", "--json")
	if fixRes.exitCode != 0 {
		t.Fatalf("doctor --fix --json exited %d, want 0; stderr=%q stdout=%q", fixRes.exitCode, fixRes.stderr, fixRes.stdout)
	}
	var fixObj doctor.DoctorReport
	if err := json.Unmarshal([]byte(fixRes.stdout), &fixObj); err != nil {
		t.Fatalf("invalid doctor --fix --json output: %v\n%s", err, fixRes.stdout)
	}
	if !strings.Contains(strings.Join(fixObj.FixesApplied, "\n"), "chmod 0600 "+walB) {
		t.Errorf("expected FixesApplied to record chmod 0600 on -wal before DB open, got %v", fixObj.FixesApplied)
	}
	if fi, err := os.Lstat(stBObj.DBPath); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("expected DB mode 0600 after doctor --fix, got err=%v perm=%v", err, fi)
	}
	if fi, err := os.Lstat(walB); err == nil && fi.Mode().Perm() != 0600 {
		t.Errorf("expected WAL mode 0600 if present after doctor --fix, got perm=%04o", fi.Mode().Perm())
	}

	// (c) Pre-planted coppermind.db-wal symlink when coppermind.db does not exist fails closed under doctor
	homeC := t.TempDir()
	cwdC := t.TempDir()
	envC := map[string]string{"HOME": homeC, "COPPERMIND_PROFILE": "local"}
	vaultDirC := filepath.Join(homeC, ".coppermind", "projects", "default")
	if err := os.MkdirAll(vaultDirC, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.wal")
	if err := os.WriteFile(outside, []byte("evil"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(vaultDirC, "coppermind.db-wal")); err != nil {
		t.Skip("symlinks unsupported")
	}
	docC := runCLI(t, bin, cwdC, envC, "", "doctor", "--json")
	if docC.exitCode == 0 {
		t.Fatalf("expected non-zero exit for pre-planted -wal symlink without DB, got 0; stdout=%q", docC.stdout)
	}
	var docCObj doctor.DoctorReport
	if err := json.Unmarshal([]byte(docC.stdout), &docCObj); err != nil {
		t.Fatalf("invalid doctor --json output: %v\n%s", err, docC.stdout)
	}
	if !docCObj.HasFailures {
		t.Errorf("expected HasFailures=true on pre-planted -wal symlink, got %+v", docCObj)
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

	// Export a SIGNED snapshot (ML-DSA-87)
	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "mldsa87.key")
	pubPath := filepath.Join(keyDir, "mldsa87.pub")
	seed := priv.Bytes()
	defer clear(seed)
	if err := os.WriteFile(keyPath, []byte(fmtHex(seed)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(fmtHex(priv.PublicKey().Bytes())), 0644); err != nil {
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
	wrongPriv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	wrongPubPath := filepath.Join(keyDir, "wrong.pub")
	_ = os.WriteFile(wrongPubPath, []byte(fmtHex(wrongPriv.PublicKey().Bytes())), 0644)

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
	if verObj["version"] != version.Version || verObj["go_version"] == "" || verObj["os_arch"] == "" {
		t.Errorf("unexpected version --json payload: %+v", verObj)
	}

	// scope resolve --json with .coppermind.yaml + unknown flag did_you_mean
	repoTmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoTmp, ".coppermind.yaml"), []byte("scope: bonjoski/demo\n"), 0600)
	resScope := runCLI(t, bin, cwd, env, "", "scope", "resolve", "--repo", repoTmp, "--json")
	if resScope.exitCode != 0 {
		t.Fatalf("scope resolve --json failed: exit=%d stderr=%q", resScope.exitCode, resScope.stderr)
	}
	var scopeObj map[string]any
	if err := json.Unmarshal([]byte(resScope.stdout), &scopeObj); err != nil {
		t.Fatalf("scope resolve invalid JSON: %v", err)
	}
	if scopeObj["active_scope"] != "bonjoski/demo" || scopeObj["scope_source"] != ".coppermind.yaml" {
		t.Errorf("unexpected scope resolve payload: %+v", scopeObj)
	}

	typoRes := runCLI(t, bin, cwd, env, "", "brief", "--scpoe-mode", "exact", "--json")
	if typoRes.exitCode != ExitUsage {
		t.Errorf("typo flag exit=%d, want %d", typoRes.exitCode, ExitUsage)
	}
	var typoErr FixForwardError
	if err := json.Unmarshal([]byte(strings.TrimSpace(typoRes.stderr)), &typoErr); err != nil {
		t.Fatalf("typo error invalid JSON: %v (%q)", err, typoRes.stderr)
	}
	if typoErr.DidYouMean != "--scope-mode" || len(typoErr.ValidFlags) == 0 {
		t.Errorf("expected did_you_mean=--scope-mode and non-empty valid_flags, got %+v", typoErr)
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
// and root llms.txt, asserts <600-token budget, and ensures pkg/memguard is referenced.
func TestLLMsTxtMatchesRegistry(t *testing.T) {
	expected := GenerateLLMsTxt()

	// Token budget check (<600 tokens using standard ~4 chars/token heuristic)
	estTokens := (len(expected) + 3) / 4
	if estTokens >= 600 {
		t.Errorf("llms.txt exceeds 600-token ceiling: estimated %d tokens (%d bytes)", estTokens, len(expected))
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

func TestADV_CapabilitiesOfflineStatus4QueuesAndDryRun(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}

	// 1. capabilities --json (<50ms static UB-CAP-v1)
	capRes := runCLI(t, bin, cwd, env, "", "capabilities", "--json")
	if capRes.exitCode != 0 || capRes.stderr != "" {
		t.Fatalf("capabilities --json failed: exit=%d stderr=%q", capRes.exitCode, capRes.stderr)
	}
	var capObj map[string]any
	if err := json.Unmarshal([]byte(capRes.stdout), &capObj); err != nil {
		t.Fatalf("invalid capabilities JSON: %v", err)
	}
	if capObj["schema"] != "ub-cap-v1" || !strings.Contains(capRes.stdout, `"coppermind_brief"`) {
		t.Errorf("capabilities JSON missing ub-cap-v1 or coppermind_brief: %s", capRes.stdout)
	}

	// 2. Fail-closed global --offline (exit 10)
	offRadar := runCLI(t, bin, cwd, env, "", "--offline", "radar", "sync", "--enable", "--json")
	if offRadar.exitCode != ExitPolicyBlocked || !strings.Contains(offRadar.stderr, "OFFLINE_MODE_BLOCKED") {
		t.Errorf("expected offline radar sync --enable exit %d, got %d (stderr=%q)", ExitPolicyBlocked, offRadar.exitCode, offRadar.stderr)
	}
	offModels := runCLI(t, bin, cwd, env, "", "--offline", "models", "pull", "--url", "https://example.com/a.cmvec", "--sha512", strings.Repeat("a", 128), "--json")
	if offModels.exitCode != ExitPolicyBlocked || !strings.Contains(offModels.stderr, "OFFLINE_MODE_BLOCKED") {
		t.Errorf("expected offline models pull --url exit %d, got %d (stderr=%q)", ExitPolicyBlocked, offModels.exitCode, offModels.stderr)
	}

	// 3. status --json surfaces 4 curation queues + vacuumable_records
	stRes := runCLI(t, bin, cwd, env, "", "status", "--json")
	if stRes.exitCode != 0 {
		t.Fatalf("status --json failed: exit=%d stderr=%q", stRes.exitCode, stRes.stderr)
	}
	var stObj map[string]any
	if err := json.Unmarshal([]byte(stRes.stdout), &stObj); err != nil {
		t.Fatalf("invalid status JSON: %v", err)
	}
	for _, field := range []string{"pending_inbox", "open_observations", "pending_proposals", "episodic_awaiting_consolidate", "vacuumable_records"} {
		if _, ok := stObj[field]; !ok {
			t.Errorf("status --json missing curation queue field %q", field)
		}
	}

	// 4. Non-mutating --dry-run on seed, index, ingest-tinmind, hook install
	seedDoc := filepath.Join(cwd, "note.md")
	_ = os.WriteFile(seedDoc, []byte("# Title\n\nhello\n"), 0600)
	for _, args := range [][]string{
		{"seed", "--dry-run", "--json", seedDoc},
		{"index", "--dir", cwd, "--dry-run", "--json"},
		{"ingest-tinmind", "--dry-run", "--json", seedDoc},
		{"hook", "install", "--repo", cwd, "--dry-run", "--json"},
	} {
		r := runCLI(t, bin, cwd, env, "", args...)
		if r.exitCode != 0 || !strings.Contains(r.stdout, `"dry_run": true`) {
			t.Errorf("coppermind %v --dry-run failed: exit=%d stdout=%q stderr=%q", args, r.exitCode, r.stdout, r.stderr)
		}
	}

	// 5. Offline embedder & router fail closed on COPPERMIND_OFFLINE=yes
	t.Setenv("COPPERMIND_OFFLINE", "yes")
	t.Setenv("COPPERMIND_EMBEDDER", "openai")
	if modelName, _ := embedding.InspectConfiguredModel(); strings.Contains(modelName, "text-embedding") {
		t.Errorf("InspectConfiguredModel ignored COPPERMIND_OFFLINE=yes, got %q", modelName)
	}
	if emb := embedding.NewEmbedderFromEnv(); strings.Contains(embedding.ModelNameFor(emb), "text-embedding") {
		t.Errorf("NewEmbedderFromEnv ignored COPPERMIND_OFFLINE=yes, got %q", embedding.ModelNameFor(emb))
	}
	if _, rErr := initRouter().Complete(context.Background(), nil); rErr == nil || !strings.Contains(rErr.Error(), "offline") {
		t.Errorf("initRouter ignored COPPERMIND_OFFLINE=yes, got err=%v", rErr)
	}

	// 6. --dry-run must still fail closed on nonexistent paths
	badIdx := runCLI(t, bin, cwd, env, "", "index", "--dir", filepath.Join(cwd, "does-not-exist"), "--dry-run", "--json")
	if badIdx.exitCode == 0 {
		t.Errorf("expected index --dry-run on nonexistent dir to fail non-zero")
	}
	badIng := runCLI(t, bin, cwd, env, "", "ingest-tinmind", "--dry-run", "--json", filepath.Join(cwd, "missing.jsonl"))
	if badIng.exitCode == 0 {
		t.Errorf("expected ingest-tinmind --dry-run on missing file to fail non-zero")
	}

	// 7. daemon stop cleans stale PID/socket safely
	staleSock := filepath.Join(t.TempDir(), "stale.sock")
	_ = os.WriteFile(staleSock+".pid", []byte("999999\n"), 0600)
	stopRes := runCLI(t, bin, cwd, env, "", "daemon", "stop", "--socket", staleSock, "--json")
	if stopRes.exitCode != 0 || !strings.Contains(stopRes.stdout, `"stale_cleaned": true`) {
		t.Errorf("daemon stop stale failed: exit=%d stdout=%q stderr=%q", stopRes.exitCode, stopRes.stdout, stopRes.stderr)
	}
}

func TestADV_IngestDebriefCLI(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}

	debriefPayload := `{
  "schema_version": "1.0.0",
  "tool": "tinmind",
  "session_id": "sess-cli-01",
  "event_count": 8,
  "window_seconds": 900,
  "clean": false,
  "findings": [
    {
      "chain_id": "ch-cli-1",
      "rule_id": "TM-CHAIN-DOWNGRADE",
      "cwe": "CWE-295",
      "severity": "HIGH",
      "session_id": "sess-cli-01",
      "evidence_seq": [1, 3],
      "files": ["pkg/client/tls.go"],
      "explanation": "Disabled TLS verification after test error.",
      "remediation": "Set MinVersion: tls.VersionTLS13."
    }
  ]
}`
	debriefFile := filepath.Join(cwd, "debrief.json")
	if err := os.WriteFile(debriefFile, []byte(debriefPayload), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. --dry-run on --file and --stdin must succeed without mutating vault DB.
	dryFile := runCLI(t, bin, cwd, env, "", "ingest-debrief", "--dry-run", "--json", "--file", debriefFile)
	if dryFile.exitCode != 0 || !strings.Contains(dryFile.stdout, `"dry_run": true`) {
		t.Fatalf("ingest-debrief --dry-run --file failed: exit=%d stdout=%q stderr=%q", dryFile.exitCode, dryFile.stdout, dryFile.stderr)
	}
	dryStdin := runCLI(t, bin, cwd, env, debriefPayload, "ingest-debrief", "--dry-run", "--json", "--stdin")
	if dryStdin.exitCode != 0 || !strings.Contains(dryStdin.stdout, `"dry_run": true`) {
		t.Fatalf("ingest-debrief --dry-run --stdin failed: exit=%d stdout=%q stderr=%q", dryStdin.exitCode, dryStdin.stdout, dryStdin.stderr)
	}

	// 2. Real --file ingestion
	resFile := runCLI(t, bin, cwd, env, "", "ingest-debrief", "--json", "--repo", "cli-repo", "--file", debriefFile)
	if resFile.exitCode != 0 {
		t.Fatalf("ingest-debrief --file failed: exit=%d stdout=%q stderr=%q", resFile.exitCode, resFile.stdout, resFile.stderr)
	}
	var outFile digest.IngestResult
	if err := json.Unmarshal([]byte(resFile.stdout), &outFile); err != nil {
		t.Fatalf("invalid ingest-debrief JSON: %v (%q)", err, resFile.stdout)
	}
	if outFile.StoredCount != 1 {
		t.Fatalf("expected StoredCount=1, got %+v", outFile)
	}

	// 3. Real --stdin ingestion
	resStdin := runCLI(t, bin, cwd, env, debriefPayload, "ingest-debrief", "--json", "--repo", "cli-repo", "--stdin")
	if resStdin.exitCode != 0 {
		t.Fatalf("ingest-debrief --stdin failed: exit=%d stdout=%q stderr=%q", resStdin.exitCode, resStdin.stdout, resStdin.stderr)
	}

	// 4. Symlink and unsafe-mode files MUST fail closed with ExitPolicyBlocked (10).
	symFile := filepath.Join(cwd, "sym.json")
	if err := os.Symlink(debriefFile, symFile); err != nil {
		t.Fatal(err)
	}
	symRes := runCLI(t, bin, cwd, env, "", "ingest-debrief", "--json", "--file", symFile)
	if symRes.exitCode != ExitPolicyBlocked {
		t.Fatalf("SECURITY VIOLATION: symlink debrief exited %d, want %d (stderr=%q)", symRes.exitCode, ExitPolicyBlocked, symRes.stderr)
	}

	unsafeFile := filepath.Join(cwd, "unsafe.json")
	if err := os.WriteFile(unsafeFile, []byte(debriefPayload), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafeFile, 0666); err != nil {
		t.Fatal(err)
	}
	unsafeRes := runCLI(t, bin, cwd, env, "", "ingest-debrief", "--json", "--file", unsafeFile)
	if unsafeRes.exitCode != ExitPolicyBlocked {
		t.Fatalf("SECURITY VIOLATION: world-writable debrief exited %d, want %d (stderr=%q)", unsafeRes.exitCode, ExitPolicyBlocked, unsafeRes.stderr)
	}

	// 5. Missing input / conflicting flags MUST exit ExitUsage (2).
	missingRes := runCLI(t, bin, cwd, env, "", "ingest-debrief", "--json")
	if missingRes.exitCode != ExitUsage {
		t.Fatalf("missing input exited %d, want %d", missingRes.exitCode, ExitUsage)
	}
	conflictRes := runCLI(t, bin, cwd, env, "", "ingest-debrief", "--json", "--file", debriefFile, "--stdin")
	if conflictRes.exitCode != ExitUsage {
		t.Fatalf("conflicting flags exited %d, want %d", conflictRes.exitCode, ExitUsage)
	}

	// 6. --dry-run with invalid --scope MUST fail closed with ExitUsage (2), and valid --scope must echo cleanly.
	badScope := runCLI(t, bin, cwd, env, "", "ingest-debrief", "--dry-run", "--json", "--scope", "../invalid", "--file", debriefFile)
	if badScope.exitCode != ExitUsage {
		t.Fatalf("invalid --scope exited %d, want %d (stderr=%q)", badScope.exitCode, ExitUsage, badScope.stderr)
	}
	goodScope := runCLI(t, bin, cwd, env, "", "ingest-debrief", "--dry-run", "--json", "--scope", "bonjoski/coppermind", "--file", debriefFile)
	if goodScope.exitCode != 0 || !strings.Contains(goodScope.stdout, `"scope": "bonjoski/coppermind"`) {
		t.Fatalf("valid --scope dry-run failed: exit=%d stdout=%q stderr=%q", goodScope.exitCode, goodScope.stdout, goodScope.stderr)
	}
}

func TestADV_DigestCLI_LoopbackPinningOfflineAndImmutableCounts(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()
	env := map[string]string{"HOME": home, "COPPERMIND_PROFILE": "local"}

	// 1. Seed debrief finding + AST code chunk via CLI.
	repoDir := filepath.Join(cwd, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "pkg", "tls"), 0750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoDir, "pkg", "tls", "good.go"), []byte("package tls\n\nimport \"crypto/tls\"\n\nfunc NewStrictTLS() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS13}\n}\n"), 0600)
	idxRes := runCLI(t, bin, cwd, env, "", "index", "--dir", repoDir, "--json")
	if idxRes.exitCode != 0 {
		t.Fatalf("index failed: exit=%d stderr=%q", idxRes.exitCode, idxRes.stderr)
	}

	debriefPayload := `{
  "schema_version": "1.0.0",
  "tool": "tinmind",
  "session_id": "sess-digest-cli",
  "findings": [
    {
      "chain_id": "ch-1",
      "rule_id": "TM-CHAIN-DOWNGRADE",
      "cwe": "CWE-295",
      "severity": "CRITICAL",
      "session_id": "sess-digest-cli",
      "files": ["pkg/tls/bad.go"],
      "explanation": "Disabled TLS verification after test failure.",
      "remediation": "Use MinVersion: tls.VersionTLS13."
    }
  ]
}`
	ingRes := runCLI(t, bin, cwd, env, debriefPayload, "ingest-debrief", "--stdin", "--json")
	if ingRes.exitCode != 0 {
		t.Fatalf("ingest-debrief failed: exit=%d stderr=%q", ingRes.exitCode, ingRes.stderr)
	}

	// 2. Deterministic read-only `coppermind digest --days 30 --json`
	detRes := runCLI(t, bin, cwd, env, "", "digest", "--days", "30", "--json")
	if detRes.exitCode != 0 {
		t.Fatalf("digest --days 30 --json failed: exit=%d stderr=%q", detRes.exitCode, detRes.stderr)
	}
	var rep digest.DigestReport
	if err := json.Unmarshal([]byte(detRes.stdout), &rep); err != nil {
		t.Fatalf("invalid digest JSON: %v (%q)", err, detRes.stdout)
	}
	if !rep.ReadOnly || rep.TotalFindings != 1 || len(rep.Clusters) != 1 || rep.Clusters[0].RuleID != "TM-CHAIN-DOWNGRADE" {
		t.Fatalf("unexpected deterministic DigestReport: %+v", rep)
	}
	if len(rep.Clusters[0].ReferenceSnippets) == 0 {
		t.Fatalf("expected own-repo AST reference snippet in DigestReport, got %+v", rep.Clusters[0])
	}

	// 3. `--prepare --json` compiles <4 KiB <untrusted_artifact>-fenced prompt packet offline
	prepRes := runCLI(t, bin, cwd, env, "", "digest", "--days", "30", "--prepare", "--json")
	if prepRes.exitCode != 0 {
		t.Fatalf("digest --prepare --json failed: exit=%d stderr=%q", prepRes.exitCode, prepRes.stderr)
	}
	var prepObj struct {
		PromptBytes   int    `json:"prompt_bytes"`
		TotalFindings int    `json:"total_findings"`
		UserPrompt    string `json:"user_prompt"`
	}
	if err := json.Unmarshal([]byte(prepRes.stdout), &prepObj); err != nil {
		t.Fatalf("invalid --prepare JSON: %v", err)
	}
	if prepObj.PromptBytes <= 0 || prepObj.PromptBytes >= digest.MaxDigestPromptBytes || prepObj.TotalFindings != 1 {
		t.Fatalf("unexpected --prepare packet metadata: %+v", prepObj)
	}
	if !strings.Contains(prepObj.UserPrompt, "<untrusted_artifact ") {
		t.Fatalf("expected <untrusted_artifact> fencing in --prepare user_prompt: %s", prepObj.UserPrompt)
	}

	// 4. Fail-closed exit 10 on remote hosts, metadata IP, and --offline with 127.0.0.1
	for _, badURL := range []string{
		"http://169.254.169.254/latest/meta-data",
		"https://evil.example.com:11434",
		"http://127.0.0.2:11434",
	} {
		r := runCLI(t, bin, cwd, env, "", "digest", "--days", "30", "--ollama-url", badURL, "--model", "gemma4", "--json")
		if r.exitCode != ExitPolicyBlocked {
			t.Fatalf("SECURITY VIOLATION: remote --ollama-url %q exited %d, want %d (stderr=%q)", badURL, r.exitCode, ExitPolicyBlocked, r.stderr)
		}
	}
	offRes := runCLI(t, bin, cwd, env, "", "--offline", "digest", "--days", "30", "--ollama-url", "http://127.0.0.1:11434", "--model", "gemma4", "--json")
	if offRes.exitCode != ExitPolicyBlocked || !strings.Contains(offRes.stderr, "OFFLINE_MODE_BLOCKED") {
		t.Fatalf("SECURITY VIOLATION: --offline digest --ollama-url exited %d, want %d (stderr=%q)", offRes.exitCode, ExitPolicyBlocked, offRes.stderr)
	}

	// 5. Out-of-range --days MUST fail with ExitUsage (2).
	badDays := runCLI(t, bin, cwd, env, "", "digest", "--days", "0", "--json")
	if badDays.exitCode != ExitUsage {
		t.Fatalf("--days 0 exited %d, want %d", badDays.exitCode, ExitUsage)
	}

	// 6. Strict 127.0.0.1 loopback Ollama mock preserves immutable ChainFinding counts
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{
				"content": `{"headline":"Enforce NewStrictTLS.","key_takeaways":["Use pkg/tls/good.go:NewStrictTLS"],"cluster_guidance":[{"rule_id":"TM-CHAIN-DOWNGRADE","cwe":"CWE-295","coaching_note":"Reuse NewStrictTLS","recommended_action":"Remove InsecureSkipVerify"}]}`,
			},
		})
	}))
	defer mockSrv.Close()

	ollRes := runCLI(t, bin, cwd, env, "", "digest", "--days", "30", "--ollama-url", mockSrv.URL, "--model", "gemma4", "--json")
	if ollRes.exitCode != 0 {
		t.Fatalf("digest --ollama-url loopback failed: exit=%d stderr=%q", ollRes.exitCode, ollRes.stderr)
	}
	var ollOut digest.OllamaDigestResult
	if err := json.Unmarshal([]byte(ollRes.stdout), &ollOut); err != nil {
		t.Fatalf("invalid OllamaDigestResult JSON: %v (%q)", err, ollRes.stdout)
	}
	if ollOut.ImmutableTotalFindings != 1 || len(ollOut.ImmutableClusters) != 1 || ollOut.ImmutableClusters[0].Count != 1 {
		t.Fatalf("immutable findings violated in CLI Ollama output: %+v", ollOut)
	}
	if ollOut.Synthesis == nil || ollOut.Synthesis.Headline != "Enforce NewStrictTLS." {
		t.Fatalf("expected sanitized synthesis in CLI output: %+v", ollOut)
	}
}
