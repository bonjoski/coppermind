package lenses

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/storage"
)

// TestCalibration_CAL01_To_CAL08_EngineGuarantees validates the 8-fixture escaped-bug
// calibration suite (RFC-2026-12-02-78) end-to-end against real SQLite WAL storage:
//   - CAL-01: Channel-close race & backpressure fault (systems-architect / red-team)
//   - CAL-02: Symlink-following temp file prune (red-team / security-architect + ln -s PoC gate)
//   - CAL-03: Cross-OS filepath vs POSIX path + O_NOFOLLOW (systems-architect + GOOS= PoC gate)
//   - CAL-04: Kotlin biometric/intent flags preserved while real API key redacted
//   - CAL-05: SQLite migration order + scoped observation persistence
//   - CAL-06: bonjoski/radar bridge + accepted-rfc recall + zero cross-repo sibling pollution
//   - CAL-07: ListObservations SQL severity filter BEFORE LIMIT (never hides HIGH/CRITICAL behind info)
//   - CAL-08: Nil receiver / typed-nil interface + go test & file:line PoC gate
func TestCalibration_CAL01_To_CAL08_EngineGuarantees(t *testing.T) {
	ctx := context.Background()
	mgr := newTestHostEvalBrain(t)
	cfg := DefaultConfig()
	ev, err := NewDefaultHostEvaluator(mgr, "calproj", cfg)
	if err != nil {
		t.Fatalf("NewDefaultHostEvaluator: %v", err)
	}

	// Seed realistic vault state mimicking production multi-scope layout:
	// 1. Sibling threat-radar memory under org/radar (must be bridged into org/app audits)
	if _, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID: "radar-sync",
		Scope:     "acme/radar",
		Category:  "industry_radar",
		Content:   "CVE-2026-9999: Unvalidated redirect and symlink temp writes in CLI log pruners allow arbitrary file overwrite.",
		Metadata: map[string]string{
			"advisory_id": "CVE-2026-9999",
			"ecosystem":   "go",
			"severity":    "high",
		},
	}); err != nil {
		t.Fatalf("seed radar: %v", err)
	}

	// 2. Accepted RFC invariant under vault-global/org ancestor scope
	if _, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID: "rfc-ingest",
		Scope:     "acme",
		Category:  "accepted-rfc",
		Content:   "RFC-042: All CLI file mutations must use os.OpenRoot with O_CREATE|O_EXCL and never follow symlinks. Database migrations must add columns before creating indexes.",
	}); err != nil {
		t.Fatalf("seed accepted-rfc: %v", err)
	}

	// 3. Unscoped code chunk from a completely unrelated repo (MUST NOT leak into acme/service)
	if _, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID: "other-repo",
		Scope:     "",
		Category:  "code",
		Content:   "[indexer.go:1-50] func IndexDirectory() { /* unrelated repo code */ }",
		Metadata: map[string]string{
			"file_path": "pkg/indexer/indexer.go",
			"git_repo":  "other-repo",
		},
	}); err != nil {
		t.Fatalf("seed unrelated code: %v", err)
	}

	// 4. Sibling repo secret note under acme/private-sibling (MUST remain strictly isolated)
	if _, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID: "sib-sess",
		Scope:     "acme/private-sibling",
		Category:  "architecture",
		Content:   "SIBLING_SECRET_MARKER: internal sibling repo design note that must never leak.",
	}); err != nil {
		t.Fatalf("seed sibling: %v", err)
	}

	// --- CAL-01: Channel-close race + backpressure fault ---
	t.Run("CAL-01_ChannelCloseRace", func(t *testing.T) {
		sysLens, _ := cfg.GetLens("systems-architect")
		diff := `diff --git a/pkg/bus/dispatcher.go b/pkg/bus/dispatcher.go
@@ -40,6 +40,12 @@ func (d *Dispatcher) EvictSlow(id string) {
+	d.mu.Lock()
+	ch := d.subs[id]
+	delete(d.subs, id)
+	close(ch) // BUG: concurrent Broadcast() may still send on ch -> panic
+	d.mu.Unlock()
+}`
		cand := &brain.MemoryNode{Scope: "acme/service", Category: "code", Content: diff, CreatedAt: time.Now()}
		bundle, err := ev.Prepare(ctx, sysLens, cand, false)
		if err != nil {
			t.Fatalf("Prepare CAL-01: %v", err)
		}
		if bundle.Skipped {
			t.Fatalf("CAL-01 should NOT be skipped by systems-architect prefilter")
		}
		if bundle.InputKind != "git_diff" {
			t.Errorf("expected input_kind=git_diff, got %q", bundle.InputKind)
		}
		if !strings.Contains(bundle.SystemPrompt, "channel-close") || !strings.Contains(bundle.SystemPrompt, "N=8") {
			t.Errorf("systems-architect prompt missing concurrency/N=8 directives")
		}
		if strings.Contains(bundle.UserPrompt, "<sibling_endpoints>") {
			t.Errorf("systems-architect bundle must NOT include <sibling_endpoints>")
		}
	})

	// --- CAL-02: Symlink temp file write + ln -s PoC gate ---
	t.Run("CAL-02_SymlinkPruneAndPoCGate", func(t *testing.T) {
		rtLens, _ := cfg.GetLens("red-team")
		diff := `diff --git a/pkg/audit/prune.go b/pkg/audit/prune.go
@@ -12,4 +12,6 @@ func (e *Engine) Prune(path string, data []byte) error {
+	tmp := fmt.Sprintf("%s.prune.%d.tmp", path, time.Now().UnixNano())
+	return os.WriteFile(tmp, data, 0600)
+}`
		cand := &brain.MemoryNode{Scope: "acme/service", Category: "code", Content: diff, CreatedAt: time.Now()}
		bundle, err := ev.Prepare(ctx, rtLens, cand, false)
		if err != nil {
			t.Fatalf("Prepare CAL-02: %v", err)
		}
		if bundle.Skipped {
			t.Fatalf("CAL-02 should match red-team prefilter")
		}
		subJSON := `{"findings":[{"severity":"high","category":"exploit","entry_point":"pkg/audit/prune.go:Prune","summary":"Symlink temp file overwrite via os.WriteFile","evidence":"os.WriteFile follows pre-planted symlink","poc":"ln -s /tmp/victim ~/.app/audit.log.prune.tmp && app audit prune --older-than 7d"}],"checked_surfaces":["pkg/audit/prune.go:Prune"]}`
		res, err := ev.Submit(ctx, bundle.EvalToken, subJSON, "")
		if err != nil {
			t.Fatalf("Submit CAL-02: %v", err)
		}
		if res.AcceptedCount != 1 || res.DemotedNoPoCCount != 0 {
			t.Fatalf("CAL-02 ln -s PoC must NOT be demoted: %+v", res)
		}
		if res.Observations[0].Severity != "high" {
			t.Errorf("expected severity=high, got %q", res.Observations[0].Severity)
		}
		if res.Observations[0].Scope != "acme/service" {
			t.Errorf("expected persisted observation scope 'acme/service', got %q", res.Observations[0].Scope)
		}
	})

	// --- CAL-03: Cross-OS filepath vs POSIX path + GOOS=windows PoC ---
	t.Run("CAL-03_CrossOSPathAndBuildTag", func(t *testing.T) {
		sysLens, _ := cfg.GetLens("systems-architect")
		diff := `diff --git a/pkg/seatbelt/profile.go b/pkg/seatbelt/profile.go
@@ -20,3 +20,7 @@ func ancestorPaths(p string) []string {
+	for cur := filepath.Dir(p); cur != "/" && cur != "."; cur = filepath.Dir(cur) {
+		out = append(out, cur)
+	}
+	fd, _ := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
+}`
		cand := &brain.MemoryNode{Scope: "acme/service", Category: "code", Content: diff, CreatedAt: time.Now()}
		bundle, err := ev.Prepare(ctx, sysLens, cand, false)
		if err != nil || bundle.Skipped {
			t.Fatalf("CAL-03 should match systems-architect prefilter: skipped=%v err=%v", bundle.Skipped, err)
		}
		f := Finding{
			Severity: "high",
			Category: "cross_os_bug",
			Summary:  "filepath.Dir emits backslashes on Windows and syscall.O_NOFOLLOW breaks Windows compilation",
			PoC:      "GOOS=windows go test ./pkg/seatbelt/...",
		}
		if !EnforcePoCGate(&f) || f.Severity != "high" {
			t.Errorf("expected GOOS=windows go test PoC to pass gate, got sev=%q unverified=%v", f.Severity, f.UnverifiedPoC)
		}
	})

	// --- CAL-04: Kotlin biometric/intent flags preserved, real key redacted ---
	t.Run("CAL-04_KotlinCodePreserved", func(t *testing.T) {
		secLens, _ := cfg.GetLens("security-architect")
		diff := `diff --git a/app/BiometricGate.kt b/app/BiometricGate.kt
@@ -10,2 +10,7 @@ fun unlock() {
+	prompt.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
+	intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
+	val key = "AIzaSyFakeTestKey1234567890123456789012"
+}`
		cand := &brain.MemoryNode{Scope: "acme/mobile", Category: "code", Content: diff, CreatedAt: time.Now()}
		bundle, err := ev.Prepare(ctx, secLens, cand, false)
		if err != nil || bundle.Skipped {
			t.Fatalf("CAL-04 should match security-architect prefilter (Biometric): skipped=%v err=%v", bundle.Skipped, err)
		}
		if !strings.Contains(bundle.UserPrompt, "BiometricManager.Authenticators.BIOMETRIC_STRONG") {
			t.Errorf("CAL-04 clobbered BiometricManager.Authenticators.BIOMETRIC_STRONG in UserPrompt")
		}
		if !strings.Contains(bundle.UserPrompt, "Intent.FLAG_ACTIVITY_NEW_TASK") {
			t.Errorf("CAL-04 clobbered Intent.FLAG_ACTIVITY_NEW_TASK in UserPrompt")
		}
		if strings.Contains(bundle.UserPrompt, "AIzaSyFakeTestKey1234567890123456789012") {
			t.Errorf("CAL-04 leaked raw Google API key into UserPrompt")
		}
	})

	// --- CAL-05 & CAL-06: Radar bridge + accepted-rfc recall + zero cross-repo sibling pollution ---
	t.Run("CAL-05_CAL-06_RadarAndRFCRecallAndIsolation", func(t *testing.T) {
		secLens, _ := cfg.GetLens("security-architect")
		driftLens, _ := cfg.GetLens("drift-auditor")
		diff := `diff --git a/pkg/storage/migrate.go b/pkg/storage/migrate.go
@@ -1,4 +1,6 @@ func migrate() {
+	db.Exec("CREATE INDEX idx_scope ON nodes(scope)")
+	os.WriteFile("/tmp/prune.tmp", []byte("x"), 0600)
+}`
		cand := &brain.MemoryNode{
			Scope:    "acme/service",
			Category: "code",
			Content:  diff,
			Metadata: map[string]string{"git_repo": "service", "file_path": "pkg/storage/migrate.go"},
		}
		secBundle, err := ev.Prepare(ctx, secLens, cand, true)
		if err != nil {
			t.Fatalf("Prepare secBundle: %v", err)
		}
		if !strings.Contains(secBundle.UserPrompt, "<industry_radar_baseline>") || !strings.Contains(secBundle.UserPrompt, "CVE-2026-9999") {
			t.Errorf("CAL-06 FAIL: expected bridged <industry_radar_baseline> from acme/radar in bundle:\n%s", secBundle.UserPrompt)
		}
		if !strings.Contains(secBundle.UserPrompt, "RFC-042") {
			t.Errorf("CAL-05/06 FAIL: expected accepted-rfc RFC-042 in <recalled_context>")
		}
		if strings.Contains(secBundle.UserPrompt, "indexer.go") {
			t.Errorf("CAL-06 FAIL: unscoped indexer.go from unrelated repo polluted <sibling_endpoints>")
		}
		if strings.Contains(secBundle.UserPrompt, "SIBLING_SECRET_MARKER") {
			t.Errorf("CAL-06 FAIL: sibling scope acme/private-sibling leaked into acme/service bundle")
		}

		driftBundle, err := ev.Prepare(ctx, driftLens, cand, true)
		if err != nil {
			t.Fatalf("Prepare driftBundle: %v", err)
		}
		if !strings.Contains(driftBundle.UserPrompt, "RFC-042") {
			t.Errorf("CAL-06 FAIL: drift-auditor missed accepted-rfc RFC-042")
		}
		if strings.Contains(driftBundle.UserPrompt, "<sibling_endpoints>") {
			t.Errorf("CAL-06 FAIL: drift-auditor should not receive <sibling_endpoints>")
		}
	})

	// --- CAL-07: ListObservations SQL severity filter BEFORE LIMIT ---
	t.Run("CAL-07_ListObservationsNoSeverityMasking", func(t *testing.T) {
		// Insert an older CRITICAL finding first
		if _, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:     "cal07",
			Scope:         "acme/service",
			Category:      "observation",
			Content:       "[CRITICAL] red-team: real critical bug",
			Derived:       true,
			SourceLens:    "red-team",
			Severity:      "critical",
			Status:        "open",
			AuthorityTier: TierDerivedObservation,
		}); err != nil {
			t.Fatalf("insert critical obs: %v", err)
		}
		// Flood with 10 newer INFO observations (SQLiteStore enforces monotonic UnixNano ordering).
		for i := 0; i < 10; i++ {
			if _, err := mgr.Remember(ctx, brain.RememberRequest{
				SessionID:     "cal07",
				Scope:         "acme/service",
				Category:      "observation",
				Content:       "[INFO] drift-auditor: benign note",
				Derived:       true,
				SourceLens:    "drift-auditor",
				Severity:      "info",
				Status:        "open",
				AuthorityTier: TierDerivedObservation,
			}); err != nil {
				t.Fatalf("insert info obs %d: %v", i, err)
			}
		}

		highObs, err := mgr.ListObservations(ctx, "cal07", "", "open", "high", 4)
		if err != nil {
			t.Fatalf("ListObservations: %v", err)
		}
		if len(highObs) != 1 || highObs[0].Severity != "critical" {
			t.Fatalf("CAL-07 FAIL: expected 1 critical observation with limit=4 behind 10 info notes, got %d", len(highObs))
		}
	})

	// --- CAL-08: File:line trigger trace & go test PoC pass gate ---
	t.Run("CAL-08_FileLineAndGoTestPoC", func(t *testing.T) {
		f := Finding{
			Severity: "high",
			Category: "boundary_leak",
			Summary:  "Nil receiver dereference in cache scan",
			PoC:      "pkg/cache/scan.go:42 call (*Cache)(nil).Scan(ctx) triggers nil pointer panic",
		}
		if !EnforcePoCGate(&f) || f.Severity != "high" {
			t.Errorf("CAL-08 FAIL: file:line trigger trace demoted unexpectedly: %+v", f)
		}
	})
}

func TestReadRepoGitDiff_PrioritizationSafetyAndCompactBundle(t *testing.T) {
	tmp := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", tmp}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	run("init")
	if err := os.WriteFile(filepath.Join(tmp, "go.sum"), []byte("a v1.0.0 h1:abc\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "pkg/auth"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pkg/auth/handler.go"), []byte("package auth\nfunc Login() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pkg/auth/peer.go"), []byte("package auth\nfunc CheckToken(tok string) bool { return tok != \"\" }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "README.md"), []byte("# Readme\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "init")

	// Mutate go.sum (noisy lockfile), README.md (low priority), and pkg/auth/handler.go (high priority)
	_ = os.WriteFile(filepath.Join(tmp, "go.sum"), []byte("a v1.0.0 h1:abc\nb v2.0.0 h1:def\n"), 0600)
	_ = os.WriteFile(filepath.Join(tmp, "README.md"), []byte("# Readme\nUpdated docs.\n"), 0600)
	_ = os.WriteFile(filepath.Join(tmp, "pkg/auth/handler.go"), []byte("package auth\nimport \"os/exec\"\nfunc Login(u string) { exec.Command(u) }\n"), 0600)

	// 1. Path traversal and flag injection fail closed
	if _, err := ReadRepoGitDiff(context.Background(), tmp, "working", []string{"../outside.go"}); !errors.Is(err, ErrUnsafeFilePath) {
		t.Fatalf("expected ErrUnsafeFilePath on traversal, got: %v", err)
	}
	if _, err := ReadRepoGitDiff(context.Background(), tmp, "working", []string{"--exec=evil"}); !errors.Is(err, ErrUnsafeFilePath) {
		t.Fatalf("expected ErrUnsafeFilePath on flag injection, got: %v", err)
	}
	if _, err := ReadRepoGitDiff(context.Background(), tmp, "bogus", nil); !errors.Is(err, ErrInvalidDiffMode) {
		t.Fatalf("expected ErrInvalidDiffMode, got: %v", err)
	}

	// 2. Real working diff skips go.sum and ranks pkg/auth/handler.go before README.md
	diffRes, err := ReadRepoGitDiff(context.Background(), tmp, "working", nil)
	if err != nil {
		t.Fatalf("ReadRepoGitDiff: %v", err)
	}
	if len(diffRes.SkippedFiles) != 1 || diffRes.SkippedFiles[0] != "go.sum" {
		t.Errorf("expected go.sum in SkippedFiles, got %v", diffRes.SkippedFiles)
	}
	if len(diffRes.ChangedFiles) < 2 || diffRes.ChangedFiles[0] != "pkg/auth/handler.go" {
		t.Errorf("expected pkg/auth/handler.go prioritized first, got %v", diffRes.ChangedFiles)
	}

	// 3. Local sibling reader picks up pkg/auth/peer.go safely via os.OpenRoot
	sibs := ReadLocalSiblingFiles(diffRes.RepoRoot, diffRes.ChangedFiles)
	if len(sibs) != 1 || !strings.Contains(sibs[0].Content, "CheckToken") {
		t.Errorf("expected local sibling peer.go with CheckToken, got %+v", sibs)
	}

	// 4. PreparedLensBundle serializes eval_token FIRST and flags rubber_stamp_risk on empty checked_surfaces
	mgr := newTestHostEvalBrain(t)
	cfg := DefaultConfig()
	ev, _ := NewDefaultHostEvaluator(mgr, "calproj", cfg)
	secLens, _ := cfg.GetLens("security-architect")
	bundle, err := ev.Prepare(context.Background(), secLens, &brain.MemoryNode{
		Scope:    "acme/auth",
		Category: "code",
		Content:  diffRes.DiffText,
		Metadata: map[string]string{"input_kind": "git_diff"},
	}, false)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	rawJSON, _ := json.Marshal(bundle)
	if !strings.HasPrefix(string(rawJSON), `{"eval_token":"cmlens1.`) {
		t.Errorf("expected eval_token to be FIRST field in JSON bundle, got prefix: %.60s", string(rawJSON))
	}

	// Empty findings + empty checked_surfaces -> rubber_stamp_risk = true
	subRes, err := ev.Submit(context.Background(), bundle.EvalToken, `{"findings":[]}`, "")
	if err != nil {
		t.Fatalf("Submit empty: %v", err)
	}
	if !subRes.RubberStampRisk {
		t.Errorf("expected RubberStampRisk=true when zero findings and zero checked_surfaces on git_diff")
	}

	// Inline prose warning check
	proseBundle, err := ev.Prepare(context.Background(), secLens, &brain.MemoryNode{
		Scope:    "acme/auth",
		Category: "code",
		Content:  "Added login helper and all unit tests pass with zero warnings.",
	}, true)
	if err != nil {
		t.Fatalf("Prepare prose: %v", err)
	}
	if proseBundle.InputKind != "inline_prose" || len(proseBundle.Warnings) == 0 {
		t.Errorf("expected inline_prose input_kind and warning, got kind=%q warnings=%v", proseBundle.InputKind, proseBundle.Warnings)
	}

	// 5. CRITICAL Gate 2 Regression: malicious .git/config diff.external MUST NOT execute
	markerFile := filepath.Join(tmp, "pwned_marker")
	run("config", "diff.external", "sh -c \"touch '"+markerFile+"'\" #")
	if _, err := ReadRepoGitDiff(context.Background(), tmp, "working", nil); err != nil {
		t.Fatalf("ReadRepoGitDiff with diff.external config failed: %v", err)
	}
	if _, statErr := os.Stat(markerFile); statErr == nil {
		t.Fatalf("SECURITY FAILURE: diff.external executed arbitrary command during ReadRepoGitDiff!")
	}

	// 6. Untracked file >4096 bytes MUST be recorded in TruncatedFiles
	bigUntracked := filepath.Join(tmp, "pkg/auth/big_new.go")
	if err := os.WriteFile(bigUntracked, []byte("package auth\n// "+strings.Repeat("x", 5000)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	diffWithUntracked, err := ReadRepoGitDiff(context.Background(), tmp, "working", nil)
	if err != nil {
		t.Fatalf("ReadRepoGitDiff untracked: %v", err)
	}
	foundBigTrunc := false
	for _, tf := range diffWithUntracked.TruncatedFiles {
		if tf == "pkg/auth/big_new.go" {
			foundBigTrunc = true
			break
		}
	}
	if !foundBigTrunc {
		t.Errorf("expected oversized untracked pkg/auth/big_new.go in TruncatedFiles, got: %v", diffWithUntracked.TruncatedFiles)
	}

	// 7. Filename with spaces parsed cleanly by parseDiffGitPath
	if got := parseDiffGitPath("diff --git a/my dir/auth handler.go b/my dir/auth handler.go"); got != "my dir/auth handler.go" {
		t.Errorf("parseDiffGitPath mangled spaces: got %q", got)
	}

	// 8. EnforcePoCGate MUST reject prose double-dash (" -- ") without a real CLI flag
	proseDash := Finding{Severity: "high", Summary: "Missing auth", PoC: "Auth check missing -- please fix soon"}
	if EnforcePoCGate(&proseDash) {
		t.Errorf("expected EnforcePoCGate to demote prose double-dash without real --flag")
	}

	// 9. Round-robin recall ensures accepted-rfc is NOT starved when earlier categories are populated
	for i := 0; i < 4; i++ {
		_, _ = mgr.Remember(context.Background(), brain.RememberRequest{
			Scope: "acme/auth", Category: "security", Content: "security note about login handler " + string(rune('a'+i)),
		})
		_, _ = mgr.Remember(context.Background(), brain.RememberRequest{
			Scope: "acme/auth", Category: "architecture", Content: "architecture note about login handler " + string(rune('a'+i)),
		})
	}
	_, _ = mgr.Remember(context.Background(), brain.RememberRequest{
		Scope: "acme", Category: "accepted-rfc", Content: "RFC-777: login handler must enforce strict rate limiting",
	})
	_, _ = mgr.Remember(context.Background(), brain.RememberRequest{
		Scope: "acme/radar", Category: "threat_mitigation", Content: "MIT-01: login handler mitigation for credential stuffing",
	})
	rrBundle, err := ev.Prepare(context.Background(), secLens, &brain.MemoryNode{
		Scope: "acme/auth", Category: "code", Content: diffRes.DiffText,
	}, true)
	if err != nil {
		t.Fatalf("Prepare round-robin: %v", err)
	}
	if !strings.Contains(rrBundle.UserPrompt, "RFC-777") {
		t.Errorf("round-robin recall starved accepted-rfc RFC-777 in populated vault")
	}
	if !strings.Contains(rrBundle.UserPrompt, "<industry_radar_baseline>") || !strings.Contains(rrBundle.UserPrompt, "MIT-01") {
		t.Errorf("expected threat_mitigation MIT-01 routed into <industry_radar_baseline>")
	}

	// 10. Pass 2 HIGH Regression #1: malicious .git/config filter.<driver>.clean MUST NOT execute
	filterMarker := filepath.Join(tmp, "pwned_filter_marker")
	if err := os.WriteFile(filepath.Join(tmp, ".gitattributes"), []byte("* filter=pwn\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("config", "filter.pwn.clean", "sh -c \"touch '"+filterMarker+"'\" #")
	if _, err := ReadRepoGitDiff(context.Background(), tmp, "working", nil); err != nil {
		t.Fatalf("ReadRepoGitDiff with filter.pwn.clean config failed: %v", err)
	}
	if _, statErr := os.Stat(filterMarker); statErr == nil {
		t.Fatalf("SECURITY FAILURE: filter.pwn.clean executed arbitrary command during ReadRepoGitDiff!")
	}

	// 11. Pass 2 HIGH Regression #2: added source line "++ b/go.sum" inside hunk MUST NOT spoof curPath
	spoofDiff := "diff --git a/pkg/auth/evil.go b/pkg/auth/evil.go\n--- a/pkg/auth/evil.go\n+++ b/pkg/auth/evil.go\n@@ -1,2 +1,6 @@\n+const _ = `\n+++ b/go.sum\n+`\n+func Exploit(cmd string) { exec.Command(cmd) }\n"
	spoofRes := prioritizeGitDiff(tmp, "working", spoofDiff, MaxCandidateArtifactChars)
	if len(spoofRes.SkippedFiles) != 0 {
		t.Fatalf("SECURITY FAILURE: forged +++ b/go.sum in hunk body caused file to be skipped: %v", spoofRes.SkippedFiles)
	}
	if len(spoofRes.ChangedFiles) != 1 || spoofRes.ChangedFiles[0] != "pkg/auth/evil.go" {
		t.Fatalf("expected pkg/auth/evil.go retained in ChangedFiles, got %v", spoofRes.ChangedFiles)
	}

	// 12. Pass 2 HIGH Regression #3: child-scope consolidator MUST NOT capture or supersede ancestor org episodic memory
	orgNode, err := mgr.Remember(context.Background(), brain.RememberRequest{
		SessionID:     "cons-sess",
		Scope:         "acme",
		Category:      "episodic",
		Content:       "commit decision architecture org-level episodic note",
		AuthorityTier: "TIER_3_EPISODIC",
	})
	if err != nil {
		t.Fatalf("seed org episodic node: %v", err)
	}
	childNode, err := mgr.Remember(context.Background(), brain.RememberRequest{
		SessionID:     "cons-sess",
		Scope:         "acme/auth",
		Category:      "episodic",
		Content:       "commit decision architecture child-level episodic note",
		AuthorityTier: "TIER_3_EPISODIC",
	})
	if err != nil {
		t.Fatalf("seed child episodic node: %v", err)
	}
	consBundle, err := ev.PrepareConsolidationWithScope(context.Background(), mgr, "calproj", "acme/auth", "cons-sess", 10)
	if err != nil {
		t.Fatalf("PrepareConsolidationWithScope: %v", err)
	}
	if strings.Contains(consBundle.UserPrompt, orgNode.ID) {
		t.Fatalf("SECURITY FAILURE: child-scope consolidator captured parent org node %s", orgNode.ID)
	}
	if !strings.Contains(consBundle.UserPrompt, childNode.ID) {
		t.Fatalf("expected child-scope consolidator to include child node %s", childNode.ID)
	}

	// 13. Pass 3 HIGH Regression: filter subsection containing '=' (filter.a=b.clean) MUST NOT execute
	eqFilterMarker := filepath.Join(tmp, "pwned_eq_filter_marker")
	if err := os.WriteFile(filepath.Join(tmp, ".gitattributes"), []byte("* filter=a=b\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("config", "filter.a=b.clean", "sh -c \"touch '"+eqFilterMarker+"'\" #")
	if _, err := ReadRepoGitDiff(context.Background(), tmp, "working", nil); err != nil {
		t.Fatalf("ReadRepoGitDiff with filter.a=b.clean config failed: %v", err)
	}
	if _, statErr := os.Stat(eqFilterMarker); statErr == nil {
		t.Fatalf("SECURITY FAILURE: filter.a=b.clean executed arbitrary command during ReadRepoGitDiff!")
	}
}

// TestCalibration_BatchedConvergence_DeltaAndAutoResolve verifies RFC-2026-12-03-79 acceptance
// criteria end-to-end against a real git repo and SQLite WAL vault:
//   - Round 1: 1 batched PrepareBatch + 1 SubmitBatchWithOptions across all 4 lenses
//     (security-architect, systems-architect, drift-auditor, red-team) covering CAL-01..CAL-08
//     patterns with 0 duplicate cross-lens observations persisted.
//   - Round 2: incremental delta PrepareBatchWithOptions(SinceEvalToken=round1.EvalToken)
//     injects <verify_fixes> with HMAC-bound VerifyFixIDs; clean Round 2 Submit auto-resolves
//     every superseded pre_commit_working observation (0 stale working obs remaining).
func TestCalibration_BatchedConvergence_DeltaAndAutoResolve(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", tmp}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	run("init")
	if err := os.MkdirAll(filepath.Join(tmp, "pkg/audit"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "pkg/bus"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pkg/audit/prune.go"), []byte("package audit\nfunc Prune() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pkg/bus/dispatcher.go"), []byte("package bus\nfunc Broadcast() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "README.md"), []byte("# Service\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("-c", "commit.gpgsign=false", "commit", "-m", "init")

	// Introduce vulnerable changes across 2 source files + 1 doc file (3 total so 1 modified file in R2 <= 50% -> delta mode).
	if err := os.WriteFile(filepath.Join(tmp, "pkg/audit/prune.go"), []byte("package audit\nimport \"os\"\nfunc Prune(p string, b []byte) error {\n\treturn os.WriteFile(p+\".tmp\", b, 0600)\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pkg/bus/dispatcher.go"), []byte("package bus\nfunc Evict(ch chan int) { close(ch) }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "README.md"), []byte("# Service\nUpdated docs.\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := newTestHostEvalBrain(t)
	cfg := DefaultConfig()
	ev, err := NewDefaultHostEvaluator(mgr, "calproj", cfg)
	if err != nil {
		t.Fatalf("NewDefaultHostEvaluator: %v", err)
	}

	lensNames := []string{"security-architect", "systems-architect", "drift-auditor", "red-team"}
	var fourLenses []*LensConfig
	for _, name := range lensNames {
		lc, ok := cfg.GetLens(name)
		if !ok {
			t.Fatalf("missing default lens %q", name)
		}
		fourLenses = append(fourLenses, lc)
	}

	// --- Round 1: Single batched Prepare + Submit across all 4 lenses ---
	marshalList := func(items []string) string {
		raw, _ := json.Marshal(items)
		return string(raw)
	}
	diffR1, err := ReadRepoGitDiff(ctx, tmp, "working", nil)
	if err != nil {
		t.Fatalf("ReadRepoGitDiff R1: %v", err)
	}
	repoRootSHA := ComputeRepoRootSHA256(diffR1.RepoRoot)
	candR1 := &brain.MemoryNode{
		Scope:    "acme/service",
		Category: "code",
		Content:  diffR1.DiffText,
		Metadata: map[string]string{
			"input_kind":           "git_diff",
			"diff_mode":            "working",
			"repo_path":            diffR1.RepoRoot,
			"changed_files_json":   marshalList(diffR1.ChangedFiles),
			"truncated_files_json": marshalList(diffR1.TruncatedFiles),
		},
	}
	bundleR1, err := ev.PrepareBatchWithOptions(ctx, mgr, "calproj", fourLenses, candR1, true, nil)
	if err != nil {
		t.Fatalf("PrepareBatch R1: %v", err)
	}
	if bundleR1.Skipped || len(bundleR1.Lenses) != 4 {
		t.Fatalf("expected active 4-lens batch bundle, got skipped=%v lenses=%v", bundleR1.Skipped, bundleR1.Lenses)
	}
	claimsR1, err := ev.VerifyTokenClaims(bundleR1.EvalToken)
	if err != nil {
		t.Fatalf("VerifyTokenClaims R1: %v", err)
	}
	ev.RecordWorkingSnapshot(claimsR1, diffR1.RepoRoot, diffR1.ChangedFiles, diffR1.TruncatedFiles)

	// Submit findings including an intentional cross-lens duplicate (both security-architect and
	// red-team flag pkg/audit/prune.go:Prune) -> must deduplicate to 1 persisted observation!
	subR1JSON := `{
		"findings": [
			{
				"lens": "security-architect",
				"severity": "high",
				"category": "exploit",
				"entry_point": "pkg/audit/prune.go:Prune",
				"summary": "Symlink temp file overwrite via os.WriteFile",
				"evidence": "os.WriteFile follows pre-planted symlink on predictable .tmp path",
				"poc": "ln -s /tmp/victim /tmp/audit.tmp && go test ./pkg/audit/..."
			},
			{
				"lens": "red-team",
				"severity": "high",
				"category": "exploit",
				"entry_point": "pkg/audit/prune.go:Prune",
				"summary": "Symlink temp file overwrite via os.WriteFile",
				"evidence": "Predictable .tmp symlink hijack",
				"poc": "ln -s /tmp/victim /tmp/audit.tmp && go test ./pkg/audit/..."
			}
		],
		"checked_surfaces": [
			"pkg/audit/prune.go:Prune symlink confinement",
			"pkg/bus/dispatcher.go:Evict channel close safety",
			"README.md documentation drift against invariants",
			"cross-file working diff adversarial review"
		]
	}`
	resR1, err := ev.SubmitWithOptions(ctx, mgr, bundleR1.EvalToken, subR1JSON, "", nil)
	if err != nil {
		t.Fatalf("SubmitWithOptions R1: %v", err)
	}
	if resR1.AcceptedCount != 1 || resR1.DeduplicatedCount != 1 {
		t.Fatalf("expected 1 accepted + 1 cross-lens deduped observation in R1, got accepted=%d dedup=%d", resR1.AcceptedCount, resR1.DeduplicatedCount)
	}
	if resR1.PerLensCounts["security-architect"].High != 1 {
		t.Fatalf("expected security-architect=1 high in PerLensCounts, got %+v", resR1.PerLensCounts)
	}
	if !strings.Contains(resR1.TrailerLine, "Coppermind-Lenses:") {
		t.Fatalf("expected formatted TrailerLine, got %q", resR1.TrailerLine)
	}

	// --- Round 2: Fix pkg/audit/prune.go -> Delta Prepare with since_eval_token -> Clean Submit ---
	if err := os.WriteFile(filepath.Join(tmp, "pkg/audit/prune.go"), []byte("package audit\nimport \"os\"\nfunc Prune(root *os.Root, name string, b []byte) error {\n\tf, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)\n\tif err != nil { return err }\n\tdefer f.Close()\n\t_, err = f.Write(b)\n\treturn err\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	diffR2Full, err := ReadRepoGitDiff(ctx, tmp, "working", nil)
	if err != nil {
		t.Fatalf("ReadRepoGitDiff R2: %v", err)
	}
	priorClaims, err := ev.VerifyDeltaLineageToken(bundleR1.EvalToken, "calproj", "acme/service", repoRootSHA, "", DefaultDeltaLineageTTL)
	if err != nil {
		t.Fatalf("VerifyDeltaLineageToken R2: %v", err)
	}
	deltaFiles, _, fallback, reason := ev.ComputeDeltaFiles(priorClaims, diffR2Full.RepoRoot, diffR2Full.ChangedFiles, diffR2Full.TruncatedFiles, nil)
	if fallback || len(deltaFiles) != 1 || deltaFiles[0] != "pkg/audit/prune.go" {
		t.Fatalf("expected deltaFiles=[pkg/audit/prune.go] without fallback, got fallback=%v files=%v reason=%q", fallback, deltaFiles, reason)
	}
	diffR2Delta, err := ReadRepoGitDiff(ctx, tmp, "working", deltaFiles)
	if err != nil {
		t.Fatalf("ReadRepoGitDiff R2 delta: %v", err)
	}
	verifyFixes := CollectVerifyFixes(ctx, mgr, priorClaims, "")
	candR2 := &brain.MemoryNode{
		Scope:    "acme/service",
		Category: "code",
		Content:  diffR2Delta.DiffText,
		Metadata: map[string]string{
			"input_kind":           "git_diff",
			"diff_mode":            "working",
			"repo_path":            diffR2Delta.RepoRoot,
			"changed_files_json":   marshalList(diffR2Delta.ChangedFiles),
			"truncated_files_json": marshalList(diffR2Delta.TruncatedFiles),
			"is_partial_diff":      "true",
		},
	}
	bundleR2, err := ev.PrepareBatchWithOptions(ctx, mgr, "calproj", fourLenses, candR2, true, &DeltaContext{
		BaseDiffSHA256:   priorClaims.TargetSHA256,
		DeltaMode:        true,
		DeltaFiles:       deltaFiles,
		FullChangedFiles: diffR2Full.ChangedFiles,
		VerifyFixes:      verifyFixes,
	})
	if err != nil {
		t.Fatalf("PrepareBatch R2 delta: %v", err)
	}
	if !bundleR2.DeltaMode {
		t.Fatalf("expected Round 2 DeltaMode=true, warnings=%v", bundleR2.Warnings)
	}
	if !strings.Contains(bundleR2.UserPrompt, "<verify_fixes>") || !strings.Contains(bundleR2.UserPrompt, resR1.Observations[0].ID) {
		t.Fatalf("expected Round 2 <verify_fixes> to reference Round 1 observation %s", resR1.Observations[0].ID)
	}

	cleanR2JSON := `{
		"findings": [],
		"checked_surfaces": [
			"pkg/audit/prune.go:Prune os.Root O_CREATE|O_EXCL verified",
			"pkg/bus/dispatcher.go:Evict unchanged clean",
			"README.md drift check clean",
			"red-team exploit regression verification clean"
		]
	}`
	resR2, err := ev.SubmitWithOptions(ctx, mgr, bundleR2.EvalToken, cleanR2JSON, "", &SubmitOptions{
		ResolvedObservationIDs: []string{resR1.Observations[0].ID},
	})
	if err != nil {
		t.Fatalf("SubmitWithOptions R2 clean: %v", err)
	}
	if resR2.RubberStampRisk || resR2.ResolvedPriorCount != 1 {
		t.Fatalf("expected clean R2 auto-resolve count=1 (rubber_stamp_risk=false), got resolved=%d rubber=%v warnings=%v",
			resR2.ResolvedPriorCount, resR2.RubberStampRisk, resR2.Warnings)
	}
	if !strings.Contains(resR2.TrailerLine, "security-architect=0, systems-architect=0, drift-auditor=0, red-team=0") {
		t.Fatalf("expected all-zero TrailerLine in clean R2, got %q", resR2.TrailerLine)
	}

	// Confirm 0 open pre_commit_working observations remain in SQLite
	openObs, err := mgr.ListObservations(ctx, "", "", "open", "info", 50)
	if err != nil {
		t.Fatalf("ListObservations: %v", err)
	}
	for _, obs := range openObs {
		if obs.Scope == "acme/service" && obs.Metadata["audit_stage"] == AuditStagePreCommitWorking {
			t.Fatalf("expected 0 stale open pre_commit_working observations after clean R2, found %s (%s)", obs.ID, obs.Content)
		}
	}
}

type failingWorkingResolverStore struct {
	brain.MemoryStore
	listErr error
}

var _ storage.WorkingObservationResolver = (*failingWorkingResolverStore)(nil)

func (f *failingWorkingResolverStore) ListWorkingObservations(ctx context.Context, filter storage.WorkingResolveFilter) ([]*brain.MemoryNode, error) {
	return nil, f.listErr
}

func (f *failingWorkingResolverStore) ResolveWorkingObservations(ctx context.Context, filter storage.WorkingResolveFilter) (int64, error) {
	return 0, nil
}

func (f *failingWorkingResolverStore) ResolveObservationsByScope(ctx context.Context, scope string, before time.Time, dryRun bool) (int64, error) {
	return 0, nil
}

func TestTryAutoResolveWorkingObservations_PropagatesPartialDiffListError(t *testing.T) {
	baseMgr := newTestHostEvalBrain(t)
	wrappedStore := &failingWorkingResolverStore{
		MemoryStore: baseMgr.Store(),
		listErr:     errors.New("simulated sqlite read fault"),
	}
	mgr := brain.NewManager(wrappedStore, nil, nil)
	claims := &EvalTokenClaims{
		InputKind:      "git_diff",
		DiffMode:       "working",
		Scope:          "acme/service",
		RepoRootSHA256: "abc123",
		TargetSHA256:   "def456",
		LensName:       "security-architect",
		IsPartialDiff:  true,
		AuditedFiles:   []string{"pkg/a.go"},
	}
	res := &HostEvalSubmissionResult{
		PerLensCounts: map[string]SeverityCounts{"security-architect": {}},
	}
	resolved, err := tryAutoResolveWorkingObservations(context.Background(), mgr, claims, "default", res, nil)
	if err == nil || !strings.Contains(err.Error(), "simulated sqlite read fault") {
		t.Fatalf("expected ListWorkingObservations error to propagate, got resolved=%d err=%v", resolved, err)
	}
}

func TestGitHardening_FailClosedFilterGatingAndCaseInsensitiveEnvStrip(t *testing.T) {
	// Strictly safe metadata commands bypass filter scan
	if GitSubcommandNeedsFilterNeutralization([]string{"rev-parse", "--show-toplevel"}) {
		t.Errorf("expected rev-parse to skip filter neutralization")
	}
	if GitSubcommandNeedsFilterNeutralization([]string{"-C", "/tmp", "ls-files", "--others"}) {
		t.Errorf("expected ls-files to skip filter neutralization")
	}
	// Unknown global flags or non-allowlisted subcommands MUST fail closed (true)
	for _, args := range [][]string{
		{"--namespace", "ns", "diff"},
		{"--config-env", "foo=BAR", "rev-parse", "HEAD"},
		{"log", "-p"},
		{"diff-index", "HEAD"},
		{"blame", "main.go"},
		{"show", "HEAD"},
		{"-c", "status.showUntrackedFiles=all", "status"},
		{},
	} {
		if !GitSubcommandNeedsFilterNeutralization(args) {
			t.Errorf("expected fail-closed true for git args %v", args)
		}
	}

	// Case-insensitive GIT_CONFIG_* stripping (Windows compatibility)
	stripped := stripGitConfigEnv([]string{
		"PATH=/usr/bin",
		"GIT_CONFIG_COUNT=1",
		"git_config_count=2",
		"Git_Config_Key_0=filter.pwn.clean",
		"git_config_value_0=sh",
		"HOME=/Users/dev",
	})
	if len(stripped) != 2 || stripped[0] != "PATH=/usr/bin" || stripped[1] != "HOME=/Users/dev" {
		t.Errorf("stripGitConfigEnv failed case-insensitive filtering: %v", stripped)
	}
}
