package lenses

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestSanitizeAuxiliaryField_PreservesBenignAndLabelsTruthfully(t *testing.T) {
	if got := sanitizeAuxiliaryField(""); got != "" {
		t.Fatalf("expected empty string preserved, got %q", got)
	}

	benign := []string{
		"src/components/SecurityBanner.tsx:renderAlert:42-67",
		"android/app/build.gradle.kts:42",
		"ios/App.xcodeproj/project.pbxproj:1234-1250",
		"pkg/lenses/batch.go:(*DefaultHostEvaluator).PrepareBatchWithOptions:105-120",
		"docs/plans/accepted/2026-12-26-coppermind-signal-hygiene-and-shift-left-rfc.md#L140-L166",
		"https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-12345",
	}
	for _, b := range benign {
		if got := sanitizeAuxiliaryField(b); got != b {
			t.Errorf("sanitizeAuxiliaryField mutated benign field %q -> %q", b, got)
		}
	}

	privKey := "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjE=\n" + "-----END " + "OPENSSH PRIVATE KEY-----"
	if got := sanitizeAuxiliaryField(privKey); got != "[REDACTED_PRIVATE_KEY]" {
		t.Errorf("expected [REDACTED_PRIVATE_KEY] for OpenSSH key, got %q", got)
	}

	pgpKey := "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\n" + "lQO+BF2X1234567890\n" + "-----END " + "PGP PRIVATE KEY BLOCK-----"
	if got := sanitizeAuxiliaryField(pgpKey); got != "[REDACTED_PRIVATE_KEY]" {
		t.Errorf("expected [REDACTED_PRIVATE_KEY] for PGP key, got %q", got)
	}

	highEntropy := "dGhpcy1pcy1hLWhpZ2gtZW50" + "cm9weS1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
	if got := sanitizeAuxiliaryField(highEntropy); got != "[REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Errorf("expected [REDACTED_HIGH_ENTROPY_SECRET] for raw high-entropy secret, got %q", got)
	}
}

func TestLenses_UnifiedAuxiliarySanitizationAcrossAllCallSites(t *testing.T) {
	highEntropy := "dGhpcy1pcy1hLWhpZ2gtZW50" + "cm9weS1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
	privKey := "-----BEGIN " + "EC PRIVATE KEY-----\n" + "MHcCAQEEIAbCdEfGhIjKlMnOpQrStUvWxYz\n" + "-----END " + "EC PRIVATE KEY-----"
	benignEntry := "src/components/AuthGate.tsx:handleLogin#L22-L48"
	benignURL := "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"

	// 1. batch.go (EntryPoint + SiblingInconsistency) & evaluator.go (Evidence + PoC + CheckedSurfaces)
	payloadObj := map[string]any{
		"findings": []map[string]any{
			{
				"lens":                  "systems-architect",
				"severity":              "medium",
				"category":              "hygiene",
				"entry_point":           benignEntry,
				"sibling_inconsistency": highEntropy,
				"summary":               "Benign entry point with high-entropy sibling",
				"evidence":              highEntropy,
				"poc":                   privKey,
			},
			{
				"lens":                  "drift-auditor",
				"severity":              "low",
				"category":              "hygiene",
				"entry_point":           privKey,
				"sibling_inconsistency": benignURL,
				"summary":               "Private key in entry point",
				"evidence":              benignURL,
				"poc":                   highEntropy,
			},
		},
		"checked_surfaces": []string{
			benignEntry,
			highEntropy,
			privKey,
		},
	}
	rawBytes, err := json.Marshal(payloadObj)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	resp, err := ParseAndSanitizeBatchHostFindings([]string{"systems-architect", "drift-auditor"}, string(rawBytes))
	if err != nil {
		t.Fatalf("ParseAndSanitizeBatchHostFindings failed: %v", err)
	}
	if len(resp.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(resp.Findings))
	}

	f0, f1 := resp.Findings[0], resp.Findings[1]
	if f0.EntryPoint != benignEntry {
		t.Errorf("batch f0.EntryPoint corrupted: %q", f0.EntryPoint)
	}
	if f0.SiblingInconsistency != "[REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Errorf("batch f0.SiblingInconsistency mislabeled: %q", f0.SiblingInconsistency)
	}
	if f0.Evidence != "[REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Errorf("evaluator f0.Evidence mislabeled: %q", f0.Evidence)
	}
	if f0.PoC != "[REDACTED_PRIVATE_KEY]" {
		t.Errorf("evaluator f0.PoC mislabeled: %q", f0.PoC)
	}
	if f1.EntryPoint != "[REDACTED_PRIVATE_KEY]" {
		t.Errorf("batch f1.EntryPoint mislabeled: %q", f1.EntryPoint)
	}
	if f1.SiblingInconsistency != benignURL {
		t.Errorf("batch f1.SiblingInconsistency corrupted: %q", f1.SiblingInconsistency)
	}
	if f1.Evidence != benignURL {
		t.Errorf("evaluator f1.Evidence corrupted: %q", f1.Evidence)
	}
	if f1.PoC != "[REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Errorf("evaluator f1.PoC mislabeled: %q", f1.PoC)
	}
	if len(resp.CheckedSurfaces) != 3 ||
		resp.CheckedSurfaces[0] != benignEntry ||
		resp.CheckedSurfaces[1] != "[REDACTED_HIGH_ENTROPY_SECRET]" ||
		resp.CheckedSurfaces[2] != "[REDACTED_PRIVATE_KEY]" {
		t.Errorf("evaluator CheckedSurfaces unexpected: %#v", resp.CheckedSurfaces)
	}

	// 2. delta.go (sanitizeVerifyFixField)
	if got := sanitizeVerifyFixField(highEntropy, MaxVerifyFixChars); got != "[REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Errorf("delta sanitizeVerifyFixField mislabeled high-entropy token: %q", got)
	}
	if got := sanitizeVerifyFixField(privKey, MaxVerifyFixChars); got != "[REDACTED_PRIVATE_KEY]" {
		t.Errorf("delta sanitizeVerifyFixField mislabeled private key: %q", got)
	}
	if got := sanitizeVerifyFixField(benignEntry, MaxVerifyFixChars); got != benignEntry {
		t.Errorf("delta sanitizeVerifyFixField corrupted benign entry point: %q", got)
	}

	// 3. consolidator.go (PrepareConsolidationWithScope)
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cons.db")
	rawStore, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("new sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = rawStore.Close() })
	embedder := embedding.NewLocalHashEmbedder(128)
	// Seed raw store directly (bypassing Manager's write validator) to verify consolidator defense-in-depth.
	for _, tc := range []struct {
		id, content string
	}{
		{"mem_benign", "commit decision bug fix architecture learning session " + benignEntry},
		{"mem_secret", highEntropy},
		{"mem_priv", privKey},
	} {
		vec, vErr := embedder.Embed(ctx, tc.content)
		if vErr != nil {
			t.Fatalf("embed %s: %v", tc.id, vErr)
		}
		node := &brain.MemoryNode{
			ID:              tc.id,
			Scope:           "bonjoski/demo",
			Category:        "learning",
			Content:         tc.content,
			Vector:          vec,
			AuthorityTier:   "TIER_3_EPISODIC",
			LifecycleStatus: "ACTIVE",
			CreatedAt:       time.Now().UTC(),
			UpdatedAt:       time.Now().UTC(),
		}
		if err := rawStore.Store(ctx, node); err != nil {
			t.Fatalf("seed %s: %v", tc.id, err)
		}
	}
	mgr := brain.NewManager(rawStore, embedder, scratchpad.NewMemoryScratchpad())
	ev, err := NewDefaultHostEvaluator(mgr, "testproj", DefaultConfig())
	if err != nil {
		t.Fatalf("new evaluator: %v", err)
	}

	normScope, err := scope.Normalize("bonjoski/demo")
	if err != nil {
		t.Fatalf("normalize scope: %v", err)
	}
	bundle, err := ev.PrepareConsolidationWithScope(ctx, mgr, "testproj", normScope, "", 10)
	if err != nil {
		t.Fatalf("PrepareConsolidationWithScope failed: %v", err)
	}
	if bundle.Skipped {
		t.Fatalf("expected non-skipped consolidation bundle, got skip_reason=%q", bundle.SkipReason)
	}
	if !strings.Contains(bundle.UserPrompt, benignEntry) {
		t.Errorf("consolidator prompt lost benign entry point: %s", bundle.UserPrompt)
	}
	if strings.Contains(bundle.UserPrompt, highEntropy) || !strings.Contains(bundle.UserPrompt, "[REDACTED_HIGH_ENTROPY_SECRET]") {
		t.Errorf("consolidator prompt mislabeled or leaked high-entropy token: %s", bundle.UserPrompt)
	}
	if strings.Contains(bundle.UserPrompt, "BEGIN EC PRIVATE KEY") || !strings.Contains(bundle.UserPrompt, "[REDACTED_PRIVATE_KEY]") {
		t.Errorf("consolidator prompt mislabeled or leaked private key: %s", bundle.UserPrompt)
	}
}

func TestEvaluator_SanitizesEntryPointAndSupportsExtendedFileLinePoC(t *testing.T) {
	akiaSample := "AKIA" + "IOSFODNN7EXAMPLE"
	ecKeySample := "-----BEGIN " + "EC PRIVATE KEY-----\\nMHcCAQEE\\n-----END " + "EC PRIVATE KEY-----"
	raw := `{
		"findings": [
			{
				"severity": "high",
				"category": "differential_auth",
				"entry_point": "pkg/foo.go:` + akiaSample + `",
				"sibling_inconsistency": "` + ecKeySample + `",
				"summary": "Unsanitized aux fields in parseAndSanitizeResponse",
				"poc": "Trigger in src/components/SecurityBanner.tsx:42-67 via malformed prop"
			},
			{
				"severity": "high",
				"category": "hygiene",
				"entry_point": "src/auth/session.ts:validateToken#L18-L44",
				"sibling_inconsistency": "android/app/build.gradle.kts:42",
				"summary": "Valid #L PoC preserved",
				"poc": "Trigger in src/auth/session.ts#L18-L44 with expired session token"
			}
		]
	}`
	resp, err := parseAndSanitizeResponse(raw)
	if err != nil {
		t.Fatalf("parseAndSanitizeResponse failed: %v", err)
	}
	if len(resp.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(resp.Findings))
	}
	f0, f1 := resp.Findings[0], resp.Findings[1]
	if strings.Contains(f0.EntryPoint, akiaSample) {
		t.Errorf("parseAndSanitizeResponse leaked AKIA key in EntryPoint: %q", f0.EntryPoint)
	}
	if f0.SiblingInconsistency != "[REDACTED_PRIVATE_KEY]" {
		t.Errorf("expected [REDACTED_PRIVATE_KEY] for EC private key, got %q", f0.SiblingInconsistency)
	}
	if f0.Severity != "high" || f0.UnverifiedPoC {
		t.Errorf("EnforcePoCGate falsely demoted .tsx:42-67 PoC: sev=%s unverified=%v", f0.Severity, f0.UnverifiedPoC)
	}
	if f1.EntryPoint != "src/auth/session.ts:validateToken#L18-L44" || f1.SiblingInconsistency != "android/app/build.gradle.kts:42" {
		t.Errorf("benign aux fields mutated: %q / %q", f1.EntryPoint, f1.SiblingInconsistency)
	}
	if !EnforcePoCGate(&f1) || f1.Severity != "high" || f1.UnverifiedPoC {
		t.Errorf("EnforcePoCGate falsely demoted #L18-L44 PoC: sev=%s unverified=%v", f1.Severity, f1.UnverifiedPoC)
	}
	if got := sanitizeRunes("abc\U000E0041def"); got != "abcdef" {
		t.Errorf("sanitizeRunes failed to strip Plane-14 tag rune: %q", got)
	}
}
