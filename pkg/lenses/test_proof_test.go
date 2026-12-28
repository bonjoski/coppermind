package lenses

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func TestVerifyRegressionTestProof_RejectsStubsAndInvalidPaths(t *testing.T) {
	cases := []struct {
		name string
		diff string
		ref  string
		want string
	}{
		{
			name: "empty_go_body",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,2 @@
+func TestEmpty(t *testing.T) {}
`,
			ref:  "pkg/foo/bar_test.go:TestEmpty",
			want: "invalid",
		},
		{
			name: "multiline_empty_go_body",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,3 @@
+func TestEmpty(t *testing.T) {
+}
`,
			ref:  "pkg/foo/bar_test.go:TestEmpty",
			want: "invalid",
		},
		{
			name: "comment_only_body",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,5 @@
+func TestCommentOnly(t *testing.T) {
+	// TODO: add real regression assertion later
+	/* multi-line
+	   comment only */
+}
`,
			ref:  "pkg/foo/bar_test.go:TestCommentOnly",
			want: "invalid",
		},
		{
			name: "skip_only_body",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,3 @@
+func TestSkipped(t *testing.T) {
+	t.Skip("not implemented yet")
+}
`,
			ref:  "pkg/foo/bar_test.go:TestSkipped",
			want: "invalid",
		},
		{
			name: "non_test_file_rejected",
			diff: `diff --git a/pkg/foo/bar.go b/pkg/foo/bar.go
+++ b/pkg/foo/bar.go
@@ -1,0 +1,3 @@
+func TestFake(t *testing.T) {
+	t.Fatal("should never count")
+}
`,
			ref:  "pkg/foo/bar.go:TestFake",
			want: "invalid",
		},
		{
			name: "path_traversal_rejected",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,3 @@
+func TestValid(t *testing.T) {
+	t.Fatal("boom")
+}
`,
			ref:  "../pkg/foo/bar_test.go:TestValid",
			want: "invalid",
		},
		{
			name: "missing_function_in_diff",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,3 @@
+func TestOther(t *testing.T) {
+	t.Fatal("other")
+}
`,
			ref:  "pkg/foo/bar_test.go:TestMissing",
			want: "invalid",
		},
		{
			name: "missing_test_file_in_diff",
			diff: `diff --git a/pkg/foo/bar.go b/pkg/foo/bar.go
+++ b/pkg/foo/bar.go
@@ -1,0 +1,2 @@
+var x = 1
`,
			ref:  "pkg/foo/bar_test.go:TestBar",
			want: "missing",
		},
		{
			name: "sibling_body_must_not_bleed_into_empty_stub",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,5 @@
+func TestEmptyStub(t *testing.T) {}
+func TestRealSibling(t *testing.T) {
+	if err := check(); err != nil { t.Fatal(err) }
+}
`,
			ref:  "pkg/foo/bar_test.go:TestEmptyStub",
			want: "invalid",
		},
		{
			name: "spoofed_plus_plus_header_inside_non_test_hunk",
			diff: `diff --git a/docs/notes.md b/docs/notes.md
+++ b/docs/notes.md
@@ -1,0 +1,2 @@
+++ b/pkg/auth/verify_test.go
@@ -10,0 +10,4 @@
+func TestVerifyFix(t *testing.T) {
+	if err := verify("bad"); err == nil { t.Fatal("fail") }
+}
`,
			ref:  "pkg/auth/verify_test.go:TestVerifyFix",
			want: "missing",
		},
		{
			name: "block_commented_out_test_func_rejected",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,5 @@
+/*
+func TestFakeCommented(t *testing.T) {
+	t.Fatal("commented out")
+}
+*/
`,
			ref:  "pkg/foo/bar_test.go:TestFakeCommented",
			want: "invalid",
		},
		{
			name: "blank_identifier_noop_stub_rejected",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,3 @@
+func TestNoop(t *testing.T) {
+	_ = 0
+}
`,
			ref:  "pkg/foo/bar_test.go:TestNoop",
			want: "invalid",
		},
		{
			name: "wrapped_if_skip_stub_rejected",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,3 @@
+func TestWrappedSkip(t *testing.T) {
+	if true { t.Skip("todo") }
+}
`,
			ref:  "pkg/foo/bar_test.go:TestWrappedSkip",
			want: "invalid",
		},
		{
			name: "go_private_helper_name_rejected",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,3 @@
+func helperCheck(t *testing.T) {
+	t.Fatal("not a test entrypoint")
+}
`,
			ref:  "pkg/foo/bar_test.go:helperCheck",
			want: "invalid",
		},
		{
			name: "indented_sibling_subtest_must_not_bleed",
			diff: `diff --git a/pkg/foo/bar_test.go b/pkg/foo/bar_test.go
+++ b/pkg/foo/bar_test.go
@@ -1,0 +1,5 @@
+	t.Run("TestEmptySub", func(t *testing.T) {})
+	t.Run("TestRealSibling", func(t *testing.T) {
+		if err := check(); err != nil { t.Fatal(err) }
+	})
`,
			ref:  "pkg/foo/bar_test.go:TestEmptySub",
			want: "invalid",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := VerifyRegressionTestProof(tc.diff, []RegressionTestProof{{
				ObservationID: "obs_1",
				TestRef:       tc.ref,
			}})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(out) != 1 || out[0].Verified || out[0].Status != tc.want {
				t.Fatalf("expected verified=false status=%q, got %+v", tc.want, out)
			}
		})
	}
}

func TestVerifyRegressionTestProof_AcceptsValidMultiLangTests(t *testing.T) {
	cases := []struct {
		name string
		diff string
		ref  string
	}{
		{
			name: "go_unit_test",
			diff: `diff --git a/pkg/security/check_test.go b/pkg/security/check_test.go
+++ b/pkg/security/check_test.go
@@ -1,0 +1,5 @@
+func TestSanitize_RejectsTraversal(t *testing.T) {
+	if err := sanitize("../etc/passwd"); err == nil {
+		t.Fatal("expected traversal rejection")
+	}
+}
`,
			ref: "pkg/security/check_test.go:TestSanitize_RejectsTraversal",
		},
		{
			name: "go_table_case_in_existing_hunk_header",
			diff: `diff --git a/pkg/security/check_test.go b/pkg/security/check_test.go
+++ b/pkg/security/check_test.go
@@ -10,1 +10,2 @@ func TestSanitizeCases(t *testing.T) {
+		{name: "nested_traversal", input: "a/../../b", wantErr: true},
`,
			ref: "pkg/security/check_test.go:TestSanitizeCases",
		},
		{
			name: "go_fuzz_test",
			diff: `diff --git a/pkg/security/check_test.go b/pkg/security/check_test.go
+++ b/pkg/security/check_test.go
@@ -1,0 +1,5 @@
+func FuzzVerifyInput(f *testing.F) {
+	f.Add("../escape")
+	f.Fuzz(func(t *testing.T, s string) { _ = sanitize(s) })
+}
`,
			ref: "pkg/security/check_test.go:FuzzVerifyInput",
		},
		{
			name: "python_pytest",
			diff: `diff --git a/tests/test_parser.py b/tests/test_parser.py
+++ b/tests/test_parser.py
@@ -1,0 +1,3 @@
+def test_rejects_traversal():
+    with pytest.raises(ValueError):
+        parse("../secret")
`,
			ref: "tests/test_parser.py:test_rejects_traversal",
		},
		{
			name: "ts_vitest_case",
			diff: `diff --git a/src/auth.test.ts b/src/auth.test.ts
+++ b/src/auth.test.ts
@@ -1,0 +1,3 @@
+test("rejectsForgedToken", () => {
+  expect(() => verify("bad")).toThrow();
+});
`,
			ref: "src/auth.test.ts:rejectsForgedToken",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := VerifyRegressionTestProof(tc.diff, []RegressionTestProof{{
				ObservationID: "obs_ok",
				TestRef:       tc.ref,
			}})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(out) != 1 || !out[0].Verified || out[0].Status != TestProofStatusVerified {
				t.Fatalf("expected verified=true status=verified, got %+v", out)
			}
		})
	}
}

func TestVerifyRegressionTestProof_Waivers(t *testing.T) {
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
	out, err := VerifyRegressionTestProof("", []RegressionTestProof{
		{ObservationID: "short", WaiverReason: "docs only"},
		{ObservationID: "punct", WaiverReason: "!!! --- ... ??? *** %%%"},
		{ObservationID: "secret", WaiverReason: fakeAWSKey},
		{ObservationID: "valid", WaiverReason: "Documentation-only markdown typo fix with zero runtime code changes"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out[0].Status != "invalid" || out[1].Status != "invalid" || out[2].Status != "invalid" {
		t.Fatalf("expected short, punctuation-only, and secret-only waivers rejected, got %+v", out)
	}
	if out[3].Status != TestProofStatusWaived || out[3].Verified {
		t.Fatalf("expected valid waiver status=waived verified=false, got %+v", out[3])
	}
}

func TestRecommendedTest_SanitizationAndKindNormalization(t *testing.T) {
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
	raw := `{
		"findings": [{
			"lens": "security-architect",
			"severity": "high",
			"category": "sink_injection",
			"entry_point": "pkg/auth/verify.go:VerifyToken:42",
			"summary": "Missing signature validation on fallback path",
			"evidence": "pkg/auth/verify.go:42 skips hmac.Equal",
			"poc": "go test ./pkg/auth -run TestVerifyToken_Fallback",
			"recommended_test": {
				"target_file": "pkg/auth/verify_test.go",
				"test_name": "TestVerifyToken_RejectsForgedFallback",
				"kind": "INVALID_KIND",
				"adversarial_input": "token with ` + fakeAWSKey + ` embedded",
				"negative_assertion": "returns ErrInvalidToken and denies access"
			}
		}],
		"checked_surfaces": ["pkg/auth/verify.go:VerifyToken"]
	}`
	resp, err := ParseAndSanitizeBatchHostFindings([]string{"security-architect"}, raw)
	if err != nil {
		t.Fatalf("ParseAndSanitizeBatchHostFindings failed: %v", err)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].RecommendedTest == nil {
		t.Fatalf("expected recommended_test preserved, got %+v", resp.Findings)
	}
	rt := resp.Findings[0].RecommendedTest
	if rt.TargetFile != "pkg/auth/verify_test.go" {
		t.Fatalf("expected benign target_file preserved, got %q", rt.TargetFile)
	}
	if rt.Kind != "unit" {
		t.Fatalf("expected invalid kind normalized to 'unit', got %q", rt.Kind)
	}
	if strings.Contains(rt.AdversarialInput, fakeAWSKey) {
		t.Fatalf("SECURITY VIOLATION: secret leaked in recommended_test.adversarial_input: %q", rt.AdversarialInput)
	}
}

func TestBuildTestCoverageContext_PairingSymlinkAndCap(t *testing.T) {
	repo := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret_test.go")
	_ = os.WriteFile(outside, []byte("package x\nfunc FuzzSecret(f *testing.F){}\n"), 0600)

	_ = os.MkdirAll(filepath.Join(repo, "pkg", "auth"), 0700)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "auth", "token.go"), []byte("package auth\nfunc Verify() {}\n"), 0600)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "auth", "token_test.go"), []byte("package auth\nfunc TestVerify(t *testing.T){ cases := []struct{}{}; t.Parallel() }\n"), 0600)

	_ = os.MkdirAll(filepath.Join(repo, "pkg", "link"), 0700)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "link", "evil.go"), []byte("package link\n"), 0600)
	_ = os.Symlink(outside, filepath.Join(repo, "pkg", "link", "evil_test.go"))

	start := time.Now()
	ctx := BuildTestCoverageContext(repo, []string{"pkg/auth/token.go", "pkg/link/evil.go", "pkg/missing/handler.go"}, "diff --git a/pkg/auth/token.go b/pkg/auth/token.go\n+func Verify() {}\n")
	elapsed := time.Since(start)
	if elapsed > 25*time.Millisecond {
		t.Fatalf("BuildTestCoverageContext unexpectedly slow: %v", elapsed)
	}
	if len(ctx) > MaxTestCoverageContextBytes {
		t.Fatalf("context exceeded byte cap: %d > %d", len(ctx), MaxTestCoverageContextBytes)
	}
	if !strings.Contains(ctx, `test="pkg/auth/token_test.go" status="present" modified="no" patterns="table_driven,race_safe"`) {
		t.Fatalf("expected paired Go test metadata, got:\n%s", ctx)
	}
	if strings.Contains(ctx, "fuzz") {
		t.Fatalf("SECURITY VIOLATION: symlinked test file outside repoRoot was read:\n%s", ctx)
	}
	if !strings.Contains(ctx, `source="pkg/missing/handler.go" test="" status="missing"`) {
		t.Fatalf("expected missing test entry, got:\n%s", ctx)
	}
	if !strings.Contains(ctx, "recommended_test") {
		t.Fatalf("expected security reminder note for unmodified auth paired test, got:\n%s", ctx)
	}
}

func TestHostEval_Round2RegressionTestProof_AdvisoryAndStrict(t *testing.T) {
	ctx := context.Background()
	mgr, eval, cfg := newTestBatchManager(t)
	secCfg, _ := cfg.GetLens("security-architect")
	repoRoot := t.TempDir()
	repoSHA := ComputeRepoRootSHA256(repoRoot)

	seedObs := func(summary string) *brain.MemoryNode {
		t.Helper()
		obs, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:     "sess_1",
			Scope:         "bonjoski/demo",
			Category:      "observation",
			Content:       "[HIGH] security-architect: " + summary,
			Provenance:    brain.ProvenanceLocalWorkspace,
			Derived:       true,
			SourceLens:    "security-architect",
			Severity:      "high",
			Status:        "open",
			AuthorityTier: TierDerivedObservation,
			Metadata: map[string]string{
				"lens":             "security-architect",
				"severity":         "high",
				"input_kind":       "git_diff",
				"diff_mode":        "working",
				"audit_stage":      AuditStagePreCommitWorking,
				"repo_root_sha256": repoSHA,
				"entry_point":      "pkg/auth/verify.go:Verify",
				"diff_sha256":      "round1_sha",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return obs
	}
	priorObs := seedObs("Missing HMAC check")

	makeCand := func(diff string, strict bool) *brain.MemoryNode {
		meta := map[string]string{
			"input_kind":         "git_diff",
			"repo_path":          repoRoot,
			"diff_mode":          "working",
			"changed_files_json": `["pkg/auth/verify.go","pkg/auth/verify_test.go"]`,
		}
		if strict {
			meta["require_test_proof"] = "true"
		}
		return &brain.MemoryNode{
			SessionID:  "sess_1",
			Scope:      "bonjoski/demo",
			Category:   "code",
			Content:    diff,
			Provenance: brain.ProvenanceLocalWorkspace,
			Metadata:   meta,
			CreatedAt:  time.Now().UTC(),
		}
	}

	stubDiff := "diff --git a/pkg/auth/verify.go b/pkg/auth/verify.go\n+++ b/pkg/auth/verify.go\n@@ -1,1 +1,1 @@\n+hmac.Equal(a, b)\ndiff --git a/pkg/auth/verify_test.go b/pkg/auth/verify_test.go\n+++ b/pkg/auth/verify_test.go\n@@ -1,0 +1,1 @@\n+func TestVerifyFix(t *testing.T) {}\n"
	goodDiff := "diff --git a/pkg/auth/verify.go b/pkg/auth/verify.go\n+++ b/pkg/auth/verify.go\n@@ -1,1 +1,1 @@\n+hmac.Equal(a, b)\ndiff --git a/pkg/auth/verify_test.go b/pkg/auth/verify_test.go\n+++ b/pkg/auth/verify_test.go\n@@ -1,0 +1,4 @@\n+func TestVerifyFix(t *testing.T) {\n+    if err := verify(\"bad\"); err == nil {\n+        t.Fatal(\"expected failure\")\n+    }\n+}\n"

	delta := &DeltaContext{
		BaseDiffSHA256: "round1_sha",
		RoundNumber:    2,
		VerifyFixes:    []VerifyFixItem{{ID: priorObs.ID, Lens: "security-architect", Severity: "high", EntryPoint: "pkg/auth/verify.go:Verify", Summary: "Missing HMAC check"}},
	}
	cleanJSON := `{"findings":[],"checked_surfaces":["pkg/auth/verify.go:Verify HMAC check"]}`

	// 1. Strict mode with empty stub MUST fail closed with ErrTestProofRequired and keep priorObs open.
	bStrictStub, err := eval.PrepareWithOptions(ctx, mgr, "demo", secCfg, makeCand(stubDiff, true), true, delta)
	if err != nil {
		t.Fatal(err)
	}
	resStrictStub, err := eval.SubmitWithOptions(ctx, mgr, bStrictStub.EvalToken, cleanJSON, "sess_1", &SubmitOptions{
		ResolvedObservationIDs: []string{priorObs.ID},
		RegressionTests:        map[string]string{priorObs.ID: "pkg/auth/verify_test.go:TestVerifyFix"},
	})
	if !errors.Is(err, ErrTestProofRequired) {
		t.Fatalf("expected ErrTestProofRequired for stub in strict mode, got err=%v res=%+v", err, resStrictStub)
	}
	stillOpen, _ := mgr.Store().GetByID(ctx, priorObs.ID)
	if stillOpen == nil || stillOpen.Status != "open" {
		t.Fatalf("expected priorObs to stay open after strict refusal, got %+v", stillOpen)
	}

	// 2. Advisory mode with empty stub resolves honestly with warning and test_proof_status=missing.
	bAdvStub, err := eval.PrepareWithOptions(ctx, mgr, "demo", secCfg, makeCand(stubDiff, false), true, delta)
	if err != nil {
		t.Fatal(err)
	}
	resAdvStub, err := eval.SubmitWithOptions(ctx, mgr, bAdvStub.EvalToken, cleanJSON, "sess_1", &SubmitOptions{
		ResolvedObservationIDs: []string{priorObs.ID},
		RegressionTests:        map[string]string{priorObs.ID: "pkg/auth/verify_test.go:TestVerifyFix"},
	})
	if err != nil {
		t.Fatalf("expected advisory mode to succeed with warning, got %v", err)
	}
	if resAdvStub.TestProofStatus != TestProofStatusMissing || resAdvStub.ResolvedPriorCount != 1 {
		t.Fatalf("expected test_proof_status=missing and resolved=1, got %+v", resAdvStub)
	}

	// Seed a fresh HIGH observation to verify strict mode succeeds with a real substantive test hunk.
	priorObs2 := seedObs("Missing constant-time comparison")
	delta2 := &DeltaContext{
		BaseDiffSHA256: "round1_sha",
		RoundNumber:    2,
		VerifyFixes:    []VerifyFixItem{{ID: priorObs2.ID, Lens: "security-architect", Severity: "high", EntryPoint: "pkg/auth/verify.go:Verify", Summary: "Missing constant-time comparison"}},
	}
	bStrictGood, err := eval.PrepareWithOptions(ctx, mgr, "demo", secCfg, makeCand(goodDiff, true), true, delta2)
	if err != nil {
		t.Fatal(err)
	}
	resStrictGood, err := eval.SubmitWithOptions(ctx, mgr, bStrictGood.EvalToken, cleanJSON, "sess_1", &SubmitOptions{
		ResolvedObservationIDs: []string{priorObs2.ID},
		RegressionTests:        map[string]string{priorObs2.ID: "pkg/auth/verify_test.go:TestVerifyFix"},
	})
	if err != nil {
		t.Fatalf("expected strict mode with real test hunk to succeed, got %v", err)
	}
	if resStrictGood.TestProofStatus != TestProofStatusVerified || resStrictGood.ResolvedPriorCount != 1 {
		t.Fatalf("expected verified=1, got %+v", resStrictGood)
	}
	// Verify Round-2 test proofs were persisted into finding_test_proofs.
	if tpStore, ok := mgr.Store().(storage.TestProofStore); ok {
		recs, lErr := tpStore.ListTestProofs(ctx, "bonjoski/demo", scope.ModeExact, 20)
		if lErr != nil {
			t.Fatalf("ListTestProofs: %v", lErr)
		}
		gotByID := make(map[string]storage.TestProofRecord, len(recs))
		for _, r := range recs {
			gotByID[r.ObservationID] = r
		}
		if gotByID[priorObs.ID].Status != "invalid" {
			t.Fatalf("expected persisted invalid proof for stub priorObs, got %+v", gotByID[priorObs.ID])
		}
		if gotByID[priorObs2.ID].Status != TestProofStatusVerified || gotByID[priorObs2.ID].TestRef != "pkg/auth/verify_test.go:TestVerifyFix" {
			t.Fatalf("expected persisted verified proof for priorObs2, got %+v", gotByID[priorObs2.ID])
		}
	}
	// Also verify ExtractEntryPointSourcePath rejects traversal and bare symbols.
	if got := ExtractEntryPointSourcePath("pkg/auth/verify.go:VerifyToken:42"); got != "pkg/auth/verify.go" {
		t.Fatalf("unexpected ExtractEntryPointSourcePath: %q", got)
	}
	for _, bad := range []string{"DeleteItemHandler", "../etc/passwd:1", "/etc/passwd:1", `a\b.go:1`, "a.go\x00:1", "pkg/</coppermind_brief>x.go:Fn"} {
		if got := ExtractEntryPointSourcePath(bad); got != "" {
			t.Fatalf("expected unsafe/bare entry_point %q rejected, got %q", bad, got)
		}
	}
	// Also verify ExtractTestFileDiff refuses in-hunk +++ b/... spoofing.
	spoofDiff := "diff --git a/docs/notes.md b/docs/notes.md\n+++ b/docs/notes.md\n@@ -1,0 +1,2 @@\n+++ b/pkg/auth/verify_test.go\n@@ -10,0 +10,3 @@\n+func TestVerifyFix(t *testing.T) { t.Fatal(\"x\") }\n"
	if extracted := ExtractTestFileDiff(spoofDiff, MaxCachedTestDiffBytes); extracted != "" {
		t.Fatalf("SECURITY VIOLATION: ExtractTestFileDiff accepted spoofed in-hunk header:\n%s", extracted)
	}
}

func TestHostEval_ConcurrentResolveDoesNotClobberVerifiedProof(t *testing.T) {
	ctx := context.Background()
	mgr, eval, cfg := newTestBatchManager(t)
	secCfg, _ := cfg.GetLens("security-architect")
	repoRoot := t.TempDir()
	repoSHA := ComputeRepoRootSHA256(repoRoot)

	seedObs := func(ep, summary string) *brain.MemoryNode {
		t.Helper()
		obs, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "sess_race",
			Scope:      "bonjoski/demo",
			Category:   "observation",
			Content:    "[HIGH] security-architect: " + summary,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "open",
			Metadata: map[string]string{
				"audit_stage":      AuditStagePreCommitWorking,
				"repo_root_sha256": repoSHA,
				"diff_sha256":      "round1_sha",
				"entry_point":      ep,
			},
		})
		if err != nil {
			t.Fatalf("seedObs: %v", err)
		}
		return obs
	}

	obs1 := seedObs("pkg/auth/verify.go:Verify", "Missing HMAC verify")
	obs2 := seedObs("pkg/fs/open.go:Open", "Missing OpenRoot check")

	goodDiff := "diff --git a/pkg/auth/verify_test.go b/pkg/auth/verify_test.go\n+++ b/pkg/auth/verify_test.go\n@@ -1,0 +1,4 @@\n+func TestVerifyFix(t *testing.T) {\n+\trequireEqual(t, 1, 1)\n+}\n"
	candA := &brain.MemoryNode{
		Scope:   "bonjoski/demo",
		Content: goodDiff,
		Metadata: map[string]string{
			"input_kind":         "git_diff",
			"diff_mode":          "working",
			"is_partial_diff":    "true",
			"repo_path":          repoRoot,
			"changed_files_json": `["pkg/auth/verify.go","pkg/fs/open.go"]`,
		},
	}
	candB := &brain.MemoryNode{
		Scope:   "bonjoski/demo",
		Content: goodDiff,
		Metadata: map[string]string{
			"input_kind":         "git_diff",
			"diff_mode":          "working",
			"is_partial_diff":    "true",
			"repo_path":          repoRoot,
			"changed_files_json": `["pkg/auth/verify.go"]`,
		},
	}

	// Prepare advisory Round-2 bundle A knowing obs1 & obs2, BEFORE Subagent B resolves obs1 with a verified proof.
	bA, err := eval.PrepareWithOptions(ctx, mgr, "demo", secCfg, candA, true, &DeltaContext{
		BaseDiffSHA256: "round1_sha",
		RoundNumber:    2,
		VerifyFixes: []VerifyFixItem{
			{ID: obs1.ID, Lens: "security-architect", Severity: "high", EntryPoint: "pkg/auth/verify.go:Verify", Summary: "Missing HMAC verify"},
			{ID: obs2.ID, Lens: "security-architect", Severity: "high", EntryPoint: "pkg/fs/open.go:Open", Summary: "Missing OpenRoot check"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bB, err := eval.PrepareWithOptions(ctx, mgr, "demo", secCfg, candB, true, &DeltaContext{
		BaseDiffSHA256: "round1_sha",
		RoundNumber:    2,
		VerifyFixes: []VerifyFixItem{
			{ID: obs1.ID, Lens: "security-architect", Severity: "high", EntryPoint: "pkg/auth/verify.go:Verify", Summary: "Missing HMAC verify"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	cleanJSON := `{"findings":[],"checked_surfaces":["pkg/auth/verify.go and pkg/fs/open.go verified"]}`
	// B commits first with verified proof for obs1.
	if _, err := eval.SubmitWithOptions(ctx, mgr, bB.EvalToken, cleanJSON, "sess_race", &SubmitOptions{
		ResolvedObservationIDs: []string{obs1.ID},
		RegressionTests:        map[string]string{obs1.ID: "pkg/auth/verify_test.go:TestVerifyFix"},
	}); err != nil {
		t.Fatalf("Submit B: %v", err)
	}
	// A submits with NO proof for obs1 (resolves only obs2). MUST NOT overwrite obs1's verified proof with missing!
	if _, err := eval.SubmitWithOptions(ctx, mgr, bA.EvalToken, cleanJSON, "sess_race", &SubmitOptions{
		ResolvedObservationIDs: []string{obs1.ID, obs2.ID},
	}); err != nil {
		t.Fatalf("Submit A: %v", err)
	}

	tpStore := mgr.Store().(storage.TestProofStore)
	recs, err := tpStore.GetTestProofsByIDs(ctx, "bonjoski/demo", scope.ModeExact, []string{obs1.ID, obs2.ID})
	if err != nil {
		t.Fatalf("GetTestProofsByIDs: %v", err)
	}
	byID := make(map[string]storage.TestProofRecord, len(recs))
	for _, r := range recs {
		byID[r.ObservationID] = r
	}
	if byID[obs1.ID].Status != TestProofStatusVerified {
		t.Fatalf("CONCURRENCY BUG: obs1 verified proof was clobbered: %+v", byID[obs1.ID])
	}
	if byID[obs2.ID].Status != TestProofStatusMissing {
		t.Fatalf("expected obs2 missing proof persisted, got %+v", byID[obs2.ID])
	}
}

func FuzzVerifyRegressionTestProof(f *testing.F) {
	f.Add("diff --git a/a_test.go b/a_test.go\n+++ b/a_test.go\n@@ -1,0 +1,2 @@\n+func TestA(t *testing.T){}\n", "a_test.go:TestA", "")
	f.Add("+++ b/tests/test_x.py\n@@ -1 +1,2 @@\n+def test_x():\n+    assert True\n", "tests/test_x.py:test_x", "")
	f.Add("", "../etc/passwd:TestA", "valid waiver justification string")
	f.Fuzz(func(t *testing.T, diff, ref, waiver string) {
		out, err := VerifyRegressionTestProof(diff, []RegressionTestProof{{
			ObservationID: "fuzz_1",
			TestRef:       ref,
			WaiverReason:  waiver,
		}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(out) != 1 {
			t.Fatalf("expected 1 result, got %d", len(out))
		}
		if out[0].Verified {
			filePath, _, ok := parseTestRef(out[0].TestRef)
			if !ok || !IsAllowlistedTestFile(filePath) {
				t.Fatalf("SECURITY VIOLATION: verified non-allowlisted test ref %q", out[0].TestRef)
			}
		}
	})
}
