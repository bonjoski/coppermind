package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/lenses"
)

func TestMCP_RequireTestProof_FailClosedUBMCPv1(t *testing.T) {
	srv, _, outBuf := newTestMCPServer(t)
	repo := initTempDeltaGitRepo(t)

	// Enable opt-in require_test_proof: true in repo-confined .coppermind.yaml.
	if err := os.WriteFile(filepath.Join(repo, ".coppermind.yaml"), []byte("scope: bonjoski/demo\nrequire_test_proof: true\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Round 1: introduce a sink in a.go and submit a HIGH finding with recommended_test.
	if err := os.WriteFile(filepath.Join(repo, "a.go"), []byte("package demo\nfunc F_a(cmd string) { exec.Command(cmd) }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r1PrepReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      101,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_prepare",
			"arguments": map[string]any{
				"lenses":     []string{"security-architect", "red-team"},
				"repo_path":  repo,
				"diff_mode":  "working",
				"scope":      "bonjoski/demo",
				"session_id": "sess_tp",
				"force":      true,
			},
		},
	})
	r1PrepMsg := invokeRPC(t, srv, outBuf, string(r1PrepReq))
	var r1PrepCall ToolCallResult
	if err := json.Unmarshal(r1PrepMsg.Result, &r1PrepCall); err != nil || r1PrepCall.IsError {
		t.Fatalf("round 1 prepare failed: err=%v res=%+v", err, r1PrepCall)
	}
	var r1Bundle lenses.PreparedLensBundle
	if err := json.Unmarshal([]byte(r1PrepCall.Content[0].Text), &r1Bundle); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r1Bundle.UserPrompt, "<test_coverage_context>") {
		t.Fatalf("expected <test_coverage_context> in prepared prompt")
	}

	r1Findings := `{
		"findings": [{
			"lens": "security-architect",
			"severity": "high",
			"category": "sink_injection",
			"entry_point": "a.go:F_a",
			"summary": "Command injection risk in F_a",
			"evidence": "a.go:2 calls exec.Command(cmd)",
			"poc": "go test ./... -run TestFa_RejectsMeta",
			"recommended_test": {
				"target_file": "a_test.go",
				"test_name": "TestFa_RejectsMeta",
				"kind": "table_negative",
				"adversarial_input": "sh -c id",
				"negative_assertion": "returns ErrUnsafeCommand"
			}
		}],
		"checked_surfaces": ["a.go:F_a command execution", "red-team:a.go injection path"]
	}`
	r1SubReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      102,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_submit",
			"arguments": map[string]any{
				"eval_token":    r1Bundle.EvalToken,
				"findings_json": r1Findings,
				"session_id":    "sess_tp",
			},
		},
	})
	r1SubMsg := invokeRPC(t, srv, outBuf, string(r1SubReq))
	var r1SubCall ToolCallResult
	if err := json.Unmarshal(r1SubMsg.Result, &r1SubCall); err != nil || r1SubCall.IsError {
		t.Fatalf("round 1 submit failed: err=%v res=%+v", err, r1SubCall)
	}
	var r1Res lenses.HostEvalSubmissionResult
	if err := json.Unmarshal([]byte(r1SubCall.Content[0].Text), &r1Res); err != nil {
		t.Fatal(err)
	}
	if len(r1Res.Observations) != 1 {
		t.Fatalf("expected 1 persisted observation, got %d", len(r1Res.Observations))
	}
	obsID := r1Res.Observations[0].ID

	// Round 2 (fail closed): fix a.go without adding a real test hunk (empty stub only).
	if err := os.WriteFile(filepath.Join(repo, "a.go"), []byte("package demo\nfunc F_a(cmd string) { _ = cmd }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a_test.go"), []byte("package demo\nfunc TestFa_RejectsMeta(t *testing.T) {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r2BadPrep, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      103,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_prepare",
			"arguments": map[string]any{
				"lenses":           []string{"security-architect", "red-team"},
				"repo_path":        repo,
				"diff_mode":        "working",
				"scope":            "bonjoski/demo",
				"session_id":       "sess_tp",
				"since_eval_token": r1Bundle.EvalToken,
			},
		},
	})
	r2BadPrepMsg := invokeRPC(t, srv, outBuf, string(r2BadPrep))
	var r2BadPrepCall ToolCallResult
	_ = json.Unmarshal(r2BadPrepMsg.Result, &r2BadPrepCall)
	var r2BadBundle lenses.PreparedLensBundle
	_ = json.Unmarshal([]byte(r2BadPrepCall.Content[0].Text), &r2BadBundle)

	r2BadSub, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      104,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_submit",
			"arguments": map[string]any{
				"eval_token":               r2BadBundle.EvalToken,
				"findings_json":            `{"findings":[],"checked_surfaces":["a.go:F_a fixed command","red-team:a.go verified safe"]}`,
				"session_id":               "sess_tp",
				"resolved_observation_ids": []string{obsID},
				"regression_tests":         map[string]string{obsID: "a_test.go:TestFa_RejectsMeta"},
			},
		},
	})
	r2BadSubMsg := invokeRPC(t, srv, outBuf, string(r2BadSub))
	var r2BadSubCall ToolCallResult
	if err := json.Unmarshal(r2BadSubMsg.Result, &r2BadSubCall); err != nil {
		t.Fatal(err)
	}
	sc := assertValidUBMCPv1Error(t, &r2BadSubCall, ExitCodePolicyDeny)
	if sc["code"] != "COPPERMIND_TEST_PROOF_REQUIRED" {
		t.Fatalf("expected COPPERMIND_TEST_PROOF_REQUIRED, got %+v", sc)
	}

	// Round 2 (success): add a real substantive assertion in a_test.go.
	if err := os.WriteFile(filepath.Join(repo, "a_test.go"), []byte("package demo\nfunc TestFa_RejectsMeta(t *testing.T) {\n\tif err := checkMeta(\"sh -c id\"); err == nil {\n\t\tt.Fatal(\"expected reject\")\n\t}\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r2GoodPrep, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      105,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_prepare",
			"arguments": map[string]any{
				"lenses":           []string{"security-architect", "red-team"},
				"repo_path":        repo,
				"diff_mode":        "working",
				"scope":            "bonjoski/demo",
				"session_id":       "sess_tp",
				"since_eval_token": r1Bundle.EvalToken,
			},
		},
	})
	r2GoodPrepMsg := invokeRPC(t, srv, outBuf, string(r2GoodPrep))
	var r2GoodPrepCall ToolCallResult
	_ = json.Unmarshal(r2GoodPrepMsg.Result, &r2GoodPrepCall)
	var r2GoodBundle lenses.PreparedLensBundle
	_ = json.Unmarshal([]byte(r2GoodPrepCall.Content[0].Text), &r2GoodBundle)

	r2GoodSub, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      106,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_submit",
			"arguments": map[string]any{
				"eval_token":               r2GoodBundle.EvalToken,
				"findings_json":            `{"findings":[],"checked_surfaces":["a.go:F_a fixed command","red-team:a.go verified safe"]}`,
				"session_id":               "sess_tp",
				"resolved_observation_ids": []string{obsID},
				"regression_tests":         map[string]string{obsID: "a_test.go:TestFa_RejectsMeta"},
			},
		},
	})
	r2GoodSubMsg := invokeRPC(t, srv, outBuf, string(r2GoodSub))
	var r2GoodSubCall ToolCallResult
	if err := json.Unmarshal(r2GoodSubMsg.Result, &r2GoodSubCall); err != nil || r2GoodSubCall.IsError {
		t.Fatalf("expected Round 2 strict submit with valid test to pass, got err=%v res=%+v", err, r2GoodSubCall)
	}
	var r2Res lenses.HostEvalSubmissionResult
	if err := json.Unmarshal([]byte(r2GoodSubCall.Content[0].Text), &r2Res); err != nil {
		t.Fatal(err)
	}
	if r2Res.TestProofStatus != lenses.TestProofStatusVerified || r2Res.ResolvedPriorCount != 1 {
		t.Fatalf("expected verified=1, got %+v", r2Res)
	}

	// Verify deleting/tampering with .coppermind.yaml mid-lineage cannot downgrade Round-2 strict mode.
	if err := os.WriteFile(filepath.Join(repo, ".coppermind.yaml"), []byte("scope: bonjoski/demo\nrequire_test_proof: \"yes\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	badCfgPrep, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      107,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_prepare",
			"arguments": map[string]any{
				"lenses":     []string{"security-architect", "red-team"},
				"repo_path":  repo,
				"diff_mode":  "working",
				"scope":      "bonjoski/demo",
				"session_id": "sess_tp",
			},
		},
	})
	badCfgMsg := invokeRPC(t, srv, outBuf, string(badCfgPrep))
	var badCfgCall ToolCallResult
	if err := json.Unmarshal(badCfgMsg.Result, &badCfgCall); err != nil || !badCfgCall.IsError {
		t.Fatalf("expected malformed .coppermind.yaml to fail closed, got err=%v res=%+v", err, badCfgCall)
	}

	// Deleting require_test_proof while passing since_eval_token MUST preserve priorClaims.RequireTestProof=true.
	if err := os.WriteFile(filepath.Join(repo, ".coppermind.yaml"), []byte("scope: bonjoski/demo\n"), 0600); err != nil {
		t.Fatal(err)
	}
	carryPrep, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      108,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_prepare",
			"arguments": map[string]any{
				"lenses":           []string{"security-architect", "red-team"},
				"repo_path":        repo,
				"diff_mode":        "working",
				"scope":            "bonjoski/demo",
				"session_id":       "sess_tp",
				"since_eval_token": r1Bundle.EvalToken,
				"force":            true,
			},
		},
	})
	carryMsg := invokeRPC(t, srv, outBuf, string(carryPrep))
	var carryCall ToolCallResult
	if err := json.Unmarshal(carryMsg.Result, &carryCall); err != nil || carryCall.IsError {
		t.Fatalf("carryover prepare failed: err=%v res=%+v", err, carryCall)
	}
	var carryBundle lenses.PreparedLensBundle
	_ = json.Unmarshal([]byte(carryCall.Content[0].Text), &carryBundle)
	if carryBundle.Skipped || carryBundle.EvalToken == "" {
		t.Fatalf("expected non-skipped carryover bundle, got %+v", carryBundle)
	}
	carryClaims, err := srv.hostEval.VerifyTokenClaims(carryBundle.EvalToken)
	if err != nil || !carryClaims.RequireTestProof {
		t.Fatalf("SECURITY VIOLATION: Round-2 token dropped priorClaims.RequireTestProof: err=%v claims=%+v", err, carryClaims)
	}
}
