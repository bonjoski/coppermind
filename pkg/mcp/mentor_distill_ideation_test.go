package mcp

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/brief"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/lenses"
)

func TestMCP_PresetIdeationRoundTripAndValidation(t *testing.T) {
	srv, _, outBuf := newTestMCPServer(t)

	// Invalid combinations with preset="ideation" must fail closed.
	for _, args := range []map[string]any{
		{"preset": "ideation", "lens": "devils-advocate", "content": "RFC proposal"},
		{"preset": "ideation", "lenses": []string{"devils-advocate", "synthesizer"}, "content": "RFC proposal"},
		{"preset": "ideation", "from_inbox": true},
	} {
		req, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "coppermind_lens_prepare",
				"arguments": args,
			},
		})
		msg := invokeRPC(t, srv, outBuf, string(req))
		var res ToolCallResult
		if err := json.Unmarshal(msg.Result, &res); err != nil || !res.IsError {
			t.Fatalf("expected UB-MCP-v1 denial for %+v, got err=%v res=%+v", args, err, res)
		}
	}

	// Valid ideation preset returns batched 2-lens bundle (devils-advocate + synthesizer).
	prepReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_prepare",
			"arguments": map[string]any{
				"preset":     "ideation",
				"content":    "RFC proposal: cache distilled cards in memory with a single-writer WAL ring.",
				"scope":      "bonjoski/demo",
				"session_id": "sess_ideation",
			},
		},
	})
	prepMsg := invokeRPC(t, srv, outBuf, string(prepReq))
	var prepRes ToolCallResult
	if err := json.Unmarshal(prepMsg.Result, &prepRes); err != nil || prepRes.IsError {
		t.Fatalf("preset=ideation prepare failed: err=%v res=%+v", err, prepRes)
	}
	var bundle lenses.PreparedLensBundle
	if err := json.Unmarshal([]byte(prepRes.Content[0].Text), &bundle); err != nil {
		t.Fatalf("decode prepared bundle: %v", err)
	}
	wantLenses := []string{"devils-advocate", "synthesizer"}
	if !reflect.DeepEqual(bundle.Lenses, wantLenses) {
		t.Fatalf("expected lenses %v, got %v", wantLenses, bundle.Lenses)
	}
	if bundle.LensName != "batch:devils-advocate,synthesizer" || bundle.EvalToken == "" {
		t.Fatalf("unexpected ideation bundle metadata: %+v", bundle)
	}

	// Submit findings for both lenses.
	subReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_submit",
			"arguments": map[string]any{
				"eval_token": bundle.EvalToken,
				"session_id": "sess_ideation",
				"findings_json": map[string]any{
					"findings": []map[string]any{
						{
							"lens":     "devils-advocate",
							"severity": "medium",
							"category": "counterargument",
							"summary":  "Unbounded in-memory cache growth without eviction ceiling",
							"evidence": "RFC omits cache size bound",
						},
						{
							"lens":     "synthesizer",
							"severity": "info",
							"category": "synthesis",
							"summary":  "Reuses existing MentorWriteGeneration invalidation pattern",
							"evidence": "Matches SQLiteMentorLens generation cache",
						},
					},
					"checked_surfaces": []string{
						"RFC failure modes and WAL contention under N=8",
						"Cross-package reuse against SQLiteMentorLens cache",
					},
				},
			},
		},
	})
	subMsg := invokeRPC(t, srv, outBuf, string(subReq))
	var subRes ToolCallResult
	if err := json.Unmarshal(subMsg.Result, &subRes); err != nil || subRes.IsError {
		t.Fatalf("preset=ideation submit failed: err=%v res=%+v", err, subRes)
	}
	var out lenses.HostEvalSubmissionResult
	if err := json.Unmarshal([]byte(subRes.Content[0].Text), &out); err != nil {
		t.Fatalf("decode submission result: %v", err)
	}
	if out.AcceptedCount != 2 || out.RubberStampRisk {
		t.Fatalf("expected 2 accepted findings with rubber_stamp_risk=false, got %+v", out)
	}
}

func TestMCP_MentorDistillAndBriefGuardrails(t *testing.T) {
	srv, mgr, outBuf := newTestMCPServer(t)
	ctx := context.Background()

	// Seed 2 distinct resolved HIGH observations for bonjoski/demo.
	for _, item := range []struct {
		dh      string
		content string
	}{
		{"dh-mcp-1", "[HIGH] security-architect: CWE-22 path traversal via os.Open in mcp/a.go"},
		{"dh-mcp-2", "[CRITICAL] red-team: CWE-22 zip slip missing os.OpenRoot in mcp/b.go"},
	} {
		if _, err := mgr.Remember(ctx, brain.RememberRequest{
			SessionID:  "s1",
			Scope:      "bonjoski/demo",
			Category:   "observation",
			Content:    item.content,
			Provenance: brain.ProvenanceLocalWorkspace,
			Derived:    true,
			SourceLens: "security-architect",
			Severity:   "high",
			Status:     "resolved",
			DedupHash:  item.dh,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Reject min_occurrences < 2 and invalid capsule_name fail-closed via UB-MCP-v1.
	for _, args := range []map[string]any{
		{"min_occurrences": 1},
		{"capsule_name": "curated-signed-pack"},
	} {
		req, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      10,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "coppermind_mentor_distill",
				"arguments": args,
			},
		})
		msg := invokeRPC(t, srv, outBuf, string(req))
		var res ToolCallResult
		if err := json.Unmarshal(msg.Result, &res); err != nil || !res.IsError {
			t.Fatalf("expected UB-MCP-v1 denial for %+v, got err=%v res=%+v", args, err, res)
		}
	}

	// Dry-run succeeds without persisting.
	dryReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "coppermind_mentor_distill",
			"arguments": map[string]any{"scope": "bonjoski/demo", "dry_run": true},
		},
	})
	dryMsg := invokeRPC(t, srv, outBuf, string(dryReq))
	var dryCall ToolCallResult
	if err := json.Unmarshal(dryMsg.Result, &dryCall); err != nil || dryCall.IsError {
		t.Fatalf("mentor distill dry_run failed: err=%v res=%+v", err, dryCall)
	}
	var dryRep lenses.DistillMentorsReport
	if err := json.Unmarshal([]byte(dryCall.Content[0].Text), &dryRep); err != nil {
		t.Fatal(err)
	}
	if dryRep.Persisted || dryRep.DistilledCount != 1 {
		t.Fatalf("unexpected dry_run report: %+v", dryRep)
	}

	// Persist run succeeds and feeds coppermind_brief Slot 4.
	runReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      12,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "coppermind_mentor_distill",
			"arguments": map[string]any{"scope": "bonjoski/demo"},
		},
	})
	runMsg := invokeRPC(t, srv, outBuf, string(runReq))
	var runCall ToolCallResult
	if err := json.Unmarshal(runMsg.Result, &runCall); err != nil || runCall.IsError {
		t.Fatalf("mentor distill persist failed: err=%v res=%+v", err, runCall)
	}
	var rep lenses.DistillMentorsReport
	if err := json.Unmarshal([]byte(runCall.Content[0].Text), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Persisted || rep.AuthorityTier != capsule.TierMentorCapsule || !rep.Derived || rep.CapsuleName != lenses.DistilledMentorCapsuleName {
		t.Fatalf("unexpected persist report: %+v", rep)
	}

	briefReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      13,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_brief",
			"arguments": map[string]any{
				"scope":         "bonjoski/demo",
				"detected_sdks": []string{"go", "openroot", "filepath"},
				"max_tokens":    brief.HardMaxTokens,
			},
		},
	})
	briefMsg := invokeRPC(t, srv, outBuf, string(briefReq))
	var briefCall ToolCallResult
	if err := json.Unmarshal(briefMsg.Result, &briefCall); err != nil || briefCall.IsError {
		t.Fatalf("coppermind_brief failed: err=%v res=%+v", err, briefCall)
	}
	if !strings.Contains(briefCall.Content[0].Text, "## Guardrails") || !strings.Contains(briefCall.Content[0].Text, lenses.DistilledMentorCapsuleName) {
		t.Fatalf("expected ## Guardrails with distilled card, got:\n%s", briefCall.Content[0].Text)
	}

	// Verify coppermind_recall(lens="mentor") enforces sibling scope isolation (no leak into bonjoski/other-repo).
	recallSibReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      14,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_recall",
			"arguments": map[string]any{
				"lens":          "mentor",
				"scope":         "bonjoski/other-repo",
				"scope_mode":    "ancestors",
				"query":         "openroot filepath traversal go",
				"detected_sdks": []string{"go", "openroot"},
			},
		},
	})
	recallSibMsg := invokeRPC(t, srv, outBuf, string(recallSibReq))
	var recallSibCall ToolCallResult
	if err := json.Unmarshal(recallSibMsg.Result, &recallSibCall); err != nil || recallSibCall.IsError {
		t.Fatalf("coppermind_recall(mentor, sibling) failed: err=%v res=%+v", err, recallSibCall)
	}
	if strings.Contains(recallSibCall.Content[0].Text, lenses.DistilledMentorCapsuleName) {
		t.Fatalf("sibling scope leaked bonjoski/demo distilled card via coppermind_recall(lens=mentor):\n%s", recallSibCall.Content[0].Text)
	}
}
