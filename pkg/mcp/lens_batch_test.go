package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func TestMCP_LensBatchPrepareValidationFailClosed(t *testing.T) {
	srv, _, outBuf := newTestMCPServer(t)

	badReqs := []struct {
		name string
		args map[string]any
	}{
		{
			name: "lens_and_lenses_conflict",
			args: map[string]any{"lens": "red-team", "lenses": []string{"security-architect", "red-team"}, "content": "func x() {}"},
		},
		{
			name: "neither_lens_nor_lenses",
			args: map[string]any{"content": "func x() {}"},
		},
		{
			name: "from_inbox_with_batch_lenses",
			args: map[string]any{"lenses": []string{"security-architect", "red-team"}, "from_inbox": true},
		},
		{
			name: "duplicate_lenses",
			args: map[string]any{"lenses": []string{"red-team", "RED-TEAM"}, "content": "func x() {}"},
		},
		{
			name: "too_many_lenses",
			args: map[string]any{"lenses": []string{"security-architect", "systems-architect", "drift-auditor", "red-team", "synthesizer", "devils-advocate", "extra"}, "content": "func x() {}"},
		},
		{
			name: "single_element_lenses_rejected",
			args: map[string]any{"lenses": []string{"red-team"}, "content": "func x() {}"},
		},
		{
			name: "empty_lenses_array_rejected",
			args: map[string]any{"lenses": []string{}, "content": "func x() {}"},
		},
		{
			name: "unknown_lens_in_batch",
			args: map[string]any{"lenses": []string{"security-architect", "nonexistent"}, "content": "func x() {}"},
		},
	}

	for _, tc := range badReqs {
		t.Run(tc.name, func(t *testing.T) {
			reqBytes, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "tools/call",
				"params": map[string]any{
					"name":      "coppermind_lens_prepare",
					"arguments": tc.args,
				},
			})
			msg := invokeRPC(t, srv, outBuf, string(reqBytes))
			if msg.Error != nil {
				t.Fatalf("expected UB-MCP-v1 tool denial result, got RPC error: %+v", msg.Error)
			}
			var res ToolCallResult
			if err := json.Unmarshal(msg.Result, &res); err != nil {
				t.Fatalf("unmarshal ToolCallResult: %v", err)
			}
			if !res.IsError {
				t.Fatalf("expected IsError=true for %s, got %+v", tc.name, res)
			}
		})
	}
}

func TestMCP_LensBatchEndToEnd_InboxResolutionAndReceipt(t *testing.T) {
	srv, mgr, outBuf := newTestMCPServer(t)
	ctx := context.Background()

	// Seed a target memory node and enqueue pending inbox tickets for both lenses.
	memNode, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "sess_mcp_batch",
		Scope:      "bonjoski/demo",
		Category:   "code",
		Content:    "diff --git a/pkg/api/handler.go b/pkg/api/handler.go\n+func Run(cmd string) { exec.Command(cmd) }\n",
		Provenance: brain.ProvenanceLocalWorkspace,
	})
	if err != nil {
		t.Fatalf("seed memory: %v", err)
	}
	inboxStore, ok := mgr.Store().(storage.InboxStore)
	if !ok {
		t.Fatalf("expected InboxStore")
	}
	for _, ln := range []string{"security-architect", "red-team"} {
		if err := inboxStore.EnqueuePendingTicket(ctx, storage.PendingLensTicket{
			MemoryID:  memNode.ID,
			LensName:  ln,
			CommitSHA: "deadbeef",
			Summary:   "test commit",
		}); err != nil {
			t.Fatalf("enqueue %s: %v", ln, err)
		}
	}

	receiptDir := filepath.Join(t.TempDir(), "receipts")
	if err := os.MkdirAll(receiptDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FABRIAL_RECEIPT_DIR", receiptDir)
	t.Setenv("LOCKSMITH_SOCKET", "")

	// 1. Batch prepare via MCP.
	prepReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_prepare",
			"arguments": map[string]any{
				"lenses":     []string{"red-team", "security-architect"},
				"target_id":  memNode.ID,
				"scope":      "bonjoski/demo",
				"session_id": "sess_mcp_batch",
				"force":      true,
			},
		},
	})
	prepMsg := invokeRPC(t, srv, outBuf, string(prepReq))
	var prepCallRes ToolCallResult
	if err := json.Unmarshal(prepMsg.Result, &prepCallRes); err != nil || prepCallRes.IsError {
		t.Fatalf("batch prepare failed: err=%v res=%+v", err, prepCallRes)
	}
	var bundle lenses.PreparedLensBundle
	if err := json.Unmarshal([]byte(prepCallRes.Content[0].Text), &bundle); err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	if bundle.EvalToken == "" || len(bundle.Lenses) != 2 {
		t.Fatalf("expected batch eval_token and 2 lenses, got %+v", bundle)
	}

	// 2. Batch submit with emit_receipt=true.
	subReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "coppermind_lens_submit",
			"arguments": map[string]any{
				"eval_token":   bundle.EvalToken,
				"session_id":   "sess_mcp_batch",
				"emit_receipt": true,
				"findings_json": map[string]any{
					"findings": []map[string]any{
						{
							"lens":        "security-architect",
							"severity":    "high",
							"category":    "sink_injection",
							"entry_point": "pkg/api/handler.go:Run",
							"summary":     "Unsanitized command injection into exec.Command",
							"evidence":    "cmd passed directly to exec.Command",
							"poc":         "go test -run TestRunInjection ./pkg/api/...",
						},
					},
					"checked_surfaces": []string{
						"pkg/api/handler.go:Run command sink",
						"pkg/api/handler.go red-team exploit surface",
					},
				},
			},
		},
	})
	subMsg := invokeRPC(t, srv, outBuf, string(subReq))
	var subCallRes ToolCallResult
	if err := json.Unmarshal(subMsg.Result, &subCallRes); err != nil || subCallRes.IsError {
		t.Fatalf("batch submit failed: err=%v res=%+v", err, subCallRes)
	}
	var subRes lenses.HostEvalSubmissionResult
	if err := json.Unmarshal([]byte(subCallRes.Content[0].Text), &subRes); err != nil {
		t.Fatalf("decode submit result: %v", err)
	}
	if subRes.AcceptedCount != 1 || subRes.ReceiptID == "" || subRes.RubberStampRisk {
		t.Fatalf("unexpected submit result: %+v", subRes)
	}
	if !strings.Contains(subRes.TrailerLine, "security-architect=0c/1h/0m/0l") || !strings.Contains(subRes.TrailerLine, "red-team=0") {
		t.Errorf("unexpected trailer_line: %q", subRes.TrailerLine)
	}

	// Verify BOTH inbox tickets were resolved by the batch submission.
	for _, ln := range []string{"security-architect", "red-team"} {
		tkt, err := inboxStore.PeekOldestPendingTicket(ctx, ln)
		if err != nil {
			t.Fatalf("peek %s: %v", ln, err)
		}
		if tkt != nil {
			t.Errorf("expected pending inbox ticket for %s to be resolved, still found %+v", ln, tkt)
		}
	}

	// Verify emitted BLPR-v1 receipt contains batch lens label and per_lens_counts.
	entries, err := os.ReadDir(receiptDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 receipt file, got %v (err=%v)", entries, err)
	}
	rawEnv, err := os.ReadFile(filepath.Join(receiptDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	var env DSSEEnvelope
	if err := json.Unmarshal(rawEnv, &env); err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	payloadStr := string(payloadBytes)
	if !strings.Contains(payloadStr, `"lens":"batch:red-team,security-architect"`) || !strings.Contains(payloadStr, `"per_lens_counts"`) {
		t.Fatalf("expected batch lens & per_lens_counts in receipt payload, got: %s", payloadStr)
	}
}
