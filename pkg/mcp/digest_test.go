package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestMCPDigestPrepareSubmitRoundTripAndReplayDeny(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	store, err := sqlite.NewSQLiteStore(filepath.Join(tmp, "mcp_digest.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	// Seed an AST-indexed own-repo reference snippet and 2 ChainFindings.
	if _, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:  "index:mcp-repo",
		Category:   "code",
		Scope:      "bonjoski/mcp-repo",
		Provenance: brain.ProvenanceLocalWorkspace,
		Content:    "[pkg/tls/safe.go:1-4 | NewSafeTLS]\nfunc NewSafeTLS() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13} }",
		Metadata: map[string]string{
			"path":          "pkg/tls/safe.go",
			"lang":          ".go",
			"start_line":    "1",
			"end_line":      "4",
			"git_repo":      "mcp-repo",
			"index_managed": "true",
			"symbol":        "NewSafeTLS",
			"chunk_kind":    "func",
		},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	rep := digest.DebriefReport{
		SchemaVersion: "1.0.0",
		Tool:          "tinmind",
		SessionID:     "sess-mcp",
		GeneratedAt:   now,
		Findings: []digest.ChainFinding{
			{ChainID: "c1", RuleID: "TM-CHAIN-DOWNGRADE", CWE: "CWE-295", Severity: "CRITICAL", SessionID: "sess-mcp", StartedAt: now, EndedAt: now, Files: []string{"pkg/tls/bad.go"}, Explanation: "InsecureSkipVerify enabled", Remediation: "Use MinVersion TLS 1.3"},
			{ChainID: "c2", RuleID: "TM-CHAIN-SECRET-LEAK", CWE: "CWE-200", Severity: "HIGH", SessionID: "sess-mcp", StartedAt: now, EndedAt: now, Files: []string{"cmd/app.go"}, Explanation: "Secret fingerprint echoed", Remediation: "Scrub output"},
		},
	}
	repBytes, _ := json.Marshal(rep)
	if _, err := digest.IngestDebriefReader(ctx, mgr, strings.NewReader(string(repBytes)), digest.IngestOptions{
		RepoName: "mcp-repo",
		Scope:    "bonjoski/mcp-repo",
	}); err != nil {
		t.Fatal(err)
	}

	var outBuf bytes.Buffer
	srv := NewServer(mgr, &outBuf)
	srv.SetDefaultProject("mcp-proj")

	send := func(id int, method string, params any) JSONRPCMessage {
		pRaw, _ := json.Marshal(params)
		req := JSONRPCMessage{
			JSONRPC: "2.0",
			ID:      json.RawMessage(jsonInt(id)),
			Method:  method,
			Params:  pRaw,
		}
		resp := srv.handleMessage(ctx, &req)
		if resp == nil {
			t.Fatalf("nil response for %s", method)
		}
		return *resp
	}

	// 1. tools/list exposes both coppermind_digest_prepare and coppermind_digest_submit
	listResp := send(1, "tools/list", map[string]any{})
	if listResp.Error != nil || !strings.Contains(string(listResp.Result), "coppermind_digest_prepare") || !strings.Contains(string(listResp.Result), "coppermind_digest_submit") {
		t.Fatalf("tools/list missing digest tools: %+v", listResp)
	}

	// 2. coppermind_digest_prepare builds <4 KiB <untrusted_artifact>-fenced packet
	prepResp := send(2, "tools/call", map[string]any{
		"name": "coppermind_digest_prepare",
		"arguments": map[string]any{
			"scope":      "bonjoski/mcp-repo",
			"repo_name":  "mcp-repo",
			"session_id": "mcp-sess-1",
			"days":       30,
		},
	})
	var prepTCR ToolCallResult
	_ = json.Unmarshal(prepResp.Result, &prepTCR)
	if prepTCR.IsError {
		t.Fatalf("coppermind_digest_prepare failed: %s", prepTCR.Content[0].Text)
	}
	var bundle digest.PreparedDigestBundle
	if err := json.Unmarshal([]byte(prepTCR.Content[0].Text), &bundle); err != nil {
		t.Fatalf("unmarshal prepare bundle: %v", err)
	}
	if bundle.Skipped || bundle.EvalToken == "" {
		t.Fatalf("expected active eval_token, got %+v", bundle)
	}
	if bundle.PromptBytes <= 0 || bundle.PromptBytes >= digest.MaxDigestPromptBytes {
		t.Fatalf("expected 0 < prompt_bytes < 4096, got %d", bundle.PromptBytes)
	}
	if !strings.Contains(bundle.UserPrompt, "<untrusted_artifact ") || !strings.Contains(bundle.UserPrompt, "pkg/tls/safe.go:1-4") {
		t.Fatalf("expected <untrusted_artifact> and own-repo snippet in prompt:\n%s", bundle.UserPrompt)
	}

	// 3. coppermind_digest_submit preserves immutable deterministic counts even if LLM omits a cluster
	subResp := send(3, "tools/call", map[string]any{
		"name": "coppermind_digest_submit",
		"arguments": map[string]any{
			"eval_token": bundle.EvalToken,
			"session_id": "mcp-sess-1",
			"digest_json": map[string]any{
				"headline":      "Enforce TLS 1.3 via NewSafeTLS.",
				"key_takeaways": []string{"Mirror pkg/tls/safe.go:NewSafeTLS"},
				"cluster_guidance": []map[string]any{
					{"rule_id": "TM-CHAIN-DOWNGRADE", "cwe": "CWE-295", "coaching_note": "Use NewSafeTLS", "recommended_action": "Remove InsecureSkipVerify"},
				},
			},
		},
	})
	var subTCR ToolCallResult
	_ = json.Unmarshal(subResp.Result, &subTCR)
	if subTCR.IsError {
		t.Fatalf("coppermind_digest_submit failed: %s", subTCR.Content[0].Text)
	}
	var subRes digest.DigestSubmitResult
	if err := json.Unmarshal([]byte(subTCR.Content[0].Text), &subRes); err != nil {
		t.Fatalf("unmarshal submit result: %v", err)
	}
	if subRes.ImmutableTotalFindings != 2 || len(subRes.ImmutableClusters) != 2 {
		t.Fatalf("expected 2 immutable findings across 2 clusters, got %+v", subRes)
	}
	if !subRes.Persisted || subRes.CreatedID == "" {
		t.Fatalf("expected persisted TIER_3_DERIVED security_digest node, got %+v", subRes)
	}

	// 4. Replay of single-use eval_token MUST fail closed with UB-MCP-v1 exit_code 10
	replayResp := send(4, "tools/call", map[string]any{
		"name": "coppermind_digest_submit",
		"arguments": map[string]any{
			"eval_token":  bundle.EvalToken,
			"session_id":  "mcp-sess-1",
			"digest_json": `{"headline":"replay"}`,
		},
	})
	var replayTCR ToolCallResult
	_ = json.Unmarshal(replayResp.Result, &replayTCR)
	scBytes, _ := json.Marshal(replayTCR.StructuredContent)
	if !replayTCR.IsError || !strings.Contains(string(scBytes), "COPPERMIND_DIGEST_TOKEN_DENY") || !strings.Contains(string(scBytes), `"exit_code":10`) {
		t.Fatalf("expected UB-MCP-v1 exit_code 10 token replay denial, got %+v (structured=%s)", replayTCR, string(scBytes))
	}
}

func jsonInt(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}
