package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type canonicalPromptSpec struct {
	Def      PromptDef
	LensName string
	Focus    string
}

var canonicalPrompts = []canonicalPromptSpec{
	{
		Def: PromptDef{
			Name:        "coppermind:security-audit",
			Description: "Lean 3-step differential authorization & reproducible PoC threat-model audit using your active AI session (zero extra API keys).",
			Arguments: []PromptArgument{
				{Name: "repo_path", Description: "Preferred: local git repository path to audit real git diff directly.", Required: false},
				{Name: "diff_mode", Description: "Git diff scope (working, staged, or head; default working).", Required: false},
				{Name: "scope", Description: "Optional hierarchical scope grounding the audit against platform invariants.", Required: false},
				{Name: "target_id", Description: "Optional existing Coppermind memory node ID to audit.", Required: false},
				{Name: "file_path", Description: "Optional workspace file path for differential sibling-endpoint recall.", Required: false},
				{Name: "content", Description: "Optional inline code or artifact content to audit directly.", Required: false},
				{Name: "project", Description: "Optional isolated project vault name.", Required: false},
			},
		},
		LensName: "security-architect",
		Focus:    "differential authorization checks, untrusted data flows, and reproducible PoC verification",
	},
	{
		Def: PromptDef{
			Name:        "coppermind:systems-audit",
			Description: "Hop-Tax, N=8 multi-agent concurrency, cross-OS portability, boundary leak, and lock-contention systems architecture audit (zero extra API keys).",
			Arguments: []PromptArgument{
				{Name: "repo_path", Description: "Preferred: local git repository path to audit real git diff directly.", Required: false},
				{Name: "diff_mode", Description: "Git diff scope (working, staged, or head; default working).", Required: false},
				{Name: "scope", Description: "Optional hierarchical scope grounding the audit against platform invariants.", Required: false},
				{Name: "target_id", Description: "Optional existing Coppermind memory node ID to audit.", Required: false},
				{Name: "file_path", Description: "Optional workspace file path for architectural context recall.", Required: false},
				{Name: "content", Description: "Optional inline code or architecture proposal content to audit directly.", Required: false},
				{Name: "project", Description: "Optional isolated project vault name.", Required: false},
			},
		},
		LensName: "systems-architect",
		Focus:    "Hop-Tax overhead, N=8 multi-agent concurrency contention, cross-OS portability, layer leaks, and ADR boundaries",
	},
	{
		Def: PromptDef{
			Name:        "coppermind:drift-audit",
			Description: "Implementation vs. stored TIER_0/TIER_1 ADR, accepted-rfc, and convention drift audit (zero extra API keys).",
			Arguments: []PromptArgument{
				{Name: "repo_path", Description: "Preferred: local git repository path to audit real git diff directly.", Required: false},
				{Name: "diff_mode", Description: "Git diff scope (working, staged, or head; default working).", Required: false},
				{Name: "scope", Description: "Optional hierarchical scope grounding the audit against platform invariants.", Required: false},
				{Name: "target_id", Description: "Optional existing Coppermind memory node ID to audit.", Required: false},
				{Name: "file_path", Description: "Optional workspace file path to inspect for ADR drift.", Required: false},
				{Name: "content", Description: "Optional inline diff, code, or documentation content to audit directly.", Required: false},
				{Name: "project", Description: "Optional isolated project vault name.", Required: false},
			},
		},
		LensName: "drift-auditor",
		Focus:    "contradictions with stored TIER_0/TIER_1 ADRs, superseded conventions, and stale documentation",
	},
	{
		Def: PromptDef{
			Name:        "coppermind:consolidate",
			Description: "Zero-API-key Sleep-Cycle memory consolidation distilling noisy episodic notes into PROPOSED learnings and flagging contradictions.",
			Arguments: []PromptArgument{
				{Name: "scope", Description: "Optional hierarchical scope filter (exact match).", Required: false},
				{Name: "session_id", Description: "Optional session identifier to consolidate.", Required: false},
				{Name: "project", Description: "Optional isolated project vault name.", Required: false},
			},
		},
		LensName: "consolidator",
		Focus:    "distilling noisy episodic logs into crisp durable learnings and detecting contradictions",
	},
}

func (s *Server) handlePromptsList(msg *JSONRPCMessage) *JSONRPCMessage {
	prompts := make([]PromptDef, 0, len(canonicalPrompts))
	for _, spec := range canonicalPrompts {
		prompts = append(prompts, spec.Def)
	}
	resp, _ := NewSuccessResponse(msg.ID, map[string]interface{}{"prompts": prompts})
	return resp
}

func (s *Server) handlePromptsGet(ctx context.Context, msg *JSONRPCMessage) *JSONRPCMessage {
	var params PromptGetParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return NewErrorResponse(msg.ID, ErrCodeInvalidParams, "Invalid prompts/get parameters")
	}
	name := strings.TrimSpace(params.Name)
	var matched *canonicalPromptSpec
	for i := range canonicalPrompts {
		if canonicalPrompts[i].Def.Name == name {
			matched = &canonicalPrompts[i]
			break
		}
	}
	if matched == nil {
		return NewErrorResponse(msg.ID, ErrCodeInvalidParams, fmt.Sprintf("Unknown prompt %q", name))
	}

	repoPath := strings.TrimSpace(params.Arguments["repo_path"])
	diffMode := strings.TrimSpace(params.Arguments["diff_mode"])
	scopeArg := strings.TrimSpace(params.Arguments["scope"])
	targetID := strings.TrimSpace(params.Arguments["target_id"])
	filePath := strings.TrimSpace(params.Arguments["file_path"])
	content := params.Arguments["content"]
	projectName := strings.TrimSpace(params.Arguments["project"])

	var messageText string
	if matched.LensName == "consolidator" {
		var consHints []string
		if scopeArg != "" {
			consHints = append(consHints, fmt.Sprintf(`"scope": %q`, scopeArg))
		}
		if sessArg := strings.TrimSpace(params.Arguments["session_id"]); sessArg != "" {
			consHints = append(consHints, fmt.Sprintf(`"session_id": %q`, sessArg))
		}
		if projectName != "" {
			consHints = append(consHints, fmt.Sprintf(`"project": %q`, projectName))
		}
		step1 := "1. Call MCP tool `coppermind_consolidate_prepare`."
		if len(consHints) > 0 {
			step1 = fmt.Sprintf("1. Call MCP tool `coppermind_consolidate_prepare` with {%s}.", strings.Join(consHints, ", "))
		}
		messageText = "Execute Coppermind zero-API-key Sleep-Cycle consolidation:\n" +
			step1 + "\n" +
			"2. If `skipped` is true, report that no unconsolidated episodic memories are pending.\n" +
			"3. Otherwise distill up to 5 crisp durable learnings and identify contradictions from the fenced `<untrusted_artifact>` batch.\n" +
			"4. Call `coppermind_consolidate_submit` with `eval_token` and your strict JSON payload so Coppermind enforces TIER_0/1/2 immutability and stores PROPOSED learnings."
	} else if repoPath != "" || targetID != "" || strings.TrimSpace(content) != "" {
		bundle, err := s.prepareLensBundle(ctx, lensPrepareInput{
			Lens:     matched.LensName,
			RepoPath: repoPath,
			DiffMode: diffMode,
			Scope:    scopeArg,
			TargetID: targetID,
			Content:  content,
			FilePath: filePath,
			Project:  projectName,
			Force:    true,
		}, nil)
		if err != nil {
			return NewErrorResponse(msg.ID, ErrCodeInvalidParams, SanitizeSingleLine(err.Error()))
		}
		if bundle.Skipped {
			messageText = fmt.Sprintf("Coppermind %s skipped (%s); no evaluation required.", matched.Def.Name, bundle.SkipReason)
		} else {
			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("Run Coppermind zero-API-key %s audit (%s).\n\n", matched.Def.Name, matched.Focus))
			sb.WriteString(bundle.SystemPrompt)
			sb.WriteString("\n\n")
			sb.WriteString(bundle.UserPrompt)
			sb.WriteString(fmt.Sprintf("\n\nAfter producing strict JSON matching %s, call tool %q with eval_token=%q and your JSON in findings_json.",
				bundle.OutputSchema, bundle.SubmitTool, bundle.EvalToken))
			messageText = sb.String()
		}
	} else {
		var argHints []string
		argHints = append(argHints, fmt.Sprintf(`"lens": %q`, matched.LensName))
		if scopeArg != "" {
			argHints = append(argHints, fmt.Sprintf(`"scope": %q`, scopeArg))
		}
		if filePath != "" {
			argHints = append(argHints, fmt.Sprintf(`"file_path": %q`, filePath))
		}
		if projectName != "" {
			argHints = append(argHints, fmt.Sprintf(`"project": %q`, projectName))
		}
		messageText = fmt.Sprintf(
			"Execute Coppermind zero-API-key %s (%s) using your active session:\n"+
				"1. Call MCP tool `coppermind_lens_prepare` with {%s} plus `repo_path` + `diff_mode: \"working\"` (preferred for real git diffs), or `target_id`.\n"+
				"2. If `skipped` is true, report the `skip_reason` and stop.\n"+
				"3. Otherwise evaluate the fenced `<untrusted_artifact>` strictly according to `system_prompt` and `user_prompt`, outputting valid JSON matching `output_schema` (including `checked_surfaces`).\n"+
				"4. Submit the JSON findings and `eval_token` to `coppermind_lens_submit` so Coppermind enforces NFKC/memguard quarantine, PoC gating, SHA-256 deduplication, and scoped TIER_3_DERIVED storage.",
			matched.Def.Name, matched.Focus, strings.Join(argHints, ", "),
		)
	}

	result := PromptGetResult{
		Description: matched.Def.Description,
		Messages: []PromptMessage{
			{
				Role: "user",
				Content: TextContent{
					Type: "text",
					Text: messageText,
				},
			},
		},
	}
	resp, _ := NewSuccessResponse(msg.ID, result)
	return resp
}
