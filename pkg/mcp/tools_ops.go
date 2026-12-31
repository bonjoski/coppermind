package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/brief"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func (s *Server) callProject(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	var input struct {
		Action string `json:"action"`
		Name   string `json:"name"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	if s.projectMgr == nil {
		return nil, fmt.Errorf("project manager not available")
	}

	switch input.Action {
	case "list":
		projects, err := s.projectMgr.ListProjects()
		if err != nil {
			return nil, err
		}
		var sb strings.Builder
		sb.WriteString("Available Project Vaults:\n")
		for _, p := range projects {
			mark := " "
			if p.IsActive {
				mark = "*"
			}
			fmt.Fprintf(&sb, "%s %-12s [%s]\n", mark, p.Name, p.DBPath)
		}
		return &ToolCallResult{
			Content: []TextContent{{Type: "text", Text: strings.TrimSpace(sb.String())}},
		}, nil
	case "use", "switch":
		if input.Name == "" {
			return nil, fmt.Errorf("name is required for 'use' action")
		}
		if err := s.projectMgr.SetCurrentProject(input.Name); err != nil {
			return nil, err
		}
		return &ToolCallResult{
			Content: []TextContent{{Type: "text", Text: fmt.Sprintf("Switched active project vault to %q", input.Name)}},
		}, nil
	case "create":
		if input.Name == "" {
			return nil, fmt.Errorf("name is required for 'create' action")
		}
		p, err := s.projectMgr.CreateProject(input.Name)
		if err != nil {
			return nil, err
		}
		return &ToolCallResult{
			Content: []TextContent{{Type: "text", Text: fmt.Sprintf("Created isolated project vault %q at %s", p.Name, p.DataDir)}},
		}, nil
	default:
		return nil, fmt.Errorf("unknown action %q: must be list, use, or create", input.Action)
	}
}

func (s *Server) callScratchpad(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	var input struct {
		Action        string `json:"action"`
		Key           string `json:"key"`
		Value         string `json:"value"`
		ExpectedValue string `json:"expected_value"`
		TTLSeconds    int    `json:"ttl_seconds"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	sp := s.manager.Scratchpad()
	var text string

	switch input.Action {
	case "get":
		val, ok := sp.Get(ctx, input.Key)
		if !ok {
			text = fmt.Sprintf("Key %q not found or expired", input.Key)
		} else {
			text = val
		}
	case "set":
		ttl := time.Duration(input.TTLSeconds) * time.Second
		if err := sp.Set(ctx, input.Key, input.Value, ttl); err != nil {
			return nil, err
		}
		text = fmt.Sprintf("Set %q successfully", input.Key)
	case "cas":
		ttl := time.Duration(input.TTLSeconds) * time.Second
		casSp, ok := sp.(scratchpad.CASScratchpad)
		if !ok {
			return nil, fmt.Errorf("scratchpad backend does not support atomic CAS")
		}
		swapped, err := casSp.CompareAndSwap(ctx, input.Key, input.ExpectedValue, input.Value, ttl)
		if err != nil {
			return nil, err
		}
		if swapped {
			text = fmt.Sprintf("CAS succeeded: updated %q atomically", input.Key)
		} else {
			text = fmt.Sprintf("CAS conflict: current value of %q did not match expected_value", input.Key)
		}
	case "delete":
		if err := sp.Delete(ctx, input.Key); err != nil {
			return nil, err
		}
		text = fmt.Sprintf("Deleted %q", input.Key)
	case "lock":
		ttl := time.Duration(input.TTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = 60 * time.Second
		}
		_, err := sp.AcquireLock(ctx, input.Key, ttl)
		if err != nil {
			return nil, err
		}
		text = fmt.Sprintf("Acquired lock on %q for %v", input.Key, ttl)
	case "keys":
		keys := sp.Keys(ctx)
		text = fmt.Sprintf("Active scratchpad keys (%d): %s", len(keys), strings.Join(keys, ", "))
	default:
		return nil, fmt.Errorf("unknown scratchpad action %q", input.Action)
	}

	return &ToolCallResult{
		Content: []TextContent{{Type: "text", Text: text}},
	}, nil
}

func (s *Server) callDispatchTask(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	if s.broker == nil {
		return nil, fmt.Errorf("task broker is not active in this session")
	}

	var input struct {
		TaskType  string                 `json:"task_type"`
		SessionID string                 `json:"session_id"`
		Payload   map[string]interface{} `json:"payload"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	if input.TaskType == "" {
		return nil, fmt.Errorf("task_type is required")
	}
	if input.SessionID == "" {
		input.SessionID = "default"
	}

	task := &queue.TaskEnvelope{
		SessionID: input.SessionID,
		Type:      queue.TaskType(input.TaskType),
		Payload:   input.Payload,
	}

	topic := fmt.Sprintf("tasks.%s", input.TaskType)
	if err := s.broker.Publish(ctx, topic, task); err != nil {
		return nil, fmt.Errorf("failed to dispatch task: %w", err)
	}

	msg := fmt.Sprintf("✓ Dispatched task [%s] of type %q for session %q onto message bus",
		task.ID, task.Type, task.SessionID)
	return &ToolCallResult{
		Content: []TextContent{{Type: "text", Text: msg}},
	}, nil
}

func (s *Server) callStatus(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	var input struct {
		Project           string `json:"project"`
		Scope             string `json:"scope"`
		ScopeMode         string `json:"scope_mode"`
		RepoDir           string `json:"repo_dir"`
		IncludeTestHealth *bool  `json:"include_test_health"`
	}
	if len(bytesTrimSpace(args)) > 0 {
		if err := json.Unmarshal(args, &input); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	totalMemories, err := mgr.Count(ctx, "")
	if err != nil {
		return nil, err
	}
	keys := mgr.Scratchpad().Keys(ctx)

	workerStatus := "Inactive"
	if s.worker != nil {
		metrics := s.worker.Metrics()
		workerStatus = fmt.Sprintf("Active (Processed: %d, Failed: %d)", metrics.TasksProcessed, metrics.TasksFailed)
		if len(metrics.Failures) > 0 {
			limit := len(metrics.Failures)
			if limit > 5 {
				limit = 5
			}
			var parts []string
			for _, f := range metrics.Failures[:limit] {
				parts = append(parts, fmt.Sprintf("%s x%d (last: %s)", f.Reason, f.Count, f.LastError))
			}
			workerStatus += "\n  Failures: " + strings.Join(parts, "; ")
		}
	}

	includeHealth := input.IncludeTestHealth == nil || *input.IncludeTestHealth
	var testHealth *coverage.TestHealthScorecard
	if includeHealth && mgr.Store() != nil {
		scMode := scope.ModeExact
		if strings.TrimSpace(input.ScopeMode) != "" {
			parsed, pErr := scope.ParseMode(input.ScopeMode)
			if pErr != nil {
				return nil, fmt.Errorf("validation failed: %w", pErr)
			}
			scMode = parsed
		}

		explicitRepo := strings.TrimSpace(input.RepoDir)
		explicitScope := strings.TrimSpace(input.Scope)
		var (
			resolvedScope string
			repoRoot      string
		)
		if explicitRepo != "" {
			var gitInfo coverage.GitRepoInfo
			resolvedScope, gitInfo, err = coverage.ResolveScopeAndGit(ctx, explicitScope, explicitRepo)
			if err != nil {
				return nil, fmt.Errorf("validation failed: %w", err)
			}
			if gitInfo.IsGit && gitInfo.RepoRoot != "" {
				repoRoot = gitInfo.RepoRoot
			} else {
				repoRoot = explicitRepo
			}
		} else if explicitScope != "" {
			resolvedScope, err = scope.Normalize(explicitScope)
			if err != nil {
				return nil, fmt.Errorf("validation failed: %w", err)
			}
			if scMode == scope.ModeExact {
				gitInfo := coverage.DetectGitRepo(ctx, "")
				cwdManifestScope, _ := scope.ResolveFromDir("", gitInfo.RepoRoot)
				if cwdManifestScope != "" && resolvedScope == cwdManifestScope && gitInfo.IsGit && gitInfo.RepoRoot != "" {
					repoRoot = gitInfo.RepoRoot
				}
			}
		} else {
			cwdScope, gitInfo, sErr := coverage.ResolveScopeAndGit(ctx, "", "")
			if sErr != nil {
				return nil, fmt.Errorf("validation failed: %w", sErr)
			}
			resolvedScope = cwdScope
			if scMode == scope.ModeExact && gitInfo.IsGit && gitInfo.RepoRoot != "" {
				cwdManifestScope, _ := scope.ResolveFromDir("", gitInfo.RepoRoot)
				if resolvedScope == cwdManifestScope {
					repoRoot = gitInfo.RepoRoot
				}
			}
		}

		var allowScope func(string) bool
		if pol, ok := mgr.Policy(); ok {
			if !pol.ScopeAllowed(resolvedScope) {
				return nil, fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, resolvedScope)
			}
			if scMode == scope.ModeAll && !pol.ScopeAllowed("") {
				return nil, fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied)
			}
			allowScope = pol.ScopeAllowed
		}

		testHealth, err = coverage.ComputeTestHealth(ctx, mgr.Store(), coverage.TestHealthOptions{
			Scope:      resolvedScope,
			ScopeMode:  scMode,
			AllowScope: allowScope,
			RepoRoot:   repoRoot,
		})
		if err != nil {
			return nil, err
		}
	}

	uptimeStr := time.Since(s.startTime).Round(time.Second).String()
	status := fmt.Sprintf(
		"Coppermind Memory Status:\n"+
			"• Total Stored Memories: %d\n"+
			"• Active Scratchpad Keys: %d\n"+
			"• Background Task Worker: %s\n"+
			"• Uptime: %s\n"+
			"• Protocol: MCP JSON-RPC 2.0 (STDIO / SSE)\n"+
			"• Storage Engine: Pure-Go SQLite WAL Mode + L2 Cosine Vector Index",
		totalMemories,
		len(keys),
		workerStatus,
		uptimeStr,
	)
	if testHealth != nil {
		status += "\n\n" + strings.TrimRight(coverage.FormatTestHealthSummary(testHealth), "\n")
	}

	structured := map[string]any{
		"total_memories":         totalMemories,
		"active_scratchpad_keys": len(keys),
		"worker_status":          workerStatus,
		"uptime":                 uptimeStr,
	}
	if testHealth != nil {
		structured["scope"] = testHealth.Scope
		structured["test_health"] = testHealth
	}

	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: status}},
		StructuredContent: structured,
	}, nil
}

func (s *Server) callBrief(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	var input struct {
		Project      string   `json:"project"`
		Scope        string   `json:"scope"`
		ScopeMode    string   `json:"scope_mode"`
		MaxTokens    int      `json:"max_tokens"`
		IncludeWhy   bool     `json:"include_why"`
		RepoDir      string   `json:"repo_dir"`
		TouchedFiles []string `json:"touched_files"`
		DetectedSDKs []string `json:"detected_sdks"`
	}
	if len(bytesTrimSpace(args)) > 0 {
		if err := json.Unmarshal(args, &input); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	res, err := brief.Compile(ctx, mgr, brief.BriefRequest{
		RepoDir:      strings.TrimSpace(input.RepoDir),
		Scope:        strings.TrimSpace(input.Scope),
		ScopeMode:    strings.TrimSpace(input.ScopeMode),
		IncludeWhy:   input.IncludeWhy,
		MaxTokens:    input.MaxTokens,
		TouchedFiles: input.TouchedFiles,
		DetectedSDKs: input.DetectedSDKs,
	})
	if err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: res.Markdown}},
		StructuredContent: res,
	}, nil
}

func (s *Server) callCoverageSummary(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	var input struct {
		Project   string `json:"project"`
		Scope     string `json:"scope"`
		ScopeMode string `json:"scope_mode"`
		RepoDir   string `json:"repo_dir"`
		BaseRef   string `json:"base_ref"`
		Limit     int    `json:"limit"`
	}
	if len(bytesTrimSpace(args)) > 0 {
		if err := json.Unmarshal(args, &input); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}

	scMode := scope.ModeExact
	if strings.TrimSpace(input.ScopeMode) != "" {
		parsed, err := scope.ParseMode(input.ScopeMode)
		if err != nil {
			return nil, fmt.Errorf("validation failed: %w", err)
		}
		scMode = parsed
	}

	repoDir := strings.TrimSpace(input.RepoDir)
	resolvedScope, _, err := coverage.ResolveScopeAndGit(ctx, input.Scope, repoDir)
	if err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	if mgr == nil || mgr.Store() == nil {
		return nil, fmt.Errorf("coverage store is unavailable")
	}
	var allowScope func(string) bool
	if pol, ok := mgr.Policy(); ok {
		if !pol.ScopeAllowed(resolvedScope) {
			return nil, fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, resolvedScope)
		}
		if scMode == scope.ModeAll && !pol.ScopeAllowed("") {
			return nil, fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied)
		}
		allowScope = pol.ScopeAllowed
	}

	covStore, ok := mgr.Store().(storage.CoverageStore)
	if !ok {
		return nil, fmt.Errorf("coverage summary requires local SQLite WAL storage")
	}

	summary, err := coverage.GetSummary(ctx, covStore, coverage.SummaryOptions{
		Scope:      resolvedScope,
		ScopeMode:  scMode,
		AllowScope: allowScope,
		RepoRoot:   repoDir,
		BaseRef:    strings.TrimSpace(input.BaseRef),
		Limit:      input.Limit,
	})
	if err != nil {
		return nil, err
	}

	raw, err := json.Marshal(summary)
	if err != nil {
		return nil, fmt.Errorf("failed marshaling coverage summary: %w", err)
	}
	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: summary,
	}, nil
}
