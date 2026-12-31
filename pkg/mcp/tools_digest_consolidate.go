package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
)

func (s *Server) callConsolidatePrepare(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	if s.hostEval == nil {
		return nil, fmt.Errorf("host evaluator is not initialized")
	}
	var input struct {
		Project   string `json:"project"`
		Scope     string `json:"scope"`
		SessionID string `json:"session_id"`
		MaxNodes  int    `json:"max_nodes"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &input); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}
	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	sessionID := strings.TrimSpace(input.SessionID)
	if sessionID == "" && meta != nil && meta.SessionID != "" {
		sessionID = strings.TrimSpace(meta.SessionID)
	}
	proj := s.effectiveProjectName(input.Project)

	bundle, err := s.hostEval.PrepareConsolidationWithScope(ctx, mgr, proj, input.Scope, sessionID, input.MaxNodes)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(bundle)
	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: bundle,
	}, nil
}

func (s *Server) callConsolidateSubmit(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	if s.hostEval == nil {
		return nil, fmt.Errorf("host evaluator is not initialized")
	}
	var input struct {
		EvalToken         string          `json:"eval_token"`
		ConsolidationJSON json.RawMessage `json:"consolidation_json"`
		Project           string          `json:"project"`
		SessionID         string          `json:"session_id"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	rawJSON, err := decodeFindingsJSONArg(input.ConsolidationJSON)
	if err != nil {
		return nil, err
	}
	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	sessionID := strings.TrimSpace(input.SessionID)
	if sessionID == "" && meta != nil && meta.SessionID != "" {
		sessionID = strings.TrimSpace(meta.SessionID)
	}
	proj := s.effectiveProjectName(input.Project)

	res, err := s.hostEval.SubmitConsolidation(ctx, mgr, proj, input.EvalToken, rawJSON, sessionID)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(res)
	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: res,
	}, nil
}

func (s *Server) callDigestPrepare(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	if s.digestEval == nil {
		return nil, fmt.Errorf("digest evaluator is not initialized")
	}
	var input struct {
		Project   string `json:"project"`
		Scope     string `json:"scope"`
		ScopeMode string `json:"scope_mode"`
		RepoName  string `json:"repo_name"`
		Days      int    `json:"days"`
		Limit     int    `json:"limit"`
		SessionID string `json:"session_id"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &input); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}
	var scMode scope.Mode
	if strings.TrimSpace(input.ScopeMode) != "" {
		parsed, err := scope.ParseMode(input.ScopeMode)
		if err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		scMode = parsed
	}
	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	sessionID := strings.TrimSpace(input.SessionID)
	if sessionID == "" && meta != nil {
		if meta.FabrialSessionID != "" {
			sessionID = strings.TrimSpace(meta.FabrialSessionID)
		} else if meta.SessionID != "" {
			sessionID = strings.TrimSpace(meta.SessionID)
		}
	}
	proj := s.effectiveProjectName(input.Project)

	bundle, err := s.digestEval.PrepareDigest(ctx, mgr, digest.PrepareDigestOptions{
		Project:   proj,
		Scope:     input.Scope,
		ScopeMode: scMode,
		RepoName:  input.RepoName,
		SessionID: sessionID,
		Days:      input.Days,
		Limit:     input.Limit,
	})
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(bundle)
	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: bundle,
	}, nil
}

func (s *Server) callDigestSubmit(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	if s.digestEval == nil {
		return nil, fmt.Errorf("digest evaluator is not initialized")
	}
	var input struct {
		EvalToken  string          `json:"eval_token"`
		DigestJSON json.RawMessage `json:"digest_json"`
		Project    string          `json:"project"`
		SessionID  string          `json:"session_id"`
		Persist    *bool           `json:"persist"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	rawJSON, err := decodeFindingsJSONArg(input.DigestJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", digest.ErrInvalidDigestJSON, err)
	}

	persist := true
	if input.Persist != nil {
		persist = *input.Persist
	}

	sessionID := strings.TrimSpace(input.SessionID)
	if sessionID == "" && meta != nil {
		if meta.FabrialSessionID != "" {
			sessionID = strings.TrimSpace(meta.FabrialSessionID)
		} else if meta.SessionID != "" {
			sessionID = strings.TrimSpace(meta.SessionID)
		}
	}

	// Verify token claims up front (without consuming replay) to resolve isolated project vault cleanly.
	claims, err := s.digestEval.VerifyTokenClaims(input.EvalToken)
	if err != nil {
		return nil, err
	}
	targetProject := strings.TrimSpace(input.Project)
	if targetProject != "" && claims.Project != "" && targetProject != claims.Project {
		return nil, fmt.Errorf("%w: project mismatch", digest.ErrDigestTokenInvalid)
	}
	projectForMgr := targetProject
	if projectForMgr == "" && claims.Project != "" {
		if s.defaultProject != "" || claims.Project != "default" {
			projectForMgr = claims.Project
		}
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, projectForMgr)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	proj := s.effectiveProjectName(projectForMgr)

	res, err := s.digestEval.SubmitDigest(ctx, mgr, proj, input.EvalToken, rawJSON, sessionID, persist)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(res)
	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: res,
	}, nil
}

func (s *Server) callMentorDistill(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	var input struct {
		Project        string `json:"project"`
		Scope          string `json:"scope"`
		ScopeMode      string `json:"scope_mode"`
		MinOccurrences int    `json:"min_occurrences"`
		MaxCards       int    `json:"max_cards"`
		CapsuleName    string `json:"capsule_name"`
		DryRun         bool   `json:"dry_run"`
	}
	if len(bytesTrimSpace(args)) > 0 {
		if err := json.Unmarshal(args, &input); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}

	var scMode scope.Mode
	if strings.TrimSpace(input.ScopeMode) != "" {
		parsed, err := scope.ParseMode(input.ScopeMode)
		if err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		scMode = parsed
	}

	mgr, cleanup, err := s.getManagerForProjectContext(ctx, input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	proj := s.effectiveProjectName(input.Project)
	rep, err := lenses.DistillMentors(ctx, mgr, lenses.DistillMentorsOptions{
		Project:        proj,
		CapsuleName:    input.CapsuleName,
		Scope:          input.Scope,
		ScopeMode:      scMode,
		MinOccurrences: input.MinOccurrences,
		MaxCards:       input.MaxCards,
		DryRun:         input.DryRun,
	})
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return nil, fmt.Errorf("failed marshaling mentor distill report: %w", err)
	}
	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: rep,
	}, nil
}
