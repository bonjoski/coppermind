package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/brief"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/coppermind/pkg/graph"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/security"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
	"github.com/bonjoski/coppermind/pkg/version"
	"github.com/bonjoski/coppermind/pkg/worker"
)

// Server implements a native Model Context Protocol (MCP) server over STDIO or arbitrary streams.
type Server struct {
	manager          *brain.Manager
	defaultProject   string
	projectMgr       *project.Manager
	mentorLens       *lenses.SQLiteMentorLens
	requirementsLens *lenses.SQLiteRequirementsLens
	lensConfig       *lenses.LensesConfig
	hostEval         *lenses.DefaultHostEvaluator
	digestEval       *digest.HostDigestEvaluator
	broker           queue.Broker
	worker           *worker.CognitiveWorker
	inMu             sync.Mutex
	outMu            sync.Mutex
	writer           io.Writer
	startTime        time.Time

	streamReadTimeout  time.Duration
	streamWriteTimeout time.Duration
}

// NewServer creates a new MCP server wrapping the brain manager.
func NewServer(manager *brain.Manager, out io.Writer) *Server {
	if out == nil {
		out = os.Stdout
	}
	var ml *lenses.SQLiteMentorLens
	var rl *lenses.SQLiteRequirementsLens
	if manager != nil {
		embedder := embedding.NewLocalHashEmbedder(128)
		ml = lenses.NewSQLiteMentorLens(manager.Store(), embedder)
		rl = lenses.NewSQLiteRequirementsLens(manager.Store(), embedder)
	} else {
		embedder := embedding.NewLocalHashEmbedder(128)
		ml = lenses.NewSQLiteMentorLens(nil, embedder)
		rl = lenses.NewSQLiteRequirementsLens(nil, embedder)
	}
	lensCfg := lenses.DefaultConfig()
	hostEv, _ := lenses.NewDefaultHostEvaluator(manager, "default", lensCfg)
	digestEv, _ := digest.NewHostDigestEvaluator("default")
	return &Server{
		manager:          manager,
		projectMgr:       project.NewManager(""),
		mentorLens:       ml,
		requirementsLens: rl,
		lensConfig:       lensCfg,
		hostEval:         hostEv,
		digestEval:       digestEv,
		writer:           out,
		startTime:        time.Now(),
	}
}

// SetWorker binds the message broker and background worker.
func (s *Server) SetWorker(broker queue.Broker, w *worker.CognitiveWorker) {
	s.broker = broker
	s.worker = w
}

// SetStreamDeadlines configures per-frame read and write deadlines applied by ServeStream
// whenever in/out implement SetReadDeadline/SetWriteDeadline (e.g., net.Conn). Zero leaves
// deadlines untouched so interactive stdio sessions can idle safely.
func (s *Server) SetStreamDeadlines(readTimeout, writeTimeout time.Duration) {
	s.streamReadTimeout = readTimeout
	s.streamWriteTimeout = writeTimeout
}

// SetDefaultProject records the active vault name bound to s.manager so repeated
// MCP tool calls targeting the exact same project reuse the warm lock-free vector slab
// instead of reopening SQLiteStore on every call. Preserves exact trimmed case to avoid
// aliasing distinct vault directories on case-sensitive Linux filesystems.
func (s *Server) SetDefaultProject(projectName string) {
	trimmed := strings.TrimSpace(projectName)
	s.defaultProject = trimmed
	if s.hostEval != nil && trimmed != "" {
		s.hostEval.SetDefaultProject(trimmed)
	}
	if s.digestEval != nil && trimmed != "" {
		s.digestEval.SetDefaultProject(trimmed)
	}
}

func (s *Server) effectiveProjectName(raw string) string {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return trimmed
	}
	if s.defaultProject != "" {
		return s.defaultProject
	}
	return "default"
}

// ServeSTDIO starts reading JSON-RPC 2.0 messages from in and writing responses to the configured output.
func (s *Server) ServeSTDIO(ctx context.Context, in io.Reader) error {
	return s.ServeStream(ctx, in, s.writer)
}

// ServeStream reads JSON-RPC 2.0 messages from in and writes responses to out.
func (s *Server) ServeStream(ctx context.Context, in io.Reader, out io.Writer) error {
	tr := &deadlineTrackingReader{r: in}
	scanner := bufio.NewScanner(tr)
	// Buffer size for handling large tool call payloads
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, dropStreamCR(data[:i]), nil
		}
		if atEOF && len(data) > 0 {
			// Never flush an un-terminated partial frame when Read failed (e.g., deadline exceeded).
			if tr.lastErr != nil && !errors.Is(tr.lastErr, io.EOF) {
				return len(data), nil, tr.lastErr
			}
			return len(data), dropStreamCR(data), nil
		}
		return 0, nil, nil
	})

	type readDeadlineSetter interface {
		SetReadDeadline(time.Time) error
	}
	type writeDeadlineSetter interface {
		SetWriteDeadline(time.Time) error
	}
	rds, hasRDS := in.(readDeadlineSetter)
	wds, hasWDS := out.(writeDeadlineSetter)
	refreshRead := func() {
		if hasRDS && s.streamReadTimeout > 0 {
			_ = rds.SetReadDeadline(time.Now().Add(s.streamReadTimeout))
		}
	}
	refreshWrite := func() {
		if hasWDS && s.streamWriteTimeout > 0 {
			_ = wds.SetWriteDeadline(time.Now().Add(s.streamWriteTimeout))
		}
	}

	var writeMu sync.Mutex
	for {
		refreshRead()
		if !scanner.Scan() {
			break
		}
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}

		var msg JSONRPCMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			errResp := NewErrorResponse(nil, ErrCodeParseError, "Invalid JSON-RPC 2.0 payload")
			data, _ := json.Marshal(errResp)
			writeMu.Lock()
			refreshWrite()
			_, wErr := out.Write(append(data, '\n'))
			writeMu.Unlock()
			if wErr != nil {
				return wErr
			}
			continue
		}

		resp := s.handleMessage(ctx, &msg)
		if resp != nil {
			data, err := json.Marshal(resp)
			if err != nil {
				return err
			}
			writeMu.Lock()
			refreshWrite()
			_, err = out.Write(append(data, '\n'))
			writeMu.Unlock()
			if err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

type deadlineTrackingReader struct {
	r       io.Reader
	lastErr error
}

func (tr *deadlineTrackingReader) Read(p []byte) (int, error) {
	n, err := tr.r.Read(p)
	if err != nil {
		tr.lastErr = err
	}
	return n, err
}

func dropStreamCR(data []byte) []byte {
	if len(data) > 0 && data[len(data)-1] == '\r' {
		return data[:len(data)-1]
	}
	return data
}

func (s *Server) writeMessage(msg *JSONRPCMessage) error {
	s.outMu.Lock()
	defer s.outMu.Unlock()

	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = s.writer.Write(data)
	return err
}

func (s *Server) handleMessage(ctx context.Context, msg *JSONRPCMessage) *JSONRPCMessage {
	switch msg.Method {
	case "initialize":
		return s.handleInitialize(msg)
	case "notifications/initialized":
		// Per MCP spec, notifications do not return a response
		return nil
	case "tools/list":
		return s.handleToolsList(msg)
	case "tools/call":
		return s.handleToolsCall(ctx, msg)
	case "prompts/list":
		return s.handlePromptsList(msg)
	case "prompts/get":
		return s.handlePromptsGet(ctx, msg)
	case "resources/list":
		return s.handleResourcesList(msg)
	case "resources/read":
		return s.handleResourcesRead(ctx, msg)
	case "ping":
		resp, _ := NewSuccessResponse(msg.ID, map[string]string{"status": "ok"})
		return resp
	default:
		// If ID is null or missing, it's a notification
		if len(msg.ID) == 0 {
			return nil
		}
		return NewErrorResponse(msg.ID, ErrCodeMethodNotFound, fmt.Sprintf("Method %q not supported", msg.Method))
	}
}

func (s *Server) handleInitialize(msg *JSONRPCMessage) *JSONRPCMessage {
	result := map[string]interface{}{
		"protocolVersion": "2024-11-05",
		"serverInfo": map[string]string{
			"name":    "coppermind",
			"version": version.Version,
		},
		"capabilities": map[string]interface{}{
			"tools": map[string]bool{
				"listChanged": false,
			},
			"prompts": map[string]bool{
				"listChanged": false,
			},
			"resources": map[string]bool{
				"subscribe":   false,
				"listChanged": false,
			},
		},
	}
	resp, _ := NewSuccessResponse(msg.ID, result)
	return resp
}

// ToolNames returns the canonical ordered list of registered MCP tool names from the live server registry.
func ToolNames() []string {
	defs := registeredToolDefs()
	names := make([]string, len(defs))
	for i, d := range defs {
		names[i] = d.Name
	}
	return names
}

func (s *Server) handleToolsList(msg *JSONRPCMessage) *JSONRPCMessage {
	resp, _ := NewSuccessResponse(msg.ID, map[string]interface{}{"tools": registeredToolDefs()})
	return resp
}

func registeredToolDefs() []ToolDef {
	return []ToolDef{
		{
			Name:        "coppermind_remember",
			Description: "Persist an architectural invariant, decision, pattern, or finding into long-term agent memory.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"content": { "type": "string", "description": "The exact fact, insight, or invariant to remember." },
					"category": { "type": "string", "description": "Category (e.g. architecture, convention, bug_fix, runbook, personal)." },
					"project": { "type": "string", "description": "Optional isolated project vault name (e.g. github, personal, work)." },
					"scope": { "type": "string", "description": "Optional canonical hierarchical scope within the vault (e.g. platform, platform/payments, platform/payments/webhooks). Empty means vault-global." },
					"session_id": { "type": "string", "description": "Optional session/worktree identifier." },
					"provenance": { "type": "string", "enum": ["TRUST_LOCAL_WORKSPACE", "TAINT_EXTERNAL_USER", "TAINT_UNTRUSTED_WEB"] },
					"supersedes": { "type": "string", "description": "Optional UUID of previous memory to supersede and tombstone." },
					"rationale": { "type": "string", "description": "Mandatory rationale when superseding an existing memory." },
					"advisory_ref": { "type": "string", "description": "Optional advisory reference (e.g. ADR-042)." },
					"author_role": { "type": "string", "description": "Optional author role (e.g. architect, product_owner, developer)." }
				},
				"required": ["content"]
			}`),
		},
		{
			Name:        "coppermind_recall",
			Description: "Perform semantic and hybrid search over stored memories in a project vault, optionally filtering by memory lens (including lens='mentor' for passive security nudges and lens='requirements' for ephemeral PO abuse-case acceptance criteria) or auto-attaching observations.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"query": { "type": "string", "description": "Natural language query or ephemeral user story text to search/match." },
					"project": { "type": "string", "description": "Optional isolated project vault name (e.g. github, personal, work)." },
					"scope": { "type": "string", "description": "Optional canonical hierarchical scope within the vault (e.g. platform/payments/webhooks). Defaults to ancestor-inheriting recall excluding sibling branches." },
					"scope_mode": { "type": "string", "enum": ["ancestors", "exact", "subtree", "lineage", "all"], "description": "How scope matches candidate memories (default: ancestors)." },
					"category": { "type": "string", "description": "Optional category filter." },
					"session_id": { "type": "string", "description": "Optional session filter." },
					"limit": { "type": "integer", "description": "Max results to return (default 5; hard ceiling 2 for lens='mentor', 3 for lens='requirements')." },
					"min_score": { "type": "number", "description": "Minimum similarity score threshold (default 0.0)." },
					"lens": { "type": "string", "description": "Optional memory lens filter (e.g. mentor, requirements, security-architect, systems-architect, drift-auditor, synthesizer)." },
					"detected_sdks": { "type": "array", "items": { "type": "string" }, "description": "Optional detected SDK/framework hints when lens='mentor' (e.g. ['openai', 'mcp', 'pgvector'])." },
					"triggers": { "type": "array", "items": { "type": "string" }, "description": "Optional 5-Q blast-radius trigger flags when lens='requirements' (auth_data_money, ai_rag_context, ai_state_mutation, supply_chain_mcp, secrets_pii)." },
					"include_why": { "type": "boolean", "description": "When lens='requirements', include plain-English 1-sentence business impact and optional kata link (default false)." },
					"include_observations": { "type": "boolean", "description": "Whether to auto-attach linked memory lens observations to recalled memories (default true)." },
					"include_superseded": { "type": "boolean", "description": "Whether to include superseded historical memories in results (default false)." },
					"tier": { "type": "string", "description": "Optional authority tier filter (e.g. TIER_1_ARCHITECTURE)." },
					"since": { "type": "string", "description": "Optional lower temporal bound (e.g. 24h, 7d, 30d, YYYY-MM-DD, RFC3339)." },
					"before": { "type": "string", "description": "Optional upper temporal bound (e.g. 24h, 7d, YYYY-MM-DD, RFC3339)." },
					"hops": { "type": "integer", "description": "Optional knowledge graph expansion depth (0, 1, or 2; default 1)." },
					"emit_receipt": { "type": "boolean", "description": "When true and FABRIAL_RECEIPT_DIR is set, atomically emit a BLPR-v1 ideation receipt (signed via LOCKSMITH_SOCKET when reachable)." }
				},
				"required": ["query"]
			}`),
		},
		{
			Name:        "coppermind_project",
			Description: "List, switch, or inspect isolated project vaults (e.g. github, personal, work).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"action": { "type": "string", "enum": ["list", "use", "create"], "description": "Project action to perform." },
					"name": { "type": "string", "description": "Project name for use or create actions." }
				},
				"required": ["action"]
			}`),
		},
		{
			Name:        "coppermind_scratchpad",
			Description: "Interact with fast working memory (ephemeral key-value state, locks, atomic CAS handoffs, and subagent coordination).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"action": { "type": "string", "enum": ["get", "set", "cas", "delete", "lock", "keys"] },
					"key": { "type": "string", "description": "Key name." },
					"value": { "type": "string", "description": "Value to set (for 'set' or 'cas' action)." },
					"expected_value": { "type": "string", "description": "Expected current value for atomic 'cas' action (empty string = create-if-absent)." },
					"ttl_seconds": { "type": "integer", "description": "TTL in seconds for set, cas, or lock (default 300)." }
				},
				"required": ["action"]
			}`),
		},
		{
			Name:        "coppermind_status",
			Description: "Inspect AI memory system health, record counts, scratchpad state, and longitudinal Test-Maturity Scorecard.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"project": { "type": "string", "description": "Optional isolated project vault name (e.g. github, personal, work)." },
					"scope": { "type": "string", "description": "Optional canonical hierarchical scope within the vault." },
					"scope_mode": { "type": "string", "enum": ["exact", "ancestors", "subtree", "lineage", "all"], "description": "Scope matching mode for test-health scorecard (default: exact)." },
					"repo_dir": { "type": "string", "description": "Optional repository root directory for static adversarial test mix inspection." },
					"include_test_health": { "type": "boolean", "description": "Include longitudinal Test-Maturity Scorecard summary (default: true)." }
				}
			}`),
		},
		{
			Name:        "coppermind_brief",
			Description: "Compile a deterministic <=800-token 4-slot workspace context brief (invariants, open alerts/inbox, recent decisions/dead-ends, active handoffs & mentor nudges) using read-only SQLite WAL queries.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"project": { "type": "string", "description": "Optional isolated project vault name (e.g. github, personal, work)." },
					"scope": { "type": "string", "description": "Optional canonical hierarchical scope within the vault." },
					"scope_mode": { "type": "string", "enum": ["ancestors", "exact", "subtree", "lineage", "all"], "description": "Scope matching mode (default: ancestors)." },
					"max_tokens": { "type": "integer", "description": "Token budget ceiling (default and hard cap: 800)." },
					"include_why": { "type": "boolean", "description": "Include retrieval provenance metadata explaining why each slot item was included." },
					"repo_dir": { "type": "string", "description": "Optional repository root directory for git branch/dirty-file detection." },
					"touched_files": { "type": "array", "items": { "type": "string" }, "description": "Optional relative touched file paths for Slot 1 invariants and Slot 4 Guardrails matching." },
					"detected_sdks": { "type": "array", "items": { "type": "string" }, "description": "Optional SDK/framework hints (max 16) for Slot 4 Guardrails mentor matching." }
				}
			}`),
		},
		{
			Name:        "coppermind_dispatch_task",
			Description: "Dispatch an asynchronous memory workflow onto the RabbitMQ/AMQP message bus (e.g. session reflection, memory defragmentation, or analytical lens reflection).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"task_type": { "type": "string", "enum": ["summarize_session", "deep_reflect", "defrag_memory", "reflect"], "description": "Type of memory task to execute in the background." },
					"session_id": { "type": "string", "description": "Target session/worktree identifier." },
					"payload": { "type": "object", "description": "Optional arbitrary JSON parameters for the task (e.g. {'lens': 'security-architect'})." }
				},
				"required": ["task_type"]
			}`),
		},
		{
			Name:        "coppermind_lens_prepare",
			Description: "Prepare a zero-API-key host-evaluated memory lens prompt bundle (single lens or batched multi-lens array) bound to a real git diff (via repo_path + diff_mode) or memory node, with radar/RFC recall, code-aware secret redaction, XML <untrusted_artifact> fencing, and a single-use HMAC-SHA512 eval_token.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"lens": { "type": "string", "enum": ["security-architect", "systems-architect", "drift-auditor", "synthesizer", "red-team", "devils-advocate"], "description": "Single memory lens persona to prepare (mutually exclusive with lenses and preset)." },
					"lenses": { "type": "array", "items": { "type": "string", "enum": ["security-architect", "systems-architect", "drift-auditor", "synthesizer", "red-team", "devils-advocate"] }, "minItems": 2, "maxItems": 6, "description": "Batched multi-lens personas (2..6) evaluated in a single diff/recall/token pass (mutually exclusive with lens, preset, and from_inbox)." },
					"preset": { "type": "string", "enum": ["gate2", "ideation"], "description": "Preferred shorthand preset ('gate2' = canonical 4-lens pre-commit batch; 'ideation' = 2-lens devils-advocate + synthesizer RFC stress-test batch; mutually exclusive with lens, lenses, and from_inbox)." },
					"repo_path": { "type": "string", "description": "Preferred: path to local git repository to read real git diff directly off disk (bound into eval_token SHA-512)." },
					"diff_mode": { "type": "string", "enum": ["working", "staged", "head"], "description": "Git diff scope when repo_path is provided (default: working = staged+unstaged+untracked)." },
					"file_paths": { "type": "array", "items": { "type": "string" }, "description": "Optional relative file paths within repo_path to narrow the git diff." },
					"since_eval_token": { "type": "string", "description": "Optional prior-round eval_token (up to 60m old) for Round 2+ incremental delta re-verification with <verify_fixes> injection (requires repo_path; incompatible with from_inbox and diff_mode=head)." },
					"target_id": { "type": "string", "description": "Existing Coppermind memory node ID to inspect." },
					"content": { "type": "string", "description": "Inline candidate code or diff content to inspect (bounded to 24,000 chars and secret-redacted; prefer repo_path for real git diffs)." },
					"file_path": { "type": "string", "description": "Optional workspace file path for differential sibling-endpoint retrieval." },
					"project": { "type": "string", "description": "Optional isolated project vault name." },
					"scope": { "type": "string", "description": "Optional hierarchical scope grounding the lens audit against ancestor platform invariants." },
					"session_id": { "type": "string", "description": "Optional session/worktree identifier cryptographically bound into eval_token." },
					"from_inbox": { "type": "boolean", "description": "When true, automatically pop the oldest pending commit review ticket from the zero-key Pending Lens Inbox (single-lens only)." },
					"force": { "type": "boolean", "description": "Bypass zero-cost pre-filter gate even when no sensitive sinks match (default false)." }
				}
			}`),
		},
		{
			Name:        "coppermind_lens_submit",
			Description: "Validate a single-use HMAC-SHA512 eval_token and ingest host-evaluated JSON findings (and checked_surfaces attestation) through deterministic NFKC/memguard quarantine, EnforcePoCGate, SHA-512 deduplication, scoped TIER_3_DERIVED persistence, and optional BLPR-v1 receipt emission.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"eval_token": { "type": "string", "description": "Single-use HMAC-SHA512 eval_token returned by coppermind_lens_prepare." },
					"findings_json": { "description": "Strict JSON string or object matching {\"findings\": [...], \"checked_surfaces\": [...]} produced by the host AI model." },
					"project": { "type": "string", "description": "Optional isolated project vault name (must match eval_token project if provided)." },
					"session_id": { "type": "string", "description": "Session/worktree identifier (must match eval_token session_id when token is session-bound)." },
					"emit_receipt": { "type": "boolean", "description": "When true and FABRIAL_RECEIPT_DIR is set, atomically emit a BLPR-v1 receipt (signed via LOCKSMITH_SOCKET when reachable)." },
					"resolve_prior_round": { "type": "boolean", "description": "Automatically resolve superseded prior-round pre-commit working observations for the same worktree/session when clean (default true)." },
					"resolved_observation_ids": { "type": "array", "items": { "type": "string" }, "description": "Optional prior-round observation IDs verified fixed in a partial/delta round (honored only when also HMAC-bound in claims.VerifyFixIDs)." },
					"regression_tests": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional map of observation_id -> repo-relative test_file:TestFunc verifying a substantive regression test hunk was added." },
					"regression_waivers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional map of observation_id -> explicit >=16-char waiver reason for non-code/doc/config fixes." }
				},
				"required": ["eval_token", "findings_json"]
			}`),
		},
		{
			Name:        "coppermind_consolidate_prepare",
			Description: "Prepare a zero-API-key Sleep-Cycle memory consolidation bundle of up to 30 unconsolidated TIER_3_EPISODIC memories fenced inside <untrusted_artifact> tags with a single-use HMAC-SHA256 eval_token.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"project": { "type": "string", "description": "Optional isolated project vault name." },
					"scope": { "type": "string", "description": "Optional hierarchical scope filter." },
					"session_id": { "type": "string", "description": "Optional session filter." },
					"max_nodes": { "type": "integer", "description": "Max episodic candidates to bundle (default 30, ceiling 30)." }
				}
			}`),
		},
		{
			Name:        "coppermind_consolidate_submit",
			Description: "Validate a single-use HMAC-SHA256 consolidation eval_token, persist synthesized learnings strictly as PROPOSED/TIER_3_DERIVED, record contradiction graph edges, and supersede ONLY allowlisted TIER_3_EPISODIC candidates.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"eval_token": { "type": "string", "description": "Single-use HMAC-SHA256 eval_token from coppermind_consolidate_prepare." },
					"consolidation_json": { "description": "Strict JSON object matching {\"learnings\":[...],\"contradictions\":[...]}." },
					"project": { "type": "string", "description": "Optional isolated project vault name." },
					"session_id": { "type": "string", "description": "Optional session identifier." }
				},
				"required": ["eval_token", "consolidation_json"]
			}`),
		},
		{
			Name:        "coppermind_digest_prepare",
			Description: "Prepare a zero-API-key sprint blind-spot digest prompt packet (<4 KiB) from aggregated 14-30 day security_chain_finding clusters and own-repo AST reference snippets, fenced inside <untrusted_artifact> tags with a single-use HMAC-SHA512 eval_token.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"project": { "type": "string", "description": "Optional isolated project vault name." },
					"scope": { "type": "string", "description": "Optional hierarchical scope filter." },
					"scope_mode": { "type": "string", "enum": ["ancestors", "exact", "subtree", "lineage", "all"], "description": "Scope matching mode (default: ancestors)." },
					"repo_name": { "type": "string", "description": "Optional git_repo metadata filter." },
					"days": { "type": "integer", "description": "Lookback window in days (1..365, default 30)." },
					"limit": { "type": "integer", "description": "Max ranked blind-spot clusters (default 10)." },
					"session_id": { "type": "string", "description": "Optional session/worktree identifier bound into eval_token." }
				}
			}`),
		},
		{
			Name:        "coppermind_digest_submit",
			Description: "Validate a single-use HMAC-SHA512 digest eval_token, enforce immutable deterministic ChainFinding cluster counts, sanitize host-synthesized coaching guidance, and optionally persist a PROPOSED TIER_3_DERIVED security_digest summary.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"eval_token": { "type": "string", "description": "Single-use HMAC-SHA512 eval_token from coppermind_digest_prepare." },
					"digest_json": { "description": "Strict JSON object matching {\"headline\":\"...\",\"key_takeaways\":[...],\"cluster_guidance\":[...]}." },
					"project": { "type": "string", "description": "Optional isolated project vault name." },
					"session_id": { "type": "string", "description": "Optional session identifier." },
					"persist": { "type": "boolean", "description": "Persist sanitized summary as PROPOSED TIER_3_DERIVED security_digest memory (default true)." }
				},
				"required": ["eval_token", "digest_json"]
			}`),
		},
		{
			Name:        "coppermind_mentor_distill",
			Description: "Cluster recurring resolved CRITICAL/HIGH observations (>=2 distinct occurrences per scope/org and pattern class) into sanitized, injection-fenced, <=120-token draft TIER_2_MENTOR_CAPSULE guardrail cards tagged derived=true and local-distilled-v1.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"project": { "type": "string", "description": "Optional isolated project vault name." },
					"scope": { "type": "string", "description": "Optional hierarchical scope filter." },
					"scope_mode": { "type": "string", "enum": ["ancestors", "exact", "subtree", "lineage", "all"], "description": "Scope matching mode when scope is provided (default: ancestors)." },
					"min_occurrences": { "type": "integer", "description": "Minimum distinct resolved occurrences per cluster (default and hard floor: 2)." },
					"max_cards": { "type": "integer", "description": "Maximum guardrail cards to emit (default: 50, max: 100)." },
					"capsule_name": { "type": "string", "description": "Optional distilled capsule name matching local-distilled-<slug> (default: local-distilled-v1)." },
					"dry_run": { "type": "boolean", "description": "Preview distilled cards without persisting to mentor_capsules/mentor_cards (default: false)." }
				}
			}`),
		},
		{
			Name:        "coppermind_coverage_summary",
			Description: "Read-only summary of latest local code coverage, overall delta vs. adoption baseline and previous snapshot, and diff-line coverage for the active scope.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"project": { "type": "string", "description": "Optional isolated project vault name." },
					"scope": { "type": "string", "description": "Optional hierarchical scope filter (auto-resolved from repo_dir or cwd .coppermind.yaml when omitted)." },
					"scope_mode": { "type": "string", "enum": ["exact", "ancestors", "subtree", "lineage", "all"], "description": "Scope matching mode (default: exact)." },
					"repo_dir": { "type": "string", "description": "Optional local repository root to scope repo_root_sha256 and .coppermind.yaml." },
					"base_ref": { "type": "string", "description": "Optional git base_ref filter." },
					"limit": { "type": "integer", "description": "Maximum recent snapshots to return (default: 10, max: 50)." }
				}
			}`),
		},
	}
}

func (s *Server) handleToolsCall(ctx context.Context, msg *JSONRPCMessage) *JSONRPCMessage {
	var params ToolCallParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return NewErrorResponse(msg.ID, ErrCodeInvalidParams, "Invalid tool call parameters")
	}

	var result *ToolCallResult
	var err error

	switch params.Name {
	case "coppermind_remember":
		result, err = s.callRemember(ctx, params.Arguments)
	case "coppermind_recall":
		result, err = s.callRecall(ctx, params.Arguments, params.Meta)
	case "coppermind_project":
		result, err = s.callProject(ctx, params.Arguments)
	case "coppermind_scratchpad":
		result, err = s.callScratchpad(ctx, params.Arguments)
	case "coppermind_dispatch_task":
		result, err = s.callDispatchTask(ctx, params.Arguments)
	case "coppermind_status":
		result, err = s.callStatus(ctx, params.Arguments)
	case "coppermind_brief":
		result, err = s.callBrief(ctx, params.Arguments)
	case "coppermind_lens_prepare":
		result, err = s.callLensPrepare(ctx, params.Arguments, params.Meta)
	case "coppermind_lens_submit":
		result, err = s.callLensSubmit(ctx, params.Arguments, params.Meta)
	case "coppermind_consolidate_prepare":
		result, err = s.callConsolidatePrepare(ctx, params.Arguments, params.Meta)
	case "coppermind_consolidate_submit":
		result, err = s.callConsolidateSubmit(ctx, params.Arguments, params.Meta)
	case "coppermind_digest_prepare":
		result, err = s.callDigestPrepare(ctx, params.Arguments, params.Meta)
	case "coppermind_digest_submit":
		result, err = s.callDigestSubmit(ctx, params.Arguments, params.Meta)
	case "coppermind_mentor_distill":
		result, err = s.callMentorDistill(ctx, params.Arguments)
	case "coppermind_coverage_summary":
		result, err = s.callCoverageSummary(ctx, params.Arguments)
	default:
		return NewErrorResponse(msg.ID, ErrCodeMethodNotFound, fmt.Sprintf("Tool %q not found", params.Name))
	}

	if err != nil {
		result = classifyCoppermindError(params.Name, err)
	}

	resp, _ := NewSuccessResponse(msg.ID, result)
	return resp
}

// classifyCoppermindError maps Coppermind quarantine, validation, and policy denials to
// UB-MCP-v1 FixForwardError payloads (exit_code: 10) and general I/O errors to exit_code: 1.
func classifyCoppermindError(toolName string, err error) *ToolCallResult {
	errMsg := SanitizeSingleLine(err.Error())

	switch {
	case errors.Is(err, security.ErrSecretRejected):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_SECRET_QUARANTINE",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        "Paused memory write: raw credential or private key blocked by secret quarantine.",
			RemediationCmd: "locksmith checkout --secret <name>",
			Why:            "Coppermind never persists raw credentials or private keys in memory vaults; use Locksmith opaque leases instead.",
			References:     []string{"https://github.com/bonjoski/coppermind/blob/main/docs/use-cases/05-episodic-scratchpad-integrity.md"},
		})

	case errors.Is(err, security.ErrPromptInjectionRejected):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_FIREWALL_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        "Paused memory write: untrusted input triggered the memory firewall.",
			RemediationCmd: "coppermind recall --category quarantined_observations",
			Why:            "Untrusted content containing prompt-injection or delimiter-smuggling directives is blocked to preserve memory integrity.",
			References:     []string{"https://github.com/bonjoski/coppermind/blob/main/docs/use-cases/05-episodic-scratchpad-integrity.md"},
		})

	case errors.Is(err, brain.ErrInvalidAuthorSignature), errors.Is(err, brain.ErrScratchpadIntegrityFail):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        "Paused operation: memory validation failed cryptographic integrity verification.",
			RemediationCmd: "coppermind doctor",
			Why:            "Signed memories must verify against their Ed25519 author public key before entering the vault.",
		})

	case errors.Is(err, ErrReceiptPolicyDeny):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_RECEIPT_POLICY_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        "Paused receipt emission: FABRIAL_RECEIPT_DIR failed symlink and containment verification.",
			RemediationCmd: "fabrial doctor --fix",
			Why:            "BLPR-v1 receipts must be written atomically inside a real, non-symlinked directory owned by the local user.",
		})

	case errors.Is(err, lenses.ErrEvalTokenInvalid),
		errors.Is(err, lenses.ErrEvalTokenExpired),
		errors.Is(err, lenses.ErrEvalTokenReplayed),
		errors.Is(err, lenses.ErrEvalTokenSessionMismatch):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_EVAL_TOKEN_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind_lens_prepare",
			Why:            "Host-evaluated lens submissions require a fresh, unexpired, single-use HMAC-SHA256 eval_token bound to the active session.",
		})

	case errors.Is(err, digest.ErrDigestTokenInvalid),
		errors.Is(err, digest.ErrDigestTokenExpired),
		errors.Is(err, digest.ErrDigestTokenReplayed),
		errors.Is(err, digest.ErrDigestTokenSessionMismatch):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_DIGEST_TOKEN_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind_digest_prepare",
			Why:            "Host-evaluated digest submissions require a fresh, unexpired, single-use HMAC-SHA512 eval_token bound to deterministic findings.",
		})

	case errors.Is(err, digest.ErrInvalidDigestJSON), errors.Is(err, digest.ErrInvalidWindowDays):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_DIGEST_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind_digest_prepare",
			Why:            "Digest requests require valid window bounds (1..365 days) and strict JSON matching DigestOutputSchema.",
		})

	case errors.Is(err, lenses.ErrTestProofRequired):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_TEST_PROOF_REQUIRED",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind_lens_prepare",
			Why:            "Repository .coppermind.yaml enables require_test_proof: true; resolving CRITICAL/HIGH findings requires a verified substantive test hunk (regression_tests) or an explicit >=16-char waiver (regression_waivers).",
		})

	case errors.Is(err, lenses.ErrInvalidFindingsJSON):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_LENS_INVALID_JSON",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: findings_json must be valid JSON matching {\"findings\": [...]}.", SanitizeSingleLine(toolName)),
			RemediationCmd: "coppermind_lens_prepare",
			Why:            "Coppermind only ingests deterministically parsed and PoC-gated JSON findings from host-evaluated lenses.",
		})

	case errors.Is(err, lenses.ErrUnknownLens), errors.Is(err, lenses.ErrInvalidBatchArgs):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind status",
			Why:            "Specify a configured lens, preset ('gate2'|'ideation'), or non-overlapping lenses array (2..6 configured lenses, incompatible with from_inbox).",
		})

	case errors.Is(err, lenses.ErrDistillMinOccurrences),
		errors.Is(err, lenses.ErrDistillInvalidCapsuleName),
		errors.Is(err, capsule.ErrMentorTierEscalation),
		errors.Is(err, capsule.ErrMentorValidation):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind mentor distill --dry-run",
			Why:            "Distilled mentor cards require >=2 distinct resolved CRIT/HIGH occurrences, local-distilled-<slug> capsule naming, and strict TIER_2_MENTOR_CAPSULE authority lock.",
		})

	case errors.Is(err, capsule.ErrMentorFirewallBlocked):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_FIREWALL_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind mentor distill --dry-run",
			Why:            "Distilled mentor cards must pass OWASP LLM01 prompt-injection and invisible/bidi rune screening fail closed.",
		})

	case errors.Is(err, capsule.ErrMentorSecretDetected):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_SECRET_QUARANTINE",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind mentor distill --dry-run",
			Why:            "Distilled mentor cards must never retain raw credentials or secrets.",
		})

	case isValidationPolicyError(errMsg):
		summary := fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg)
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        summary,
			RemediationCmd: "coppermind status",
			Why:            "Tool arguments must pass schema, trigger, and policy validation before execution.",
		})

	default:
		summary := fmt.Sprintf("Failed %s: %s", SanitizeSingleLine(toolName), errMsg)
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_RUNTIME_ERROR",
			ExitCode:       ExitCodeRuntimeErr,
			Retryable:      true,
			Summary:        summary,
			RemediationCmd: "coppermind doctor",
			Why:            "Coppermind encountered a local runtime error while handling this request.",
		})
	}
}

func isValidationPolicyError(msg string) bool {
	lower := strings.ToLower(msg)
	for _, needle := range []string{
		"invalid arguments",
		"cannot be empty",
		"is required",
		"unknown action",
		"unknown scratchpad action",
		"unknown trigger",
		"unsupported trigger",
		"invalid trigger",
		"policy",
		"quarantine",
		"validation",
		"forbidden",
		"denied",
		"supersession",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func (s *Server) getManagerForProject(projectName string) (*brain.Manager, func(), error) {
	trimmed := strings.TrimSpace(projectName)
	if trimmed == "" || s.projectMgr == nil {
		return s.manager, func() {}, nil
	}
	if s.defaultProject != "" && trimmed == s.defaultProject {
		return s.manager, func() {}, nil
	}

	_, dir, err := s.projectMgr.ResolveProject(projectName)
	if err != nil {
		return nil, nil, err
	}

	dbPath := filepath.Join(dir, "coppermind.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open project database: %w", err)
	}

	embedder := embedding.NewEmbedderFromEnv()
	sp := scratchpad.NewMemoryScratchpad()
	mgr := brain.NewManager(store, embedder, sp)
	if s.manager != nil {
		if pol, ok := s.manager.Policy(); ok {
			mgr.SetPolicy(pol)
		}
	}

	cleanup := func() {
		_ = mgr.Close()
	}
	return mgr, cleanup, nil
}

func (s *Server) callRemember(ctx context.Context, args json.RawMessage) (*ToolCallResult, error) {
	var input struct {
		Project     string `json:"project"`
		Scope       string `json:"scope"`
		Content     string `json:"content"`
		Category    string `json:"category"`
		SessionID   string `json:"session_id"`
		Provenance  string `json:"provenance"`
		Supersedes  string `json:"supersedes"`
		Rationale   string `json:"rationale"`
		AdvisoryRef string `json:"advisory_ref"`
		AuthorRole  string `json:"author_role"`
		AuthorID    string `json:"author_identity"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	gitCtx := gitscope.Detect("")
	resolvedScope, err := scope.Resolve(input.Scope, "", gitCtx.RepoPath)
	if err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	mgr, cleanup, err := s.getManagerForProject(input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	prov := brain.ProvenanceLocalWorkspace
	if input.Provenance != "" {
		prov = brain.ProvenanceTier(input.Provenance)
	}

	node, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:      input.SessionID,
		Category:       input.Category,
		Scope:          resolvedScope,
		Content:        input.Content,
		Provenance:     prov,
		SupersedesID:   input.Supersedes,
		Rationale:      input.Rationale,
		AdvisoryRef:    input.AdvisoryRef,
		AuthorRole:     input.AuthorRole,
		AuthorIdentity: input.AuthorID,
	})
	if err != nil {
		return nil, err
	}

	targetProj := input.Project
	if targetProj == "" {
		targetProj = "active"
	}
	scopeLabel := ""
	if node.Scope != "" {
		scopeLabel = fmt.Sprintf(" scope=%q", node.Scope)
	}
	msg := fmt.Sprintf("Stored memory %s in vault %q%s [%s] (%s): %s", node.ID, targetProj, scopeLabel, node.Category, node.Provenance, node.Content)
	if node.SupersedesID != "" {
		msg = fmt.Sprintf("Stored memory %s in vault %q (superseded %s, status: %s): %s", node.ID, targetProj, node.SupersedesID, node.LifecycleStatus, node.Content)
	} else if warnings := graph.DetectConflicts(ctx, mgr, node); len(warnings) > 0 {
		msg += fmt.Sprintf("\n⚠ Contradiction Radar: potential conflict with %s (%s, sim=%.2f): %s\n  Tip: %s",
			warnings[0].ConflictingNodeID, warnings[0].AuthorityTier, warnings[0].Similarity, warnings[0].Summary, warnings[0].SuggestedAction)
	}
	return &ToolCallResult{
		Content: []TextContent{{Type: "text", Text: msg}},
	}, nil
}

func (s *Server) callRecall(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	var input struct {
		Project             string   `json:"project"`
		Scope               string   `json:"scope"`
		ScopeMode           string   `json:"scope_mode"`
		Query               string   `json:"query"`
		Category            string   `json:"category"`
		SessionID           string   `json:"session_id"`
		Limit               int      `json:"limit"`
		MinScore            float32  `json:"min_score"`
		Lens                string   `json:"lens"`
		DetectedSDKs        []string `json:"detected_sdks"`
		Triggers            []string `json:"triggers"`
		IncludeWhy          bool     `json:"include_why"`
		IncludeObservations *bool    `json:"include_observations"`
		IncludeSuperseded   bool     `json:"include_superseded"`
		Tier                string   `json:"tier"`
		Since               string   `json:"since"`
		Before              string   `json:"before"`
		Hops                *int     `json:"hops"`
		EmitReceipt         bool     `json:"emit_receipt"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	mgr, cleanup, err := s.getManagerForProject(input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	effectiveSessionID := strings.TrimSpace(input.SessionID)
	var conjoinerSIRID string
	if meta != nil {
		if effectiveSessionID == "" {
			if meta.FabrialSessionID != "" {
				effectiveSessionID = meta.FabrialSessionID
			} else if meta.SessionID != "" {
				effectiveSessionID = meta.SessionID
			}
		}
		conjoinerSIRID = meta.ConjoinerSIRID
	}

	maybeEmitReceipt := func(lensName string, resultsCount int) (any, error) {
		if !input.EmitReceipt {
			return nil, nil
		}
		openHigh := countOpenHighObservations(ctx, mgr)
		emitted, rErr := EmitIdeationReceipt(ctx, IdeationReceiptInput{
			SessionID:            effectiveSessionID,
			ConjoinerSIRID:       conjoinerSIRID,
			Lens:                 lensName,
			Query:                input.Query,
			Scope:                strings.TrimSpace(input.Scope),
			ResultsCount:         resultsCount,
			OpenHighObservations: openHigh,
		})
		if rErr != nil {
			return nil, rErr
		}
		if emitted == nil {
			return nil, nil
		}
		return map[string]any{
			"receipt_id":             emitted.ReceiptID,
			"receipt_path":           emitted.FilePath,
			"session_id":             emitted.SessionID,
			"signed":                 emitted.Signed,
			"lens":                   lensName,
			"results_count":          resultsCount,
			"open_high_observations": openHigh,
		}, nil
	}

	// Fast-path: Mentor Cognitive Lens (sub-5ms lock-free WAL read, hard ceiling 2 cards, <=120 tokens/nudge)
	if strings.EqualFold(strings.TrimSpace(input.Lens), "mentor") {
		gitCtx := gitscope.Detect("")
		resolvedScope, scErr := scope.Resolve(input.Scope, "", gitCtx.RepoPath)
		if scErr != nil {
			return nil, fmt.Errorf("validation failed: %w", scErr)
		}
		scMode := scope.ModeAncestors
		if strings.TrimSpace(input.ScopeMode) != "" {
			parsedMode, mErr := scope.ParseMode(input.ScopeMode)
			if mErr != nil {
				return nil, fmt.Errorf("validation failed: %w", mErr)
			}
			scMode = parsedMode
		}
		var allowScope func(string) bool
		if mgr != nil {
			if pol, hasPol := mgr.Policy(); hasPol {
				if resolvedScope != "" && !pol.ScopeAllowed(resolvedScope) {
					return nil, fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, resolvedScope)
				}
				if scMode == scope.ModeAll && !pol.ScopeAllowed("") {
					return nil, fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied)
				}
				allowScope = pol.ScopeAllowed
			}
		}
		mentorLens := s.mentorLens
		if input.Project != "" || mentorLens == nil {
			var st brain.MemoryStore
			if mgr != nil {
				st = mgr.Store()
			}
			mentorLens = lenses.NewSQLiteMentorLens(st, embedding.NewLocalHashEmbedder(128))
		}
		nudges, err := mentorLens.MatchContextScoped(ctx, input.Query, input.DetectedSDKs, resolvedScope, scMode, allowScope, input.Limit)
		if err != nil {
			return nil, err
		}
		sc, err := maybeEmitReceipt("mentor", len(nudges))
		if err != nil {
			return nil, err
		}
		if len(nudges) == 0 {
			return &ToolCallResult{
				Content:           []TextContent{{Type: "text", Text: "No matching security mentor nudges found. Import capsules with `coppermind capsule import <file>`."}},
				StructuredContent: sc,
			}, nil
		}
		return &ToolCallResult{
			Content:           []TextContent{{Type: "text", Text: lenses.FormatMentorNudges(nudges)}},
			StructuredContent: sc,
		}, nil
	}

	// Fast-path: PO & Requirements Cognitive Lens (sub-5ms ephemeral read-only, max 3 criteria, <=180 tokens)
	if strings.EqualFold(strings.TrimSpace(input.Lens), "requirements") || strings.EqualFold(strings.TrimSpace(input.Lens), "po-mentor") {
		reqLens := s.requirementsLens
		if input.Project != "" || reqLens == nil {
			var st brain.MemoryStore
			if mgr != nil {
				st = mgr.Store()
			}
			reqLens = lenses.NewSQLiteRequirementsLens(st, embedding.NewLocalHashEmbedder(128))
		}
		triggers := make([]capsule.TriggerFlag, 0, len(input.Triggers))
		for _, t := range input.Triggers {
			parsed, parseErr := capsule.ParseTriggerFlags(SanitizeSingleLine(t))
			if parseErr != nil {
				return nil, parseErr
			}
			triggers = append(triggers, parsed...)
		}
		criteria, err := reqLens.SuggestCriteriaContext(ctx, input.Query, triggers, input.Limit)
		if err != nil {
			return nil, err
		}
		sc, err := maybeEmitReceipt("requirements", len(criteria))
		if err != nil {
			return nil, err
		}
		return &ToolCallResult{
			Content:           []TextContent{{Type: "text", Text: lenses.FormatRequirementsMarkdown(criteria, input.IncludeWhy)}},
			StructuredContent: sc,
		}, nil
	}

	if input.Limit <= 0 {
		input.Limit = 5
	}

	includeObs := true
	if input.IncludeObservations != nil {
		includeObs = *input.IncludeObservations
	}

	var createdAfter, createdBefore *time.Time
	if strings.TrimSpace(input.Since) != "" {
		t, pErr := brain.ResolveTemporalBound(input.Since, "", time.Now().UTC())
		if pErr != nil {
			return nil, fmt.Errorf("validation failed: %w", pErr)
		}
		createdAfter = &t
	}
	if strings.TrimSpace(input.Before) != "" {
		t, pErr := brain.ResolveTemporalBound(input.Before, "", time.Now().UTC())
		if pErr != nil {
			return nil, fmt.Errorf("validation failed: %w", pErr)
		}
		createdBefore = &t
	}
	hops := 1
	if input.Hops != nil {
		hops = *input.Hops
		if hops < 0 {
			hops = 0
		} else if hops > 2 {
			hops = 2
		}
	}

	gitCtx := gitscope.Detect("")
	resolvedScope, scErr := scope.Resolve(input.Scope, "", gitCtx.RepoPath)
	if scErr != nil {
		return nil, fmt.Errorf("validation failed: %w", scErr)
	}
	var parsedScopeMode scope.Mode
	if strings.TrimSpace(input.ScopeMode) != "" {
		m, mErr := scope.ParseMode(input.ScopeMode)
		if mErr != nil {
			return nil, fmt.Errorf("validation failed: %w", mErr)
		}
		parsedScopeMode = m
	}

	results, err := mgr.Recall(ctx, brain.RecallRequest{
		SessionID:           input.SessionID,
		Category:            input.Category,
		Scope:               resolvedScope,
		ScopeMode:           parsedScopeMode,
		ActiveScope:         resolvedScope,
		Query:               input.Query,
		Limit:               input.Limit,
		MinScore:            input.MinScore,
		Hybrid:              true,
		SourceLens:          input.Lens,
		IncludeObservations: includeObs,
		IncludeSuperseded:   input.IncludeSuperseded,
		AuthorityTier:       input.Tier,
		CreatedAfter:        createdAfter,
		CreatedBefore:       createdBefore,
		Hops:                hops,
	})
	if err != nil {
		return nil, err
	}

	lensTag := strings.TrimSpace(input.Lens)
	if lensTag == "" {
		lensTag = "hybrid"
	}
	sc, err := maybeEmitReceipt(lensTag, len(results))
	if err != nil {
		return nil, err
	}

	if len(results) == 0 {
		return &ToolCallResult{
			Content:           []TextContent{{Type: "text", Text: "No matching memories found."}},
			StructuredContent: sc,
		}, nil
	}

	targetProj := input.Project
	if targetProj == "" {
		targetProj = "active"
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Found %d relevant memories in project vault %q:\n\n", len(results), targetProj))
	for i, r := range results {
		isLearning := r.Node.Category == "learning" ||
			r.Node.Category == "architectural-learning" ||
			r.Node.Category == "lesson" ||
			r.Node.Category == "learnings" ||
			strings.Contains(r.Node.Content, "[ARCHITECTURAL LEARNING") ||
			strings.Contains(r.Node.Content, "**Remediation:**") ||
			strings.Contains(r.Node.Content, "**remediation:**")

		tierBadge := r.Node.AuthorityTier
		if tierBadge == "" {
			tierBadge = "TIER_3_EPISODIC"
		}
		catBadge := r.Node.Category
		if isLearning && !strings.Contains(catBadge, "learning") {
			catBadge = catBadge + " (learning)"
		}

		scopeBadge := ""
		if r.Node.Scope != "" {
			scopeBadge = " | scope:" + r.Node.Scope
		}
		sb.WriteString(fmt.Sprintf("%d. [Score: %.3f] [%s | %s%s | %s]\n",
			i+1, r.Score, tierBadge, catBadge, scopeBadge, r.Node.Provenance))
		if len(r.GraphLinks) > 0 {
			sb.WriteString(fmt.Sprintf("   [linked via: %s]\n", strings.Join(r.GraphLinks, ", ")))
		}
		if isLearning {
			sb.WriteString("   💡 ARCHITECTURAL LEARNING / INVARIANT:\n")
		}
		sb.WriteString(fmt.Sprintf("   %s\n", r.Node.Content))
		if len(r.Observations) > 0 {
			synthesizerObs := 0
			for _, obs := range r.Observations {
				if obs.SourceLens == "synthesizer" {
					synthesizerObs++
				}
			}
			if synthesizerObs > 0 {
				sb.WriteString(fmt.Sprintf("   ↳ Synthesized Architectural Learnings (%d):\n", synthesizerObs))
			} else {
				sb.WriteString(fmt.Sprintf("   ↳ Linked Observations (%d):\n", len(r.Observations)))
			}
			for _, obs := range r.Observations {
				sb.WriteString(fmt.Sprintf("     • [%s] (%s): %s\n",
					strings.ToUpper(obs.Severity), obs.SourceLens, obs.Content))
			}
		}
		sb.WriteString("\n")
	}

	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: strings.TrimSpace(sb.String())}},
		StructuredContent: sc,
	}, nil
}

func countOpenHighObservations(ctx context.Context, mgr *brain.Manager) int {
	if mgr == nil || mgr.Store() == nil {
		return 0
	}
	obs, err := mgr.ListObservations(ctx, "", "", "open", "high", 1000)
	if err != nil {
		return 0
	}
	return len(obs)
}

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
			sb.WriteString(fmt.Sprintf("%s %-12s [%s]\n", mark, p.Name, p.DBPath))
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

	mgr, cleanup, err := s.getManagerForProject(input.Project)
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

	mgr, cleanup, err := s.getManagerForProject(input.Project)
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

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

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

type lensPrepareInput struct {
	Lens           string   `json:"lens"`
	Lenses         []string `json:"lenses"`
	Preset         string   `json:"preset"`
	RepoPath       string   `json:"repo_path"`
	DiffMode       string   `json:"diff_mode"`
	FilePaths      []string `json:"file_paths"`
	SinceEvalToken string   `json:"since_eval_token"`
	TargetID       string   `json:"target_id"`
	Content        string   `json:"content"`
	FilePath       string   `json:"file_path"`
	Project        string   `json:"project"`
	Scope          string   `json:"scope"`
	SessionID      string   `json:"session_id"`
	FromInbox      bool     `json:"from_inbox"`
	Force          bool     `json:"force"`
}

func (s *Server) prepareLensBundle(ctx context.Context, input lensPrepareInput, meta *ToolCallMeta) (*lenses.PreparedLensBundle, error) {
	if s.hostEval == nil {
		return nil, fmt.Errorf("host evaluator is not initialized")
	}

	lensName := strings.ToLower(strings.TrimSpace(input.Lens))
	presetName := strings.ToLower(strings.TrimSpace(input.Preset))
	hasBatch := len(input.Lenses) > 0
	sinceToken := strings.TrimSpace(input.SinceEvalToken)
	if presetName != "" && (lensName != "" || hasBatch) {
		return nil, fmt.Errorf("%w: preset is mutually exclusive with lens and lenses", lenses.ErrInvalidBatchArgs)
	}
	if lensName != "" && hasBatch {
		return nil, fmt.Errorf("%w: lens and lenses are mutually exclusive", lenses.ErrInvalidBatchArgs)
	}
	if input.FromInbox && presetName != "" {
		return nil, fmt.Errorf("%w: from_inbox cannot be combined with preset", lenses.ErrInvalidBatchArgs)
	}
	effectiveLenses := input.Lenses
	if presetName != "" {
		resolvedPreset, pErr := lenses.ResolveLensPreset(presetName)
		if pErr != nil {
			return nil, pErr
		}
		effectiveLenses = resolvedPreset
		hasBatch = true
	}
	if lensName == "" && !hasBatch {
		return nil, fmt.Errorf("%w: either preset, lenses, or lens is required", lenses.ErrUnknownLens)
	}
	if input.FromInbox && hasBatch {
		return nil, fmt.Errorf("%w: from_inbox cannot be combined with batched lenses", lenses.ErrInvalidBatchArgs)
	}
	if input.FromInbox && sinceToken != "" {
		return nil, fmt.Errorf("%w: from_inbox cannot be combined with since_eval_token", lenses.ErrInvalidBatchArgs)
	}
	if sinceToken != "" && strings.TrimSpace(input.RepoPath) == "" {
		return nil, fmt.Errorf("%w: since_eval_token requires repo_path", lenses.ErrInvalidBatchArgs)
	}
	if sinceToken != "" && strings.TrimSpace(input.TargetID) != "" {
		return nil, fmt.Errorf("%w: target_id cannot be combined with since_eval_token", lenses.ErrInvalidBatchArgs)
	}
	if sinceToken != "" && strings.EqualFold(strings.TrimSpace(input.DiffMode), "head") {
		return nil, fmt.Errorf("%w: since_eval_token is only supported for working or staged diffs", lenses.ErrInvalidBatchArgs)
	}

	var lensCfg *lenses.LensConfig
	var batchConfigs []*lenses.LensConfig
	var batchNames []string
	if hasBatch {
		if len(effectiveLenses) < 2 || len(effectiveLenses) > lenses.MaxBatchLenses {
			return nil, fmt.Errorf("%w: lenses array requires between 2 and %d lenses, got %d (use lens for single-lens audits)", lenses.ErrInvalidBatchArgs, lenses.MaxBatchLenses, len(effectiveLenses))
		}
		seen := make(map[string]bool, len(effectiveLenses))
		for _, rawLens := range effectiveLenses {
			norm := strings.ToLower(strings.TrimSpace(rawLens))
			if norm == "" {
				return nil, fmt.Errorf("%w: empty lens entry in lenses array", lenses.ErrUnknownLens)
			}
			if seen[norm] {
				return nil, fmt.Errorf("%w: duplicate lens %q in lenses array", lenses.ErrInvalidBatchArgs, norm)
			}
			cfg, ok := s.lensConfig.GetLens(norm)
			if !ok {
				return nil, fmt.Errorf("%w: %q", lenses.ErrUnknownLens, norm)
			}
			seen[norm] = true
			batchConfigs = append(batchConfigs, cfg)
			batchNames = append(batchNames, norm)
		}
	} else {
		var ok bool
		lensCfg, ok = s.lensConfig.GetLens(lensName)
		if !ok {
			return nil, fmt.Errorf("%w: %q", lenses.ErrUnknownLens, lensName)
		}
	}

	mgr, cleanup, err := s.getManagerForProject(input.Project)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	targetID := strings.TrimSpace(input.TargetID)
	if input.FromInbox && targetID == "" && strings.TrimSpace(input.Content) == "" {
		if inboxStore, ok := mgr.Store().(storage.InboxStore); ok {
			tkt, pErr := inboxStore.PeekOldestPendingTicket(ctx, lensName)
			if pErr != nil {
				return nil, pErr
			}
			if tkt == nil {
				return &lenses.PreparedLensBundle{
					Skipped:    true,
					SkipReason: "inbox_empty",
					LensName:   lensName,
				}, nil
			}
			targetID = tkt.MemoryID
			input.Force = true // Commit already matched pre-filter when queued
		}
	}

	if targetID == "" && strings.TrimSpace(input.Content) == "" && strings.TrimSpace(input.RepoPath) == "" {
		return nil, fmt.Errorf("invalid arguments: either repo_path, target_id, content, or from_inbox=true is required")
	}

	effectiveSessionID := strings.TrimSpace(input.SessionID)
	if effectiveSessionID == "" && meta != nil {
		if meta.FabrialSessionID != "" {
			effectiveSessionID = strings.TrimSpace(meta.FabrialSessionID)
		} else if meta.SessionID != "" {
			effectiveSessionID = strings.TrimSpace(meta.SessionID)
		}
	}

	var candidate *brain.MemoryNode
	var autoScopeRepoRoot string
	var deltaCtx *lenses.DeltaContext
	projName := s.effectiveProjectName(input.Project)

	if targetID != "" {
		if mgr == nil || mgr.Store() == nil {
			return nil, fmt.Errorf("memory store not available for target_id lookup")
		}
		node, getErr := mgr.Store().GetByID(ctx, targetID)
		if getErr != nil || node == nil {
			return nil, fmt.Errorf("validation failed: target_id %q not found", targetID)
		}
		cp := *node
		if cp.Metadata != nil {
			metaCopy := make(map[string]string, len(cp.Metadata)+1)
			for k, v := range cp.Metadata {
				metaCopy[k] = v
			}
			cp.Metadata = metaCopy
		}
		if strings.TrimSpace(input.FilePath) != "" {
			if cp.Metadata == nil {
				cp.Metadata = make(map[string]string)
			}
			cp.Metadata["file_path"] = strings.TrimSpace(input.FilePath)
		}
		if effectiveSessionID != "" {
			cp.SessionID = effectiveSessionID
		}
		candidate = &cp
	} else if strings.TrimSpace(input.RepoPath) != "" {
		// Validate caller file_paths fail-closed up front (even in delta or staged mode).
		if len(input.FilePaths) > 0 {
			if _, fpErr := lenses.ValidateRelativeGitPaths(input.FilePaths); fpErr != nil {
				return nil, fmt.Errorf("validation failed: %w", fpErr)
			}
		}
		// Pre-verify since_eval_token HMAC & TTL up front before spawning git diff (zero Hop Tax on forged tokens).
		if sinceToken != "" {
			if _, preErr := s.hostEval.VerifyDeltaTokenIntegrityAndTTL(sinceToken, lenses.DefaultDeltaLineageTTL); preErr != nil {
				return nil, preErr
			}
		}
		// In delta mode (since_eval_token set), read the full diff first so we can verify
		// worktree lineage and compute exact delta files against the prior round's snapshot.
		initialFilePaths := input.FilePaths
		if sinceToken != "" {
			initialFilePaths = nil
		}
		diffRes, dErr := lenses.ReadRepoGitDiff(ctx, input.RepoPath, input.DiffMode, initialFilePaths)
		if dErr != nil {
			return nil, fmt.Errorf("validation failed: %w", dErr)
		}
		autoScopeRepoRoot = diffRes.RepoRoot
		fullChangedFiles := diffRes.ChangedFiles

		// Resolve effective scope up front so delta lineage verification binds the exact scope.
		resolvedScope := ""
		if strings.TrimSpace(input.Scope) != "" {
			normSc, scErr := scope.Normalize(input.Scope)
			if scErr != nil {
				return nil, fmt.Errorf("validation failed: %w", scErr)
			}
			resolvedScope = normSc
		} else if autoSc, scErr := scope.ResolveFromDir(autoScopeRepoRoot, autoScopeRepoRoot); scErr == nil && autoSc != "" {
			resolvedScope = autoSc
		}

		isPartial := len(input.FilePaths) > 0
		priorRequireTestProof := false
		if sinceToken != "" {
			repoRootSHA := lenses.ComputeRepoRootSHA256(diffRes.RepoRoot)
			priorClaims, vErr := s.hostEval.VerifyDeltaLineageToken(sinceToken, projName, resolvedScope, repoRootSHA, effectiveSessionID, lenses.DefaultDeltaLineageTTL)
			if vErr != nil {
				return nil, vErr
			}
			priorRequireTestProof = priorClaims.RequireTestProof
			if priorClaims.DiffMode != diffRes.DiffMode {
				return nil, fmt.Errorf("%w: since_eval_token diff_mode %q does not match %q", lenses.ErrInvalidBatchArgs, priorClaims.DiffMode, diffRes.DiffMode)
			}
			nextRound, rErr := lenses.NextRoundNumber(priorClaims)
			if rErr != nil {
				return nil, rErr
			}
			verifyFixes := lenses.CollectVerifyFixes(ctx, mgr, priorClaims, effectiveSessionID)
			deltaCtx = &lenses.DeltaContext{
				BaseDiffSHA256:   priorClaims.TargetSHA256,
				RoundNumber:      nextRound,
				FullChangedFiles: fullChangedFiles,
				VerifyFixes:      verifyFixes,
			}

			requestedLenses := []string{lensName}
			if len(batchNames) > 0 {
				requestedLenses = batchNames
			}

			if strings.TrimSpace(diffRes.DiffText) != "" {
				if diffRes.DiffMode == "working" && lenses.LensesCoveredByPrior(requestedLenses, priorClaims) {
					deltaFiles, allCurrent, fallbackFull, deltaWarn := s.hostEval.ComputeDeltaFiles(priorClaims, diffRes.RepoRoot, diffRes.ChangedFiles, diffRes.TruncatedFiles, input.FilePaths)
					if len(allCurrent) > 0 {
						deltaCtx.FullChangedFiles = allCurrent
					}
					if !fallbackFull {
						narrowRes, nErr := lenses.ReadRepoGitDiff(ctx, input.RepoPath, diffRes.DiffMode, deltaFiles)
						if nErr == nil && strings.TrimSpace(narrowRes.DiffText) != "" && len(narrowRes.TruncatedFiles) == 0 {
							diffRes = narrowRes
							deltaCtx.DeltaMode = true
							deltaCtx.DeltaFiles = deltaFiles
							isPartial = true
						} else {
							deltaCtx.Warnings = append(deltaCtx.Warnings, "delta_fallback_full_diff")
							isPartial = false
						}
					} else {
						if deltaWarn != "" {
							deltaCtx.Warnings = append(deltaCtx.Warnings, deltaWarn)
						}
						isPartial = false
					}
				} else {
					deltaCtx.Warnings = append(deltaCtx.Warnings, "delta_fallback_full_diff")
					isPartial = false
				}
			}
		}

		if strings.TrimSpace(diffRes.DiffText) == "" {
			skipLens := lensName
			var sortedBatch []string
			if len(batchNames) > 0 {
				sortedBatch = make([]string, len(batchNames))
				copy(sortedBatch, batchNames)
				sort.Strings(sortedBatch)
				skipLens = lenses.BatchLensLabel(sortedBatch)
			}
			return &lenses.PreparedLensBundle{
				Skipped:    true,
				SkipReason: "empty_git_diff",
				LensName:   skipLens,
				Lenses:     sortedBatch,
				InputKind:  "git_diff",
			}, nil
		}
		nodeMeta := map[string]string{
			"input_kind": "git_diff",
			"repo_path":  diffRes.RepoRoot,
			"git_repo":   filepath.Base(diffRes.RepoRoot),
			"diff_mode":  diffRes.DiffMode,
		}
		if isPartial {
			nodeMeta["is_partial_diff"] = "true"
		}
		if len(diffRes.ChangedFiles) > 0 {
			if rawCF, mErr := json.Marshal(diffRes.ChangedFiles); mErr == nil {
				nodeMeta["changed_files_json"] = string(rawCF)
			}
			if strings.TrimSpace(input.FilePath) == "" {
				nodeMeta["file_path"] = diffRes.ChangedFiles[0]
			}
		}
		if len(diffRes.TruncatedFiles) > 0 {
			if rawTF, mErr := json.Marshal(diffRes.TruncatedFiles); mErr == nil {
				nodeMeta["truncated_files_json"] = string(rawTF)
			}
		}
		requireTestProof := priorRequireTestProof
		if autoScopeRepoRoot != "" {
			cfgDir := autoScopeRepoRoot
			if absIn, aErr := filepath.Abs(input.RepoPath); aErr == nil {
				cfgDir = absIn
			}
			wsCfg, cfgErr := scope.LoadConfigFromDir(cfgDir, autoScopeRepoRoot)
			if cfgErr != nil {
				return nil, fmt.Errorf("validation failed: %w", cfgErr)
			}
			if wsCfg != nil && wsCfg.RequireTestProof {
				requireTestProof = true
			}
		}
		if requireTestProof {
			nodeMeta["require_test_proof"] = "true"
		}
		if fp := strings.TrimSpace(input.FilePath); fp != "" {
			nodeMeta["file_path"] = fp
		}
		candidate = &brain.MemoryNode{
			SessionID:  effectiveSessionID,
			Scope:      resolvedScope,
			Category:   "code",
			Content:    diffRes.DiffText,
			Provenance: brain.ProvenanceLocalWorkspace,
			Metadata:   nodeMeta,
			CreatedAt:  time.Now().UTC(),
		}
	} else {
		var nodeMeta map[string]string
		if fp := strings.TrimSpace(input.FilePath); fp != "" {
			nodeMeta = map[string]string{"file_path": fp}
		}
		candidate = &brain.MemoryNode{
			SessionID:  effectiveSessionID,
			Category:   "code",
			Content:    input.Content,
			Provenance: brain.ProvenanceLocalWorkspace,
			Metadata:   nodeMeta,
			CreatedAt:  time.Now().UTC(),
		}
	}
	if strings.TrimSpace(input.Scope) != "" && candidate.Scope == "" {
		normSc, scErr := scope.Normalize(input.Scope)
		if scErr != nil {
			return nil, fmt.Errorf("validation failed: %w", scErr)
		}
		candidate.Scope = normSc
	} else if autoScopeRepoRoot != "" && candidate.Scope == "" {
		if resolvedSc, scErr := scope.ResolveFromDir(autoScopeRepoRoot, autoScopeRepoRoot); scErr == nil && resolvedSc != "" {
			candidate.Scope = resolvedSc
		}
	}

	if len(batchConfigs) >= 2 {
		return s.hostEval.PrepareBatchWithOptions(ctx, mgr, projName, batchConfigs, candidate, input.Force, deltaCtx)
	}
	return s.hostEval.PrepareWithOptions(ctx, mgr, projName, lensCfg, candidate, input.Force, deltaCtx)
}

func (s *Server) callLensPrepare(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	var input lensPrepareInput
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	bundle, err := s.prepareLensBundle(ctx, input, meta)
	if err != nil {
		return nil, err
	}

	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("failed marshaling prepared lens bundle: %w", err)
	}

	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: bundle,
	}, nil
}

func (s *Server) callLensSubmit(ctx context.Context, args json.RawMessage, meta *ToolCallMeta) (*ToolCallResult, error) {
	if s.hostEval == nil {
		return nil, fmt.Errorf("host evaluator is not initialized")
	}

	var input struct {
		EvalToken              string            `json:"eval_token"`
		FindingsJSON           json.RawMessage   `json:"findings_json"`
		Project                string            `json:"project"`
		SessionID              string            `json:"session_id"`
		EmitReceipt            bool              `json:"emit_receipt"`
		ResolvePriorRound      *bool             `json:"resolve_prior_round"`
		ResolvedObservationIDs []string          `json:"resolved_observation_ids"`
		RegressionTests        map[string]string `json:"regression_tests"`
		RegressionWaivers      map[string]string `json:"regression_waivers"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	if strings.TrimSpace(input.EvalToken) == "" {
		return nil, lenses.ErrEvalTokenInvalid
	}

	rawFindings, err := decodeFindingsJSONArg(input.FindingsJSON)
	if err != nil {
		return nil, err
	}

	effectiveSessionID := strings.TrimSpace(input.SessionID)
	var conjoinerSIRID string
	if meta != nil {
		if effectiveSessionID == "" {
			if meta.FabrialSessionID != "" {
				effectiveSessionID = strings.TrimSpace(meta.FabrialSessionID)
			} else if meta.SessionID != "" {
				effectiveSessionID = strings.TrimSpace(meta.SessionID)
			}
		}
		conjoinerSIRID = meta.ConjoinerSIRID
	}

	// Verify token claims up front (without consuming replay) to resolve isolated project vault safely.
	claims, err := s.hostEval.VerifyTokenClaims(input.EvalToken)
	if err != nil {
		return nil, err
	}

	targetProject := strings.TrimSpace(input.Project)
	if targetProject != "" && claims.Project != "" && targetProject != claims.Project {
		return nil, fmt.Errorf("%w: project mismatch", lenses.ErrEvalTokenInvalid)
	}
	projectForMgr := targetProject
	if projectForMgr == "" && claims.Project != "" {
		if s.defaultProject != "" || claims.Project != "default" {
			projectForMgr = claims.Project
		}
	}

	mgr, cleanup, err := s.getManagerForProject(projectForMgr)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	subRes, err := s.hostEval.SubmitWithOptions(ctx, mgr, input.EvalToken, rawFindings, effectiveSessionID, &lenses.SubmitOptions{
		ResolvePriorRound:      input.ResolvePriorRound,
		ResolvedObservationIDs: input.ResolvedObservationIDs,
		RegressionTests:        input.RegressionTests,
		RegressionWaivers:      input.RegressionWaivers,
	})
	if err != nil {
		return nil, err
	}

	// Atomically close any matching pending inbox ticket for each audited (lens, target_id)
	if claims.TargetID != "" {
		if inboxStore, ok := mgr.Store().(storage.InboxStore); ok {
			for _, activeLens := range claims.ActiveLenses() {
				_ = inboxStore.ResolvePendingTicketsByMemory(ctx, activeLens, claims.TargetID)
			}
		}
	}

	if input.EmitReceipt {
		receiptSession := effectiveSessionID
		if receiptSession == "" {
			receiptSession = claims.SessionID
		}
		openHigh := countOpenHighObservations(ctx, mgr)
		emitted, rErr := EmitIdeationReceipt(ctx, IdeationReceiptInput{
			SessionID:            receiptSession,
			ConjoinerSIRID:       conjoinerSIRID,
			Lens:                 subRes.LensName,
			Query:                fmt.Sprintf("host_eval:%s:%s", subRes.LensName, claims.TargetSHA256),
			Scope:                claims.Scope,
			ResultsCount:         subRes.AcceptedCount,
			OpenHighObservations: openHigh,
			PerLensCounts:        subRes.PerLensCounts,
		})
		if rErr != nil {
			return nil, rErr
		}
		if emitted != nil {
			subRes.ReceiptID = emitted.ReceiptID
		}
	}

	raw, err := json.Marshal(subRes)
	if err != nil {
		return nil, fmt.Errorf("failed marshaling submission result: %w", err)
	}

	return &ToolCallResult{
		Content:           []TextContent{{Type: "text", Text: string(raw)}},
		StructuredContent: subRes,
	}, nil
}

func decodeFindingsJSONArg(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", fmt.Errorf("%w: findings_json is required", lenses.ErrInvalidFindingsJSON)
	}
	if strings.HasPrefix(trimmed, `"`) {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return "", fmt.Errorf("%w: %v", lenses.ErrInvalidFindingsJSON, err)
		}
		return str, nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return trimmed, nil
	}
	return "", fmt.Errorf("%w: findings_json must be a JSON string or object", lenses.ErrInvalidFindingsJSON)
}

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
	mgr, cleanup, err := s.getManagerForProject(input.Project)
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
	mgr, cleanup, err := s.getManagerForProject(input.Project)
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
	mgr, cleanup, err := s.getManagerForProject(input.Project)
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
		return nil, fmt.Errorf("%w: %v", digest.ErrInvalidDigestJSON, err)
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

	mgr, cleanup, err := s.getManagerForProject(projectForMgr)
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

	mgr, cleanup, err := s.getManagerForProject(input.Project)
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

	mgr, cleanup, err := s.getManagerForProject(input.Project)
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
