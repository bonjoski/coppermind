package mcp

import "encoding/json"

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
