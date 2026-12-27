# Recipe: Zero-API-Key Host-Evaluated Memory Lenses

> **Use Case ID:** `COP-UC-03C`  
> **Target Audience:** Individual Developers, Security Engineers, Systems Architects  
> **Platform Engine:** MCP Host-Evaluated Lens Handoff (`coppermind_lens_prepare` → `coppermind_lens_submit`) & MCP `prompts/*`

---

## 1. Problem Statement

Traditional memory lenses require either a separate metered LLM API key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) or 4–16 GB of local RAM/VRAM running Ollama. Yet most developers are **already authenticated** to a frontier reasoning model inside Claude Code, Cursor, Gemini CLI, OpenAI Codex CLI, or VS Code Copilot through their existing subscription.

Coppermind's **Zero-API-Key Host-Evaluated Lenses** let your active AI coding session perform the lens reasoning directly while keeping **100% of security invariants deterministic inside Go**—with zero extra API keys, zero local Ollama overhead, and zero interactive MCP sampling modal popups.

---

## 2. When to Use This

Use zero-API-key host-evaluated lenses when you want:
- **Differential security threat modeling** (`/coppermind:security-audit`) that compares a modified route or handler against sibling endpoints, stored ADRs, and industry radar facts.
- **Systems & concurrency architecture review** (`/coppermind:systems-audit`) auditing Hop-Tax overhead, $N=8$ multi-agent contention, and subsystem boundary leaks.
- **ADR & convention drift detection** (`/coppermind:drift-audit`) comparing code or docs against `TIER_0`/`TIER_1` memories.
- **Zero extra billing or model management**, using the AI assistant subscription already running in your IDE or CLI.

---

## 3. Architecture & Dataflow

```mermaid
flowchart LR
    IDE["Active IDE / CLI AI Subscription<br/>(Claude Code, Cursor, Gemini CLI, Codex, VS Code)"]

    subgraph Coppermind ["Coppermind Local MCP Server (Pure-Go SQLite WAL)"]
        Prompts["MCP prompts/list & prompts/get<br/>/coppermind:security-audit<br/>/coppermind:systems-audit<br/>/coppermind:drift-audit"]
        Prepare["1. coppermind_lens_prepare<br/>• Zero-cost pre-filter gate<br/>• Secret redaction<br/>• Sibling + ADR + Radar recall<br/>• XML &lt;untrusted_artifact&gt; fence<br/>• HMAC-SHA512 eval_token (15m TTL)"]
        Submit["3. coppermind_lens_submit<br/>• Verify HMAC, TTL, session &amp; replay<br/>• NFKC + secret quarantine<br/>• EnforcePoCGate (demote missing PoC)<br/>• SHA-512 dedup → TIER_3_DERIVED<br/>• Optional signed BLPR-v1 receipt"]
    end

    IDE <-->|"Slash Prompt Discovery"| Prompts
    IDE -->|"1. Prepare target"| Prepare
    Prepare -->|"2. Fenced bundle + eval_token<br/>(or prefilter_no_sinks skip)"| IDE
    IDE -->|"3. Host AI reasons &amp; submits JSON"| Submit
    Submit -->|"Accepted / Demoted / Dedup summary"| IDE
```

---

## 4. Prerequisites

1. **Coppermind Installed:** Pure-Go `coppermind` binary on `$PATH`.
2. **MCP Configured in Your AI Client:** Add Coppermind to your IDE's MCP config (zero extra API key environment variables required):
   ```json
   {
     "mcpServers": {
       "coppermind": {
         "command": "coppermind",
         "args": ["mcp"]
       }
     }
   }
   ```

---

## 5. Step-by-Step Recipe

### Option A: One-Click MCP Slash Prompts (Fastest)

Coppermind advertises `capabilities.prompts` during MCP `initialize` and exposes three canonical prompts via `prompts/list` and `prompts/get`:

| Slash Prompt | Backing Lens | Primary Audit Focus |
| :--- | :--- | :--- |
| `/coppermind:security-audit` | `security-architect` | 3-step differential auth check, sibling comparison, executable PoC gate |
| `/coppermind:systems-audit` | `systems-architect` | Hop-Tax latency, $N=8$ concurrency contention, layer/boundary leaks |
| `/coppermind:drift-audit` | `drift-auditor` | Contradictions against stored `TIER_0`/`TIER_1` ADRs and conventions |

Each prompt accepts optional arguments (`target_id`, `file_path`, `content`, `project`). Invoke it directly in your IDE chat:
```text
/coppermind:security-audit file_path="pkg/api/delete_item.go"
```

### Option B: Direct Real-Diff MCP Handoff (`coppermind_lens_prepare` → `coppermind_lens_submit`)

> **Best Practice (Avoid Self-Grading Bias):** For non-trivial code, workflow, or policy changes, delegate `coppermind_lens_prepare` → `coppermind_lens_submit` to a **fresh read-only subagent** that did *not* author the code. Always pass `repo_path` + `diff_mode: "working"` so Coppermind binds `eval_token` to the actual `git diff` (up to `24,000` prioritized chars, auto-skipping lockfiles) instead of a prose summary.

#### Step 1: Prepare a Batched Multi-Lens Real-Diff Bundle (1 Call via `preset: "gate2"`)
Your auditor agent calls `coppermind_lens_prepare` with `preset: "gate2"` (or explicit `lenses: [...]` for `2..6` lenses in one call, replacing 4 separate prepares):
```json
{
  "name": "coppermind_lens_prepare",
  "arguments": {
    "preset": "gate2",
    "repo_path": "/path/to/repo",
    "diff_mode": "working",
    "scope": "myorg/myrepo",
    "session_id": "sess_01JDEVLOCAL"
  }
}
```
* Coppermind reads the real working-tree diff once via hardened `git` (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `diff.external=`, and `GIT_CONFIG_COUNT/KEY/VALUE` filter neutralization), auto-skips lockfiles/generated artifacts, prioritizes high-risk source hunks within `24,000` chars, and records any omitted files in `truncated_files`.
* **Advisory Risk-Tiered Routing (`risk_profile` / `recommended_model`):** Coppermind deterministically classifies the diff fail-closed into `express` (`direct`, docs/tests/`<=40` LoC with zero sinks), `standard` (`flash`, feature/CLI code with zero security boundaries), or `adversarial` (`inherit`, security-boundary files, sink matches, or truncated diffs). Calling single-lens `lens:` on a working diff emits a non-fatal `prefer_batched_lenses` nudge.
* For single-lens runs (`"lens": "security-architect"`), if the diff contains no sensitive sinks (and `force` is `false`), Coppermind returns `{"skipped": true, "skip_reason": "prefilter_no_sinks"}`, saving **100% of host LLM tokens**.
* Otherwise, Coppermind runs code-aware secret redaction (preserving legitimate symbols, enums, and date-prefixed kebab-case filenames while redacting credentials), bridges `<industry_radar_baseline>` from `<org>/radar`, recalls `accepted-rfc`/`architecture`/`knowledge-base`/`learning` invariants via `ModeAncestors`, scopes `<sibling_endpoints>` strictly to the current repo (with `os.OpenRoot` local same-dir fallback), and returns `eval_token` first in a compact bundle.
* Passing a prose-only `content` summary without `repo_path` emits `input_kind: "inline_prose"` and a warning.

#### Step 1b: Phase 1/2 RFC Ideation Stress-Test (`preset: "ideation"`)
During RFC ideation or architecture reviews, pass `preset: "ideation"` to batch `devils-advocate` and `synthesizer` in a single prepare/submit round trip (zero extra persona-list recall):
```json
{
  "name": "coppermind_lens_prepare",
  "arguments": {
    "preset": "ideation",
    "content": "RFC proposal text...",
    "scope": "myorg/myrepo",
    "session_id": "sess_01IDEATION"
  }
}
```
`preset: "ideation"` returns `lenses: ["devils-advocate", "synthesizer"]` and `lens: "batch:devils-advocate,synthesizer"`, sharing one `<recalled_context>` fetch and one HMAC-SHA512 `eval_token`.

#### Step 2: Host AI Evaluates & Submits Batched Findings + `checked_surfaces`
Using its existing subscription, the auditor evaluates the real diff (reading surrounding call sites on disk as needed) and calls `coppermind_lens_submit` once with per-finding `"lens"` attribution:
```json
{
  "name": "coppermind_lens_submit",
  "arguments": {
    "eval_token": "cmlens1.<payload>.<hmac>",
    "session_id": "sess_01JDEVLOCAL",
    "emit_receipt": true,
    "findings_json": {
      "findings": [
        {
          "lens": "security-architect",
          "severity": "high",
          "category": "differential_auth",
          "entry_point": "pkg/api/delete_item.go:DeleteItemHandler",
          "sibling_inconsistency": "GetItemHandler calls verifyTenant(r); DeleteItemHandler omits it",
          "summary": "Cross-tenant IDOR deletion on DeleteItemHandler",
          "evidence": "deleteItem(r.URL.Query().Get(\"id\")) called without tenant check",
          "poc": "curl -X DELETE http://localhost:8080/items?id=victim-1"
        }
      ],
      "checked_surfaces": [
        "pkg/api/delete_item.go:DeleteItemHandler auth parity",
        "pkg/api/delete_item.go concurrency and error paths",
        "ADR and schema drift check vs accepted RFCs",
        "red-team exploit probe on item deletion route"
      ]
    }
  }
}
```
> **Uniform Anti-Rubber-Stamp Guard:** Submitting fewer than `max(1, len(lenses))` unique valid (`>=8`-char) `checked_surfaces` sets `"rubber_stamp_risk": true` (even when `info`/`low` findings are present), preventing rubber-stamp passes and blocking automatic observation resolution. Duplicate cross-lens findings on the same `entry_point` + `summary` are canonically deduplicated (keeping the highest severity) and summarized into `per_lens_counts` plus a copy-pasteable `trailer_line`.

#### Step 3: Round 2 Incremental Delta Re-Verification (`since_eval_token` & Auto-Resolve)
After fixing Round 1 findings, pass the Round 1 `eval_token` as `since_eval_token` (valid for 60 minutes for delta lineage on the same worktree/scope/session):
```json
{
  "name": "coppermind_lens_prepare",
  "arguments": {
    "lenses": ["security-architect", "systems-architect", "drift-auditor", "red-team"],
    "repo_path": "/path/to/repo",
    "diff_mode": "working",
    "scope": "myorg/myrepo",
    "session_id": "sess_01JDEVLOCAL",
    "since_eval_token": "cmlens1.<round1_payload>.<round1_hmac>"
  }
}
```
* Coppermind hashes working-tree files safely via `os.OpenRoot` (`Lstat` + Unix `O_NONBLOCK|O_NOFOLLOW` + post-open `f.Stat().Mode().IsRegular()`), sends only files modified/deleted since Round 1 (plus any Round 1 `truncated_files`, failing closed to full diff if `>50%` of files changed or `>512` files), and injects an XML-fenced `<verify_fixes>` block listing Round 1's open working observations (HMAC-bound into `claims.verify_fix_ids`).
* **Enforced Round-3 Circuit Breaker (`round_number` / `circuit_breaker_triggered`):** Each `since_eval_token` hop monotonically increments HMAC-bound `round_number`. On Round `>=3`, Coppermind sets `circuit_breaker_triggered: true`, appends `circuit_breaker_round_3`, and injects `<circuit_breaker round="N">` so agents halt point-patching and escalate a 2-option architectural decision to the reviewer.
* When the Round 2 submit passes cleanly (zero `high`/`critical`, zero PoC-demoted findings, zero truncated files, `rubber_stamp_risk: false`), Coppermind **automatically resolves** superseded prior-round `pre_commit_working` observations for that exact worktree (`repo_root_sha256`), returning `"resolved_prior_count"` and a ready-to-sign `Coppermind-Lenses:` trailer line. To keep post-commit hook resolution bound to the same vault, install hooks with `coppermind hook install --project <vault>`.

#### Step 4: Manage Observations & Bulk Scope Hygiene
```bash
# List unresolved high/critical findings (severity filtered in SQL before LIMIT)
coppermind observations --status open --min-severity high

# Bulk-resolve superseded observations in one scope (supports --before, --dry-run, --yes)
coppermind observations --resolve-scope myorg/myrepo --before 24h --dry-run
coppermind observations --resolve-scope myorg/myrepo --before 24h --yes

# Prune stale legacy inbox tickets (supports --dry-run, --older-than 7d, --all)
coppermind inbox prune --older-than 7d --dry-run
coppermind inbox prune --older-than 7d
```

#### Shift-Left Pre-Coding Guardrails (`lens="mentor"`)
Before writing parsers, path/URI validators, confinement I/O, or telemetry loops, query Coppermind's built-in convergence guardrail cards (always merged by ID alongside any imported capsules):
```bash
coppermind recall --lens mentor "cross-os filepath uri canonicalization openroot fifo"
```

---

## 6. Verification & Expected Output

`coppermind_lens_prepare` returns a compact bundle ordered with `eval_token` first (so output truncation never obscures it):
```json
{
  "eval_token": "cmlens1.<payload>.<hmac_sha512>",
  "skipped": false,
  "lens": "batch:drift-auditor,red-team,security-architect,systems-architect",
  "lenses": ["drift-auditor", "red-team", "security-architect", "systems-architect"],
  "input_kind": "git_diff",
  "round_number": 1,
  "circuit_breaker_triggered": false,
  "risk_profile": "adversarial",
  "recommended_model": "inherit",
  "risk_reasons": ["security_boundary_path"],
  "delta_mode": false,
  "diff_sha256": "<sha512_hex>",
  "diff_bytes": 4120,
  "changed_files": ["pkg/api/delete_item.go"],
  "truncated_files": [],
  "warnings": [],
  "submit_tool": "coppermind_lens_submit"
}
```
When `since_eval_token` is supplied on Round 2+, the prepare response also carries `delta_mode: true`, `delta_files: [...]`, incremented `round_number`, and `circuit_breaker_triggered: true` (with `circuit_breaker_round_3` warning) once `round_number >= 3`.

`coppermind_lens_submit` returns a deterministic JSON summary:
```json
{
  "lens": "batch:drift-auditor,red-team,security-architect,systems-architect",
  "lenses": ["drift-auditor", "red-team", "security-architect", "systems-architect"],
  "input_kind": "git_diff",
  "accepted_count": 1,
  "demoted_no_poc_count": 0,
  "deduplicated_count": 0,
  "checked_surfaces_count": 4,
  "rubber_stamp_risk": false,
  "per_lens_counts": {
    "security-architect": { "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0 },
    "systems-architect": { "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0 },
    "drift-auditor": { "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0 },
    "red-team": { "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0 }
  },
  "trailer_line": "Coppermind-Lenses: security-architect=0c/1h/0m/0l, systems-architect=0, drift-auditor=0, red-team=0 (scope=myorg/myrepo)",
  "resolved_prior_count": 0,
  "warnings": [],
  "receipt_id": "rcpt_8f2a9c..."
}
```

Inspect persisted derived observations from the CLI at any time:
```bash
coppermind observations --status open --min-severity high
```

---

## 7. Security Invariants & Blast Radius

Even if untrusted code inside `<untrusted_artifact>` attempts indirect prompt injection against the host AI model, deterministic Go code inside `coppermind_lens_submit` enforces:
1. **Single-Use Cryptographic Token Binding (`eval_token`):** Signed with a per-process 256-bit CSPRNG **HMAC-SHA512** key (`hmac.Equal`), 15-minute single-use submit TTL (and 60-minute delta lineage TTL for `since_eval_token`), bound to `(tid, proj, scope, repo_sha, sess, lens|lenses, target_id, target_sha256, base_sha, input_kind, diff_mode, diff_bytes, partial, trunc_cnt, files, vfix_ids, rnd, iat, exp)`, and tracked in a 16-shard lock-striped replay cache for zero contention across $N=8$ parallel subagents. Forged, expired, mismatched, or replayed tokens fail closed with `UB-MCP-v1` `exit_code: 10` (`COPPERMIND_EVAL_TOKEN_DENY`).
2. **Pre-Prompt & Post-Submit Secret Quarantine:** Raw private keys and API credentials are redacted via `security.SanitizeMemory` (returning truthful typed labels via `security.RedactionLabel`: `[REDACTED_PRIVATE_KEY]` vs `[REDACTED_HIGH_ENTROPY_SECRET]`) before leaving `coppermind_lens_prepare` and quarantined again in `coppermind_lens_submit` before reaching SQLite.
3. **Deterministic PoC Gate (`EnforcePoCGate`):** Any `medium`, `high`, or `critical` security finding lacking an actionable, executable reproduction command/payload is automatically demoted to `info` (`unverified_poc: true`).
4. **Epistemic Ceiling, Auto-Resolve Guards & Loop Prevention:** Submitted observations are stored strictly with `derived: true` and `authority_tier: "TIER_3_DERIVED"`, can never overwrite `TIER_0`/`TIER_1`/`TIER_2` invariants, never trigger recursive re-indexing, and deduplicate idempotently via `SHA512(project:lens:target_sha256:summary)`. Automatic resolution of prior-round `pre_commit_working` observations runs only when zero `high`/`critical` findings remain, zero findings were PoC-demoted, zero files were truncated, and `rubber_stamp_risk` is `false`.

---

## 8. Troubleshooting & Common Pitfalls

- **Issue:** `coppermind_lens_prepare` returned `{"skipped": true, "skip_reason": "prefilter_no_sinks"}` on code you still want audited.  
  **Remediation:** Pass `"force": true` in `coppermind_lens_prepare` (or pass inline `content` via `/coppermind:security-audit`, which sets `force: true` automatically).
- **Issue:** `coppermind_lens_submit` returned `COPPERMIND_EVAL_TOKEN_DENY` (`exit_code: 10`).  
  **Remediation:** Tokens expire after 15 minutes, are single-use, and require matching `session_id` when session-bound. Call `coppermind_lens_prepare` to mint a fresh `eval_token`.
- **Issue:** A `critical` finding was stored as `info` (`demoted_no_poc_count: 1`).  
  **Remediation:** Provide a concrete, reproducible command or payload (`curl`, HTTP request, JSON payload, or invocation snippet) in the `poc` field so `EnforcePoCGate` verifies exploitability.
