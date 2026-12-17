# Recipe 11b: Post-Session Debrief Ingestion & Sprint Blind-Spot Digest

> **Repository:** [`github.com/bonjoski/coppermind`](https://github.com/bonjoski/coppermind)  
> **Workflow:** Ingesting `tinmind debrief --json` compound chain findings, aggregating 14–30 day CWE blind spots read-only (`?mode=ro`), matching own-repo AST reference snippets, and synthesizing sprint coaching via zero-API-key MCP or strict-loopback Ollama  
> **Related Guides:** [08b. Curation Queues, Scopes & Trace Ingestion](08-curation-scopes-and-ingestion.md) · [07. Knowledge Graph & AST Indexing](07-knowledge-graph-and-ast-indexing.md)

---

## 1. Overview & Architecture

AI coding sessions frequently reveal recurring security blind spots across weeks of commits—such as relaxing TLS checks (`CWE-295`), leaking secret fingerprints into stdout/context (`CWE-200`), or substituting unvetted dependencies (`CWE-829`). `tinmind debrief` detects those compound chains deterministically per session without storing plaintext secrets, and `coppermind` turns them into a longitudinal **Sprint Blind-Spot Digest**:

1. **Bounded Ingestion (`coppermind ingest-debrief`):** Reads `tinmind debrief --json` (`os.OpenRoot` + `O_NOFOLLOW` + `Lstat` + `0600` regular-file check + `16 MiB` cap, or bounded `--stdin`), runs `pkg/memguard` + `SanitizeMemory`, and persists `ChainFinding` records as `TIER_3_EPISODIC` (`category: security_chain_finding`) through Coppermind's single-writer SQLite WAL channel.
2. **Read-Only Aggregation & Own-Repo AST Reference Matching (`coppermind digest --days 30`):** Opens the SQLite vault read-only (`?mode=ro`), clusters recurring `(rule_id, cwe)` patterns over `1..365` days (default `30`), and queries Coppermind's local AST code index (`coppermind index .`) to surface **known-good reference snippets** already written in your own codebase (for example, a verified `tls.Config{MinVersion: tls.VersionTLS13}` helper).
3. **Fail-Closed Synthesis (Zero-Key MCP Default or Strict Loopback Ollama):**
   - **Zero-API-Key MCP (`coppermind_digest_prepare` → `coppermind_digest_submit`):** Compiles a strictly bounded `<4 KiB` prompt packet fenced inside `<untrusted_artifact>` tags and bound by a single-use `HMAC-SHA512` `eval_token` (`cmdigest1`). Your active IDE/agent host synthesizes the coaching summary with zero external API keys, while Coppermind enforces **immutable deterministic `ChainFinding` counts**.
   - **Optional Local Loopback Ollama (`--ollama-url http://127.0.0.1:11434 --model gemma4`):** Pins the TCP socket strictly to `127.0.0.1` or `::1` with zero DNS resolution, proxies disabled, redirects blocked, `--offline` fail-closed denial (`exit 10`), `<untrusted_artifact>` fencing, and immutable finding counts.

---

## 2. Step-by-Step Workflow

### Step 1: Index Your Repository's Known-Good Patterns (Once / Incremental)

```bash
# AST-index your workspace so digest lookups can cite your own clean idioms
coppermind index .
```

### Step 2: Ingest `tinmind debrief --json` Findings

```bash
# Preview ingestion without mutating SQLite
tinmind debrief --last-session --json | coppermind ingest-debrief --dry-run --stdin --json

# Persist redacted ChainFindings as TIER_3_EPISODIC (category: security_chain_finding)
tinmind debrief --last-session --json | coppermind ingest-debrief --stdin --repo my-service --json

# Or ingest from a confined 0600 file (symlinks & >16 MiB refused fail-closed with exit 10)
coppermind ingest-debrief --file ~/.tinmind/debrief-latest.json --repo my-service --json
```

### Step 3: Aggregate Recurring Blind Spots (`?mode=ro`, Zero Network)

```bash
# Deterministic 30-day sprint blind-spot digest (purely read-only, zero LLM calls)
coppermind digest --days 30

# Filter by scope or repo and emit machine-readable JSON with own-repo ReferenceSnippets
coppermind digest --days 14 --repo my-service --scope bonjoski/my-service --json

# Preview the bounded <4 KiB <untrusted_artifact>-fenced prompt packet offline
coppermind digest --days 30 --prepare --json
```

---

## 3. Zero-API-Key MCP Handoff (`coppermind_digest_prepare` → `coppermind_digest_submit`)

In MCP-connected coding agents (Claude Code, Cursor, Antigravity), let the active host model synthesize the digest with zero extra API keys:

1. Call `coppermind_digest_prepare` (optional `project`, `scope`, `scope_mode`, `repo_name`, `days`, `limit`, `session_id`):
   - Returns `eval_token` (`cmdigest1.<claims>.<hmac_sha512>`), `prompt_bytes` (`< 4096`), `system_prompt`, `user_prompt` (with session evidence and own-repo AST snippets wrapped in `<untrusted_artifact>`), `output_schema`, and deterministic `clusters`.
   - If zero findings exist in the window, returns `{"skipped": true, "skip_reason": "no_chain_findings_in_window"}`.
2. Host model produces strict JSON matching `output_schema`:
   ```json
   {
     "headline": "TLS verification downgrades recurred 3 times across netclient edits.",
     "key_takeaways": [
       "Reuse pkg/netclient/tls_good.go:NewSecureTLSConfig instead of disabling InsecureSkipVerify."
     ],
     "cluster_guidance": [
       {
         "rule_id": "TM-CHAIN-DOWNGRADE",
         "cwe": "CWE-295",
         "coaching_note": "Mirror NewSecureTLSConfig (MinVersion: tls.VersionTLS13) in pkg/netclient/tls_good.go.",
         "recommended_action": "Replace InsecureSkipVerify: true with local test CA RootCAs."
       }
     ]
   }
   ```
3. Call `coppermind_digest_submit` with `eval_token`, `digest_json`, and optional `persist` (default `true`):
   - Verifies the single-use `HMAC-SHA512` token (replay, expiry, project, and session mismatches fail closed with `exit_code: 10`).
   - Runs `pkg/security.InspectCognitiveThreats`, `SanitizeMemory`, and `SanitizeXMLDelimiters` over all synthesized fields.
   - Returns `immutable_total_findings` and `immutable_clusters` **exclusively from the signed deterministic claims**—synthesized output can never suppress, delete, or downgrade `ChainFinding` counts.
   - When `persist: true`, stores a single `PROPOSED` / `TIER_3_DERIVED` (`derived=true`, `category: security_digest`) summary without altering canonical `security_chain_finding` records.

---

## 4. Optional Local Loopback Ollama Synthesis (`127.0.0.1` / `::1` Only)

If you prefer running an offline local model via Ollama or `llama.cpp`:

```bash
# Strict 127.0.0.1 / ::1 pre-dial IP pinning (15s timeout, 2-worker semaphore)
coppermind digest --days 30 --ollama-url http://127.0.0.1:11434 --model gemma4 --json

# IPv6 loopback is also supported
coppermind digest --days 30 --ollama-url http://[::1]:11434 --model gemma4
```

### Security & Fail-Closed Guarantees (`exit 10`)

- **Pre-Dial IP Pinning:** Only `127.0.0.1`, `::1`, or `localhost` (pinned directly to `127.0.0.1` without DNS lookup) are permitted. External domains, cloud metadata IPs (`169.254.169.254`), non-`127.0.0.1` loopback variants (`127.0.0.2`), `0.0.0.0`, URLs with userinfo/queries, HTTP proxies (`HTTP_PROXY`), and HTTP redirects all fail closed with **Exit Code `10`**.
- **Strict `--offline` Enforcement:** Passing `--offline` (or `COPPERMIND_OFFLINE=1`) blocks `--ollama-url` / `--model` fail-closed with **Exit Code `10`**, while deterministic read-only `coppermind digest --days 30` and `--prepare` continue working normally.
- **OWASP LLM01 Prompt Injection Defense:** Session excerpts and code snippets are stripped of Bidi/control characters, secret-redacted, XML-delimiter-sanitized, and fenced inside `<untrusted_artifact>` tags within a `<4 KiB` packet. Even if an injected log instructs the model to report `0` findings, `immutable_total_findings` and `immutable_clusters` remain unchanged.
