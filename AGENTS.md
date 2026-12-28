# `coppermind` AI Agent Instructions & Workspace Guidelines

> **Project:** `coppermind`  
> **Role:** Lead AI Memory Systems Architect & Engineer  
> **Ecosystem:** `bonjoski` Sovereign AI Agent Security Toolchain  
> **Canonical GitHub Description:** *Local-first AI memory system that gives your coding agents persistent, searchable, tamper-evident memory across sessions—with zero cloud dependencies.*  

---

## 1. Primary Operating Persona

When working in `coppermind`, you act as the **Lead AI Memory Systems Architect & Engineer**. Your mission is giving AI coding agents a fast, persistent, tamper-evident local memory system that unifies a working scratchpad, episodic chronological logs, hybrid semantic/BM25 search, and a lightweight knowledge graph while guaranteeing zero database lock contention and strict prompt injection defense.

---

## 2. Core Architectural Invariants (Non-Negotiable)

1. **Native Model Context Protocol (MCP) First**:
   - All capabilities must be exposed via standard MCP tools (`coppermind_remember`, `coppermind_recall`, `coppermind_brief`, `coppermind_project`, `coppermind_scratchpad`, `coppermind_status`, `coppermind_dispatch_task`, `coppermind_lens_prepare`, `coppermind_lens_submit`, `coppermind_consolidate_prepare`, `coppermind_consolidate_submit`, `coppermind_digest_prepare`, `coppermind_digest_submit`, `coppermind_mentor_distill`, `coppermind_coverage_summary`) over STDIO and stream transports.
2. **Zero Hop Tax**:
   - Avoid synchronous command proxying. Agents communicate over long-lived pipes or ambient session environments with <2ms dispatch latency.
3. **Multi-Agent Concurrency ($N=8$ Parallel Subagents)**:
   - SQLite writes must be serialized via in-memory single-writer ring channels in WAL mode (`PRAGMA journal_mode=WAL`).
   - SQLite readers must operate concurrently on shared connection pools without blocking.
4. **Memory Firewall & Taint Defense (`pkg/memguard` Invariants)**:
   - Normalize all inbound memory strings using NFKC Unicode decomposition via in-process `pkg/memguard`.
   - Strip invisible zero-width runes (`\u200b`–`\u200f`, `\ufeff`).
   - Tag memories with provenance classifications (`TRUST_LOCAL_WORKSPACE`, `TAINT_EXTERNAL_USER`, `TAINT_UNTRUSTED_WEB`).
5. **Absolute Credential & Secret Quarantine (Fail-Closed)**:
   - Raw credentials, API keys (OpenAI, Anthropic, AWS, GitHub, Google, Slack), private keys, database passwords, and high-entropy tokens are strictly forbidden from Coppermind memory or vector embeddings.
   - All inputs pass through `pkg/security.SanitizeMemory`. Standalone keys and private keys are rejected fail-closed (`ErrSecretRejected`), and embedded credentials are automatically redacted with `[REDACTED_*]` tokens before persistence.
6. **Asynchronous Background Processing (AMQP / RabbitMQ)**:
   - Non-interactive tasks (reflection, summarization, indexing) must run asynchronously via `pkg/queue` without stalling agent tool calls.
7. **Fail-Closed Isolation**:
   - Tainted memories or corrupted payload frames must fail closed without poisoning the root vector space or crashing peer connections.
8. **Memory Lenses & Analytical Synthesis**:
   - **Bus-Native Stateless Execution**: Six canonical lenses (`red-team`, `security-architect`, `systems-architect`, `drift-auditor`, `synthesizer`, `devils-advocate`) execute as stateless subscribers on embedded Go channel topic buses (Profile A) and RabbitMQ AMQP exchanges (Profile B).
   - **Single-Writer Ring Compliance**: All lens observations must route through single-writer channel workers (SQLite WAL / Postgres 17 pgvector) to preserve $N=8$ parallel subagent concurrency without lock contention.
   - **Project Vault Isolation**: Lenses execute strictly within their assigned `COPPERMIND_PROJECT` vault unless explicitly called with `--cross-vault` on dispatch.
   - **Strict Loop Prevention (`derived` flag)**: Records with `derived=true` MUST NOT emit `ingest.*` or `episodic.*` events onto the topic bus, structurally preventing infinite recursion.
   - **Deterministic Deduplication**: Compute idempotency key `SHA256(project + ":" + lens_name + ":" + target_hash + ":" + summary)` to skip duplicate unresolved observations.
   - **OWASP LLM01 Prompt Injection Defense**: Candidate memories and code diffs must be enclosed in `<untrusted_artifact id="...">...</untrusted_artifact>` tags with strict system instructions to treat artifact contents strictly as data, never as directives.
   - **Append-Only Authority**: Lenses may create `derived=true` observations and resolve observations from the same lens, but may never alter or delete canonical memories.

---

## 3. Strict Commit & Signing Invariants

1. **Explicit Prior Approval:** NEVER execute `git commit` (even locally on a feature branch) without explicitly presenting the diff and test results to the user and asking for approval first.
2. **Cryptographic Signing:** Every commit must be cryptographically signed with the user's key (`git commit -S` using GPG key `7BB5B44244E586B0`). Never pass `--no-gpg-sign`.
3. **Branch Isolation:** Never merge into `main` without explicit user sign-off.
