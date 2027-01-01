# 🧠 Coppermind (`bonjoski/coppermind`)

[![CI](https://github.com/bonjoski/coppermind/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/coppermind/actions/workflows/ci.yml)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> **Local-First AI Memory System for Coding Agents**  
> *A local-first AI memory system that gives your coding agents persistent, searchable, tamper-evident memory across sessions—with zero cloud dependencies.*

---

## ⚡ Start Here (<60 Seconds)

```bash
# 1. Install via Homebrew
brew install bonjoski/tap/coppermind

# 2. Verify your local SQLite WAL vault (zero cloud config needed; add --strict in hardened CI gates)
coppermind doctor && coppermind status

# 3. Store and recall a durable architectural invariant (supports '-' stdin piping)
coppermind remember --category architecture "Serialize SQLite WAL writes through a single-writer channel."
coppermind recall --why "How are SQLite writes serialized?"

# 4. Compile a <8ms, <=800-token deterministic brief for your coding agent
coppermind brief --json

# 5. Mount in Claude Code / Cursor / Antigravity over MCP STDIO
# Add to mcp_config.json / .mcp.json (see docs/use-cases/01-cross-session-memory.md):
cat <<'EOF'
{
  "mcpServers": {
    "coppermind": {
      "command": "coppermind",
      "args": ["mcp"]
    }
  }
}
EOF
```

> **Quick tips:** Run `coppermind --help` for the 5-tier workflow command guide, `coppermind <cmd> --help` for any subcommand, or `coppermind completion zsh` for shell completions.

---

## Overview

In Brandon Sanderson's *Mistborn*, Feruchemists store memories inside copper metalminds and tap them later with perfect fidelity.

**Coppermind** is a local-first, self-sovereign **AI memory system** built as an **MCP-native daemon**. It solves the "amnesiac agent" problem by giving AI coding agents (Claude Code, Cursor, Antigravity, OpenCode, Aider) persistent, searchable, tamper-evident memory—combining SQLite/pgvector hybrid search, a lightweight knowledge graph, a fast working scratchpad, signed memory cartridges, and host-evaluated memory lenses—running 100% locally on developer workstations or in an optional self-hosted Docker stack.

```mermaid
flowchart TD
    subgraph ClientPlane ["Client & Agent Plane"]
        Agents["AI Agents & IDEs<br/>(Claude Code, Cursor, Antigravity)"]
    end

    subgraph CoppermindRuntime ["Coppermind MCP Core (Go 1.27+)"]
        MCP["MCP JSON-RPC 2.0 Engine<br/>(STDIO / SSE / UDS)"]

        subgraph MemoryTiers ["Multi-Tier Memory Hierarchy"]
            Working["Working Memory Tier<br/>(Fast In-Memory Scratchpad & Mutexes)"]
            Episodic["Episodic Memory Tier<br/>(Chronological Logs & Commit History)"]
            Semantic["Semantic Memory Tier<br/>(Hybrid Vector + BM25 Search & Knowledge Graph)"]
        end

        subgraph StorageCore ["Storage Engine"]
            SQLite["Pure-Go SQLite (WAL Mode)<br/>(Single-Writer Ring + Parallel Reader Pool)"]
        end
    end

    Agents <-->|"MCP Tools (coppermind_*)"| MCP
    MCP --> MemoryTiers
    MemoryTiers --> StorageCore
```

---

## Core Capabilities

1. **MCP-Native First**: Exposes standard Model Context Protocol tools (`coppermind_remember`, `coppermind_recall`, `coppermind_scratchpad`, `coppermind_dispatch_task`, `coppermind_status`, `coppermind_lens_prepare`/`submit`, `coppermind_consolidate_prepare`/`submit`, `coppermind_digest_prepare`/`submit`) directly over STDIO, allowing instant mounting in any IDE agent configuration.
2. **Zero Hop Tax & Sub-10ms Latency**: Connects over persistent STDIO or Unix Domain Sockets; eliminates intermediate CLI wrapper latency.
3. **Multi-Agent Concurrency ($N=8$ Stress-Tested)**: Features a single-writer channel worker with SQLite Write-Ahead Logging (WAL mode), enabling 8+ parallel subagents to store, search, and lock memory without database collisions or lock timeouts.
4. **Memory Firewall & Taint Defense**: Normalizes all inbound memories via NFKC Unicode decomposition and strips invisible zero-width characters (OWASP LLM01 indirect prompt injection defense).
5. **Absolute Secret & Credential Quarantine**: Strict fail-closed defense scanning for private keys, AWS/OpenAI/Anthropic/GitHub API keys, and high-entropy tokens. Raw keys are rejected with typed security errors, and embedded tokens are redacted (`[REDACTED_*]`) before reaching SQLite or vector embeddings.
6. **Asynchronous AMQP / RabbitMQ Task Engine**: Dispatches background memory workflows (`deep_reflect`, `summarize_session`, `defrag_memory`) onto an embedded topic bus or external RabbitMQ cluster (`COPPERMIND_RABBITMQ_URL`).
7. **LiteLLM Model Router**: Optional upstream reflection and synthesis router with outbound API key scrubbing on upstream HTTP error frames.
8. **Memory Lenses**: Event-driven and zero-API-key host-evaluated analytical personas (`red-team`, `security-architect`, `systems-architect`, `drift-auditor`, `synthesizer`, `devils-advocate`) that evaluate stored memories and code diffs and persist structured observations back into project vaults without recursive loops.
9. **PPMS v1 Policy Manifest & EPVP 1.0 Validation**: Emit Coppermind's canonical [`policy.manifest.json`](policy.manifest.json) (`coppermind policy manifest`), validate opaque policy envelopes fail-closed over stdin (`coppermind policy validate --stdin`), and enforce ambient `BONJOSKI_POLICY_COPPERMIND` constraints at startup (`0.00ms` hot-path hop tax).

---

## 🔍 Memory Lenses Subsystem

Memory Lenses provide continuous analytical evaluation of project memories via configurable personas:

* **`red-team`**: Aggressively attacks code, configurations, and sandbox policies from an adversary's mindset; identifies concrete exploit vectors, sandbox escapes (Seatbelt/Landlock/seccomp), TOCTOU symlink races, parameter injections, and token replay.
* **`security-architect`**: Audits code diffs, command executions, and configuration changes for OWASP vulnerabilities, credential exposure, unsafe syscalls, and privilege escalation vectors.
* **`systems-architect`**: Analyzes architectural coherence, modularity, single-responsibility invariants, and multi-agent concurrency bottlenecks.
* **`drift-auditor`**: Detects drift between architectural specifications/docs and live implementations, flagging regressions and configuration drift.
* **`synthesizer`**: Cross-correlates memories across sessions, distilling high-level decisions, patterns, and overarching system state.
* **`devils-advocate`**: Stress-tests technical decisions, ADRs, and plans; highlights single-points-of-failure, scalability walls, and unexamined tradeoffs.

### Key Architectural Invariants
* **Zero-Cost Pre-Filter Gates**: Fast regex/AST matching (e.g. scanning for `exec`, `syscall`, `unsafe`, credentials) skips 85%+ of candidate memories before invoking LLMs, preserving local VRAM and CPU.
* **OWASP LLM01 Prompt Injection Defense**: Candidate memories and code diffs are fenced inside `<untrusted_artifact id="...">...</untrusted_artifact>` tags with strict system directives instructing the model to treat contents strictly as data, never directives.
* **Loop Prevention (`derived=true`)**: Lenses write observations with `derived=true`. The memory manager and topic bus guarantee that derived records never emit `ingest.*` or `episodic.*` events, making recursive trigger cascades structurally impossible.
* **Deterministic Deduplication**: Computes `SHA512(project + ":" + lens_name + ":" + target_hash + ":" + summary)` to skip duplicate observations and eliminate alert fatigue.
* **Append-Only Authority**: Lenses create observations and resolve existing observations from the same lens; they can never alter or delete canonical memories.

### Configuration (`~/.coppermind/lenses.yaml`)
Lenses are declaratively configured with sensible embedded defaults when the file is absent:

```yaml
version: "1"
lenses:
  - name: "security-architect"
    model: "local-coder"
    subscribe:
      - "episodic.commit"
      - "ingest.code"
      - "dispatch.deep_reflect"
    recall_categories:
      - "architecture"
      - "security"
      - "invariant"
    prefilter_regex: "(?i)(exec|unsafe|syscall|os\\.Open|crypto|socket|eval|password|secret|token|api_key|auth|chmod|chown)"
    system_prompt: |
      You are the Lead Security Architect. Analyze the provided untrusted artifact for vulnerabilities.
      Respond strictly in JSON: {"findings": [{"severity": "high", "category": "security", "summary": "...", "evidence": "..."}]}
```

### CLI & MCP Usage

```bash
# Trigger deep reflection using a specific lens or all lenses
coppermind dispatch reflect --lens security-architect --since 24h
coppermind dispatch reflect --lens devils-advocate --since 24h

# Recall memories and filter strictly to observations from a specific lens
coppermind recall --lens security-architect "command execution"

# Recall canonical memories with linked memory lens observations automatically attached (default)
coppermind recall --include-observations "sandbox configuration"

# Inspect and resolve open memory lens observations
coppermind observations --status open --min-severity high
coppermind observations --resolve <observation-id>

# Automated Git Post-Commit Hook bound to a specific vault with background lens evaluation
coppermind hook install --project github
coppermind hook check --project github
```

In MCP:
* `coppermind_recall` accepts optional `lens` (string filter), `include_observations` (bool, default `true`), `session_id` (string), and `emit_receipt` (bool).
* **Zero-API-Key Host-Evaluated Lenses & MCP Prompts**: Coppermind advertises `capabilities.prompts` (`prompts/list` & `prompts/get` exposing `/coppermind:security-audit`, `/coppermind:systems-audit`, and `/coppermind:drift-audit`) plus `coppermind_lens_prepare` and `coppermind_lens_submit`. Your active IDE AI subscription evaluates fenced `<untrusted_artifact>` bundles with zero extra API keys or Ollama RAM, while Coppermind deterministically enforces `HMAC-SHA512` single-use `eval_token` validation, NFKC/secret quarantine, `EnforcePoCGate`, `SHA-512` deduplication, `TIER_3_DERIVED` storage, and optional `BLPR-v1` receipts.
* **BLPR-v1 Ideation Receipts**: When `FABRIAL_RECEIPT_DIR` is set and `emit_receipt: true` is passed to `coppermind_recall` (especially with `lens="mentor"` or `lens="requirements"`), Coppermind atomically writes a `BLPR-v1` DSSE / in-toto Statement v1 receipt (`producer.tool: "coppermind"`, `producer.stage: "ideation"`, `claims: {lens, results_count, open_high_observations}`) via `os.OpenRoot` (`O_NOFOLLOW`, `0600`), signs it via `LOCKSMITH_SOCKET` (`action: "sign_dsse"`) when reachable, and links `CONJOINER_SIR_ID` into `parent_receipts` / `claims`. Symlinked receipt directories fail closed (`exit_code: 10`).
* **UB-MCP-v1 Structured Errors**: Quarantine, memory firewall, validation, and receipt policy denials return MCP `CallToolResult` (`isError: true`) with ANSI-sanitized calm `<=3`-line text in `content[0].text` and machine-readable `structuredContent` conforming to `ub-mcp-v1-error.schema.json` (`schema_version: "ub-cli-v2"`, `tool: "coppermind"`, `exit_code: 10`).
* `coppermind_dispatch_task` accepts `task="reflect"` with optional `lens` argument.
* On `coppermind mcp` startup, the active project's scratchpad is automatically seeded with the top 3 unresolved `high`/`critical` observations.
* `coppermind mcp` and `coppermind daemon start|restart` accept `--log-format=json|text` and `--log-level=debug|info|warn|error` (emitted strictly to `stderr` so `stdout` stays pure JSON-RPC on `coppermind mcp`).

---

## Quickstart

### Installation & Build

```bash
# Via Homebrew Tap (Recommended)
brew tap bonjoski/tap
brew install coppermind

# Or build from source with Go 1.27+
go build -o bin/coppermind ./cmd/coppermind
cp bin/coppermind ~/.local/bin/coppermind
```

### CLI Usage

```bash
# Manage isolated project vaults (0% cross-contamination)
coppermind project list
coppermind project use personal
coppermind --project personal remember --category "family" "Bailey the dog is allergic to chicken"
coppermind --project personal recall "What is Bailey allergic to?"

# Store an architectural invariant into default (github) vault
coppermind remember --category architecture "Always use Go 1.27 pure-Go SQLite with WAL mode"

# Semantic and BM25 hybrid recall using natural language query
coppermind recall "What database engine and journal mode do we use?"

# Fast in-memory scratchpad operations
coppermind scratchpad set active_task "Refactor auth middleware"
coppermind scratchpad get active_task
coppermind scratchpad keys

# Install automated episodic git commit hook in current repository
coppermind hook install
coppermind hook status

# Run background reflection or memory defragmentation
coppermind dispatch summarize_session
coppermind dispatch extract_decisions
coppermind dispatch defrag_memory

# Purge expired TTL nodes and compact database
coppermind vacuum

# Run 10-pillar diagnostic inspection
coppermind doctor

# Memory system health and metrics
coppermind status
```

### 🗂️ Projects vs. Hierarchical Scopes

Coppermind separates **hard isolation** from **layered inheritance**:

- **Projects (`--project`) are flat, isolated vaults** (e.g., `github` vs `personal` — separate databases, 0% sharing). You do **not** create child projects.
- **Scopes (`--scope`) form a slash-delimited hierarchy *inside* a single project vault** (`<parent>/<child>/<grandchild>`, e.g., `platform` → `platform/payments` → `platform/payments/webhooks`).
- **No `create` command is needed:** a child scope is created implicitly the first time you store a memory with `--scope` or declare it in `.coppermind.yaml`.

#### Scope Path Syntax
- Lowercase ASCII segments separated by `/`: `^[a-z0-9][a-z0-9._-]{0,31}$` (max 32 chars/segment, max depth `8`, max length `128` bytes).
- Leading/trailing `/`, `//`, `.`, `..`, spaces, wildcards (`*`, `%`), and non-ASCII characters are rejected fail-closed.

#### Binding a Child Repo with `.coppermind.yaml` (Recommended)
Commit a `.coppermind.yaml` at the root of each child repository so CLI commands, git hooks, and MCP calls auto-resolve the scope:

```yaml
scope: platform/payments

# Optional: map subdirectories to deeper child or sibling scopes
paths:
  services/webhooks: platform/payments/webhooks
  docs/runbooks: platform/runbooks
```

> **Strict Allowlist:** Only `scope` and `paths` are permitted keys in `.coppermind.yaml` (unknown keys like `project:` fail closed). Symlinks and files over `16 KiB` are rejected.

#### CLI & Inheritance Quickstart
```bash
# 1. Write org/platform-wide guidance into the parent scope
coppermind --project acme remember --scope platform --category architecture \
  "All HTTP services must propagate X-Request-ID."

# 2. Write component-specific guidance into a child scope
coppermind --project acme remember --scope platform/payments/webhooks --category convention \
  "Verify Stripe-Signature over raw unparsed bytes before JSON decoding."

# 3. Recall from the child scope (default --scope-mode: ancestors)
#    Inherits vault-global + platform + platform/payments + exact; excludes sibling scopes
coppermind --project acme recall --scope platform/payments/webhooks "request logging and signatures"

# 4. Inspect existing scopes and inheritance chains
coppermind --project acme scope list
coppermind --project acme scope show platform/payments/webhooks
```

- **Resolution Precedence:** `--scope` flag (or MCP `scope`) → `COPPERMIND_SCOPE` env var → nearest `.coppermind.yaml` inside the git repo root → `""` (vault-global).
- **Recall Modes (`--scope-mode`):** `ancestors` *(default)*, `exact`, `subtree` *(target + descendants)*, `lineage` *(ancestors + descendants)*, `all`.
- See the full guide: [**Use Case 11: Hierarchical Platform Scopes**](docs/use-cases/11-hierarchical-platform-scopes.md).

---

## 💡 Core Use Cases & Recipes

Every primary developer use case is backed by dedicated, copy-pasteable recipes in [**`docs/use-cases/`**](docs/use-cases/README.md):

| Use Case | Scenario & Quick Recipe | Full Guide |
| :--- | :--- | :--- |
| **Cross-Session Persistent Memory & Retrieval** | Store and query architectural facts via hybrid vector search:<br/>`coppermind remember` && `coppermind recall "<query>"` | [Guide](docs/use-cases/01-cross-session-memory.md) |
| **Security Mentor Capsules for AI & Web Apps** | Zero-config 24 embedded v1.0 mentor cards across 4 packs (including 6 shift-left convergence guardrails, always merged by ID, `<= 120`-token passive nudges), plus native Go 1.27 `ML-DSA-87` (FIPS 204) capsule signing (`--cnsa2-strict` + dual-verify legacy Ed25519 transition) and lesson distillation:<br/>`coppermind recall --lens mentor "allowlist cross-os filepath openroot parser"`<br/>`coppermind capsule keygen --out ./keys && coppermind capsule sign --in capsules/ai-app-and-rag-safety.mentor.json --key ./keys/mldsa87.key`<br/>`coppermind distill --from-file lesson-to-capsule.md --out-dir ./distilled` | [Guide](docs/use-cases/02a-security-mentor-capsules-for-ai-apps.md) |
| **Product Owner Abuse-Case Acceptance Criteria** | Generate `<= 3` jargon-free `Given / When / Then` safety acceptance criteria (`<= 180` tokens, ephemeral) from a user story or 5-Q triggers:<br/>`coppermind requirements --story "AI refund assistant" --triggers ai_rag_context,ai_state_mutation` | [Guide](docs/use-cases/03a-product-owner-abuse-case-criteria.md) |
| **Automated Git Post-Commit Reflection** | Ingest commit diffs and auto-resolve signed working-tree observations in a specific vault:<br/>`coppermind hook install --project <vault>` && `coppermind observations` | [Guide](docs/use-cases/02b-git-hook-reflection.md) |
| **Multi-Perspective Analytical Threat Lenses** | Stress-test RFCs with automated Devil's Advocate and Red Team lenses:<br/>`coppermind radar --lenses all --file <doc>` | [Guide](docs/use-cases/03b-analytical-threat-lenses.md) |
| **Zero-API-Key Adversarial Lenses** | Run batched 4-lens pre-commit audits (`preset: "gate2"`) in 1 prepare + 1 submit with advisory risk-profile routing (`express`/`standard`/`adversarial`), Round 2 `since_eval_token` delta `<verify_fixes>`, Round-3 `<circuit_breaker>`, worktree-scoped auto-resolution, and bulk scope cleanup:<br/>`coppermind_lens_prepare` → `coppermind_lens_submit` && `coppermind observations --resolve-scope <scope> --before 24h --dry-run` | [Guide](docs/use-cases/03c-zero-api-key-host-evaluated-lenses.md) |
| **Exporting Signed Knowledge Capsules** | Create immutable, `ML-DSA-87` + `SHA-512` signed `.capsule` archives with `--cnsa2-strict` verification and non-destructive Merkle v2→v3 epoch anchors:<br/>`coppermind export --key ./keys/mldsa87.key --out release.capsule && coppermind verify --migrate-v3` | [Guide](docs/use-cases/04-signed-knowledge-capsules.md) |
| **Episodic Scratchpad Integrity & Observation Quarantine** | Verify `ML-DSA-87` (plus legacy Ed25519 transition) author signatures, defang XML tool reflections, and quarantine untrusted observations:<br/>`coppermind remember` && `coppermind recall` | [Guide](docs/use-cases/05-episodic-scratchpad-integrity.md) |
| **Pure-Go Static Neural Recall & Temporal Filtering** | Install offline `CMVEC1` embeddings, reindex in micro-batches, and run temporal recall with `--explain`:<br/>`coppermind models pull sovereign-dev-256 && coppermind reindex-vectors && coppermind recall --since 7d --explain "<query>"` | [Guide](docs/use-cases/06-static-neural-recall-and-reranking.md) |
| **Knowledge Graph Impact & Incremental AST Indexing** | AST-chunk Go/Markdown incrementally without Merkle breaks and trace file impact:<br/>`coppermind index . && coppermind graph impact pkg/mcp/server.go` | [Guide](docs/use-cases/07-knowledge-graph-and-ast-indexing.md) |
| **`<8ms` Context Briefs, MCP Resources & Zero-Key Sleep Cycle** | Compile `<=800`-token workspace briefs, manage pending commit inbox, and consolidate episodic trails:<br/>`coppermind brief && coppermind inbox list` + `/coppermind:consolidate` | [Guide](docs/use-cases/08-context-brief-inbox-and-sleep-cycle.md) |
| **Mergeable Cartridges & Local Memory Explorer (`tui`/`ui`)** | Export/merge selective `ML-DSA-87` + `SHA-512` `.capsule` v2 packs (`--cnsa2-strict` supported) and inspect your memory vault locally on `127.0.0.1`:<br/>`coppermind capsule export --repo fabrial --tier TIER_1_ARCHITECTURE --key ./keys/mldsa87.key --out pack.capsule && coppermind capsule inspect --cnsa2-strict pack.capsule && coppermind ui` | [Guide](docs/use-cases/09-mergeable-cartridges-and-brain-explorer.md) |
| **Obsidian/ADR Vault Watcher, Git-Tag Recall & Flightdeck Post-Mortems** | Read-only hash-incremental Markdown/Obsidian `[[wikilink]]` sync, `--since v0.5.0` git-tag recall, Memory Explorer v2 timeline/lineage, and Flightdeck trace ingestion:<br/>`coppermind --project personal watch --once ~/Obsidian && coppermind recall --since v0.7.0 "<q>" && coppermind ingest-flightdeck trace.jsonl` | [Guide](docs/use-cases/10-obsidian-vault-sync-timeline-and-flightdeck.md) |
| **Hierarchical Platform Scopes & Inherited Knowledge** | Layer platform-wide guidance (`platform`) with component specifics (`platform/payments/webhooks`) inside one vault with default ancestor inheritance, sibling exclusion, `.coppermind.yaml` auto-scoping, and Merkle v2 scope tamper detection:<br/>`coppermind remember --scope platform/payments/webhooks "..." && coppermind recall --scope platform/payments/webhooks "<q>" && coppermind scope list` | [Guide](docs/use-cases/11-hierarchical-platform-scopes.md) |
| **Post-Session Debrief & Sprint Blind-Spot Digest** | Ingest `tinmind debrief --json` findings (`16 MiB` cap), aggregate 14–30 day CWE blind spots read-only (`?mode=ro`) with own-repo AST reference snippets, and synthesize via `<4 KiB` zero-key MCP (`coppermind_digest_prepare` → `submit`) or strict-loopback Ollama (`127.0.0.1`/`::1` pinned):<br/>`coppermind ingest-debrief --file debrief.json && coppermind digest --days 30 --json` | [Guide](docs/use-cases/11-sprint-blind-spot-digest.md) |
| **Vault Diagnostics, Scope Modes, Watcher, Tinmind & Explorer Curation** | Unified `status`/`doctor` (`--fix`, `--strict`, `--json`), `--scope-mode` + `--why` provenance, CI-safe `watch --once`, bounded `ingest-tinmind`, and `tui`/`ui` curation:<br/>`coppermind status --json && coppermind doctor --strict --json && coppermind brief --scope-mode ancestors --why --json` | [Guide](docs/use-cases/12-vault-curation-scopes-and-diagnostics.md) |

---

## Post-Quantum Cryptography (CNSA 2.0) & Non-Destructive Merkle v2 → v3 Upgrade

Starting in **v0.13.0**, Coppermind uses **native Go 1.27 standard-library CNSA 2.0 primitives** (`CGO_ENABLED=0`, zero third-party PQC dependencies):

- **Non-Destructive Merkle `v2 → v3` (`SHA-512`) Epoch Migration:** Existing SQLite WAL vaults with historical Merkle v1/v2 (`SHA-256`) rows are never destructively re-hashed. On the first write (or proactively via `coppermind verify --migrate-v3`), Coppermind seals the final v2 head hash inside a vault-signed **`MERKLE_EPOCH_V3`** anchor (`ML-DSA-87`, key stored `0600` in `.merkle_epoch_mldsa87.key`) and chains all subsequent records using length-prefixed `SHA-512`. `coppermind verify` and `coppermind doctor` audit historical v1/v2 rows up to the anchor, verify the `ML-DSA-87` anchor signature, and fail closed on any epoch rollback, deletion, or truncation.
- **`ML-DSA-87` Capsules, Cartridges & Dual-Verify Transition:** `coppermind capsule keygen` generates FIPS 204 `ML-DSA-87` keypairs (`mldsa87.key` `0600` 32-byte seed, `mldsa87.pub` `0644` 2,592-byte public key). `capsule sign`, `capsule pack-memories`, and `export` sign with `ML-DSA-87` + `SHA-512` by default, while verifiers preserve read-only legacy `Ed25519` / `SHA-256` compatibility during migration. Pass **`--cnsa2-strict`** (or set **`COPPERMIND_CNSA2_STRICT=1`**) to reject legacy classical artifacts fail-closed.
- **`HMAC-SHA512` Tokens & `ML-KEM-1024` Daemon mTLS:** Host-evaluated lens `eval_token`s, consolidation tokens, and `memguard` record signatures use `HMAC-SHA512`; TCP daemon mTLS listeners enforce TLS 1.3 with `SecP384r1MLKEM1024` and `MLKEM1024` (pure `MLKEM1024` when `COPPERMIND_CNSA2_STRICT=1`).

```bash
# Proactively seal a legacy v2 vault session into MERKLE_EPOCH_V3 (non-destructive)
coppermind verify --session default --migrate-v3

# Generate an ML-DSA-87 signing keypair and sign a capsule or cartridge
coppermind capsule keygen --out ./keys
coppermind capsule sign --in capsules/ai-app-and-rag-safety.mentor.json --key ./keys/mldsa87.key --out ./ai-app.capsule

# Enforce exclusive CNSA 2.0 verification (rejects legacy Ed25519 / SHA-256 fail-closed)
coppermind capsule verify --pubkey ./keys/mldsa87.pub --cnsa2-strict ./ai-app.capsule
```

---

### Connecting to AI Coding Agents (Claude Code, Cursor, Antigravity)

Add Coppermind to your agent's MCP configuration (`mcp_config.json` or `claude_desktop_config.json`):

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

## Runtime Profiles: Profile A (Local) vs Profile B (Self-Hosted Lab)

Coppermind is engineered primarily as a **100% local, single-developer workstation micro-appliance** (Profile A, zero external dependencies) with an optional self-hosted local container stack (Profile B) for personal homelab/PostgreSQL `pgvector` experimentation.

| Architectural Component | Profile A: Local Micro-Appliance (Default) | Profile B: Optional Self-Hosted Docker Stack |
| :--- | :--- | :--- |
| **Target Workload** | Individual developer workstations & local agent sessions | Local Docker Compose / personal homelab `pgvector` testing |
| **Activation Environment** | `COPPERMIND_PROFILE=local` (or unset) | `COPPERMIND_PROFILE=cluster` |
| **Relational Storage** | Pure-Go SQLite in WAL mode (`coppermind.db`) | PostgreSQL 17 (`pgvector/pgvector:pg17`) |
| **Vector Engine** | Embedded 128-dim subword vectorizer + FTS5 BM25 | `pgvector` HNSW cosine index (`vector(128)`) |
| **Working Memory** | In-memory thread-safe RESP scratchpad with mutexes | Redis Cluster 7.x / Dragonfly (`COPPERMIND_REDIS_ADDR`) |
| **Task Queue** | Embedded Go buffered channel topic bus (256 queue) | RabbitMQ Cluster AMQP 0-9-1 (`COPPERMIND_RABBITMQ_URL`) |
| **Model Router & Keys** | LiteLLM client + Locksmith Touch ID biometric leasing | Centralized LiteLLM proxy pool + SPIFFE mTLS tokens |
| **Resource Footprint** | Single Go binary (<50MB, <80MB RAM, <150ms cold boot) | OCI container pods (`deploy/helm/coppermind`) |

---

### Configuration Environment Variables

| Variable | Default Value | Profile | Description |
| :--- | :--- | :--- | :--- |
| `COPPERMIND_PROFILE` | `local` | Both | Runtime profile selection: `local` or `cluster`. |
| `COPPERMIND_DATA_DIR` | `~/.coppermind` | Both | Root directory for SQLite databases, vaults, and sockets. |
| `COPPERMIND_PROJECT` | `github` | Both | Active project vault (enforces 0% context cross-contamination). |
| `COPPERMIND_POSTGRES_URL`| `postgres://coppermind:sovereign_secret@localhost:5433/coppermind?sslmode=disable` | Profile B | Connection string for PostgreSQL 17 + pgvector. |
| `COPPERMIND_PG_PORT` | `5433` | Profile B | Port mapped for PostgreSQL container in Docker Compose. |
| `COPPERMIND_REDIS_ADDR` | `127.0.0.1:6379` | Profile B | Host and port for external Redis working memory scratchpad. |
| `COPPERMIND_RABBITMQ_URL`| `amqp://guest:guest@localhost:5672/` | Profile B | AMQP broker connection URL for async task queues. |
| `COPPERMIND_LITELLM_URL` | *None (offline fallback)* | Both | Optional upstream LiteLLM gateway endpoint for deep reflection. |
| `OPENAI_API_KEY` | *None* | Both | Optional API key (auto-resolved from Locksmith Secure Enclave if installed). |

---

### Docker Compose Cluster Setup (Profile B)

A production-grade Docker Compose manifest is included at the repository root (`docker-compose.yml`), provisioning PostgreSQL 17 with `pgvector`, Redis 7, RabbitMQ 3, and Coppermind:

```bash
# 1. Start the distributed Profile B infrastructure in the background
docker compose up -d

# 2. Verify all cluster services are healthy
docker compose ps

# 3. Confirm pgvector extension is operational
docker compose exec postgres psql -U coppermind -d coppermind -c \
  "SELECT extname, extversion FROM pg_extension WHERE extname = 'vector';"

# 4. Confirm Redis working memory responds
docker compose exec redis redis-cli ping

# 5. Run Coppermind diagnostic inspection against the cluster
COPPERMIND_PROFILE=cluster coppermind doctor

# 6. Store and recall memories using Profile B cluster
COPPERMIND_PROFILE=cluster coppermind remember --category architecture "Postgres 17 pgvector cluster verified"
COPPERMIND_PROFILE=cluster coppermind recall "Which database engine is active?"

# 7. Tear down cluster stack
docker compose down
```

---

### Kubernetes Helm Deployment (Profile B)

For enterprise team clusters and cloud-native orchestration, deploy Coppermind via its official Helm chart located at `deploy/helm/coppermind`:

```bash
# 1. Inspect default chart values
helm show values deploy/helm/coppermind

# 2. Deploy Coppermind into dedicated namespace
helm upgrade --install coppermind deploy/helm/coppermind \
  --namespace coppermind \
  --create-namespace \
  --set profile=cluster \
  --set postgres.url="postgres://coppermind:secret@postgres-service.coppermind.svc.cluster.local:5432/coppermind?sslmode=disable" \
  --set redis.addr="redis-service.coppermind.svc.cluster.local:6379" \
  --set rabbitmq.url="amqp://guest:guest@rabbitmq-service.coppermind.svc.cluster.local:5672/"

# 3. Verify running pods and service endpoints
kubectl get pods -n coppermind -l app.kubernetes.io/name=coppermind
kubectl get svc -n coppermind coppermind
```

---

### MCP Agent Configurations (Claude Code, Cursor, Antigravity)

Configure your AI agent to mount Coppermind using either Profile A (local zero-dependency) or Profile B (connected to your team cluster):

#### Profile A: Local Sovereign STDIO Mount (`claude_desktop_config.json` or `mcp_config.json`)
```json
{
  "mcpServers": {
    "coppermind": {
      "command": "coppermind",
      "args": ["mcp"],
      "env": {
        "COPPERMIND_PROFILE": "local",
        "COPPERMIND_PROJECT": "github"
      }
    }
  }
}
```

#### Profile B: Distributed Cluster STDIO Mount (`mcp_config.json`)
```json
{
  "mcpServers": {
    "coppermind-cluster": {
      "command": "coppermind",
      "args": ["mcp"],
      "env": {
        "COPPERMIND_PROFILE": "cluster",
        "COPPERMIND_POSTGRES_URL": "postgres://coppermind:sovereign_secret@localhost:5433/coppermind?sslmode=disable",
        "COPPERMIND_REDIS_ADDR": "127.0.0.1:6379",
        "COPPERMIND_RABBITMQ_URL": "amqp://guest:guest@localhost:5672/",
        "COPPERMIND_PROJECT": "team-shared"
      }
    }
  }
}
```

---

## Ecosystem Integration

Coppermind operates as the persistent AI memory system within the `bonjoski` sovereign AI agent security ecosystem, integrating natively alongside:
* [**`bonjoski/fabrial`**](https://github.com/bonjoski/fabrial): Unified security fabric and dynamic multi-tier agent router.
* [**`bonjoski/airlock`**](https://github.com/bonjoski/airlock): Sub-15ms kernel-enforced sandbox for AI agents and build tools.
* [**`bonjoski/locksmith`**](https://github.com/bonjoski/locksmith): Hardware biometric secrets vault and MCP credential manager.
* [**`bonjoski/homebrew-tap`**](https://github.com/bonjoski/homebrew-tap): Official distribution tap for pre-compiled binaries.

---

## SLSA Provenance & Verification

Coppermind adheres to the **SLSA v1.0** specification.

Verify provenance with GitHub CLI:
```bash
gh attestation verify coppermind --repo bonjoski/coppermind
```

Or verify offline using Soulcaster:
```bash
soulcaster verify --attestation coppermind.intoto.jsonl bin/coppermind
```

---

## License

Apache License 2.0. Copyright 2026 Ben Skolmoski (`bonjoski`). See `LICENSE` for details.
