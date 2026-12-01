# Use Case 12: Vault Diagnostics, Scope Modes, Watcher, Tinmind Ingestion & Explorer Curation

> **Target Version:** `v0.10.0+`  
> **Primary Commands:** `coppermind status`, `coppermind doctor`, `coppermind brief`, `coppermind recall`, `coppermind scope`, `coppermind watch`, `coppermind ingest-tinmind`, `coppermind tui`, `coppermind ui`

---

## 1. Problem Statement

When teams and solo developers operate multiple vaults, hierarchical scopes, automated git hooks, Markdown/Obsidian note folders, and Tinmind failure traces across $N=8$ parallel coding agents, four operational problems surface:
1. **Diagnostic Drift:** Operators need `status` and `doctor` to agree on the exact active SQLite WAL path, schema version, `.coppermind.yaml` scope, and pending `inbox`/`proposals` queues without false warnings for unconfigured optional cluster integrations.
2. **Scope & Provenance Transparency:** Agents and curators need deterministic `--scope-mode` (`ancestors` | `exact` | `subtree`) and `--why` provenance explanations in `brief` and `recall`.
3. **Safe Automation & Ingestion:** CI loops and headless subagents need non-TTY fail-fast guards (`exit 2`) on interactive commands (`tui`, `ui`, `watch`), `--dry-run`/`--yes` guards on destructive ops (`vacuum`, `import`, `project delete`, `capsule merge`), and bounded decompression (`64 MiB`) + taint tagging (`TAINT_EXTERNAL_USER`) on compressed `.jsonl.zst` Tinmind traces.
4. **Human Curation:** Curators need quick, strictly loopback (`127.0.0.1`) visual workflows (`tui`/`ui`) to audit scopes, approve proposals, and resolve lens observations.

---

## 2. When to Use This

- **Use `status --json` & `doctor --strict --json`** during initial workstation onboarding, CI pre-flight checks, and troubleshooting vault path / WAL / Merkle / git hook health.
- **Use `--scope` + `--scope-mode` + `--why`** when auditing why specific invariants or decisions appear in `coppermind brief` or `coppermind recall`.
- **Use `watch --once`** in cron/CI pipelines to hash-incrementally sync Markdown/Obsidian notes without hanging on a TTY, and interactive `watch` in a dedicated terminal pane.
- **Use `ingest-tinmind`** to convert failed build/test `.jsonl` or `.jsonl.zst` command traces into linked `dead_end` → `troubleshooting` graph pairs.
- **Use `tui` / `ui`** when reviewing memory lineage, timelines, inbox tickets, and proposals interactively on `127.0.0.1`.

---

## 3. Architecture & Dataflow

```text
.coppermind.yaml / --project / --scope
                │
                ▼
  pkg/project.ResolveActiveVault()  ──► Active Vault DB (~/.coppermind/projects/<vault>/coppermind.db)
        │              │                 (PRAGMA journal_mode=WAL, mode 0600, schema v10)
        ▼              ▼
 coppermind status   coppermind doctor (--fix | --strict | --json)
                                         ├── [PASS] Active local invariants (WAL, SLA, Merkle, memguard)
                                         ├── [INFO] Optional local integrations (LiteLLM, PATH-only Locksmith)
                                         └── [WARN/FAIL] Real degradation

  watch --once <dir> ──► os.OpenRoot (symlink-safe) ──► pkg/memguard ──► SQLite WAL
  ingest-tinmind     ──► 64 MiB zstd io.LimitReader ──► TAINT_EXTERNAL_USER ──► Graph (caused_by)
  tui / ui           ──► TTY check (exit 2 non-TTY unless ui --headless) ──► 127.0.0.1 token-gated
```

---

## 4. Prerequisites

- Coppermind `v0.10.0+` installed via Homebrew (`brew install bonjoski/tap/coppermind` or `brew upgrade coppermind`).
- Optional: `.coppermind.yaml` committed at your repository root (e.g. `scope: bonjoski/my-service`).
- Optional: Tinmind traces (`.jsonl` or `.jsonl.zst`) for post-mortem ingestion.

---

## 5. Step-by-Step Recipe

### A. Verify Unified Vault Diagnostics & Auto-Fix Permissions/WAL

```bash
# Inspect active vault, DB path, WAL mode, .coppermind.yaml scope, and pending queues
coppermind status --json

# Run 13-pillar health inspection (PASS / INFO / WARN / FAIL) with strict CI gating
coppermind doctor --strict --json

# Safely enable WAL mode or repair 0700/0600 file permissions if flagged
coppermind doctor --fix
```

### B. Query with Explicit `--scope`, `--scope-mode`, and `--why` Provenance

```bash
# Store a scoped architectural invariant via stdin piping ('-')
echo "All webhook handlers must validate HMAC-SHA256 signatures before JSON decoding." \
  | coppermind remember --category architecture --scope platform/payments/webhooks -

# Inspect scope hierarchy and inherited invariants
coppermind scope list --json
coppermind scope show platform/payments/webhooks

# Compile a deterministic brief with explicit scope mode and provenance
coppermind brief --scope platform/payments/webhooks --scope-mode exact --why --json

# Hybrid recall with score breakdown and provenance
coppermind recall --scope platform/payments/webhooks --scope-mode ancestors --why --json "webhook HMAC"
```

### C. Sync Markdown/Obsidian Notes (`watch`) & Ingest Tinmind Traces (`ingest-tinmind`)

```bash
# CI / non-TTY safe single-pass Markdown sync with directory-derived child scopes
coppermind --project personal watch --once --scope notes --scope-from-dirs --json ~/Notes

# Ingest a compressed Tinmind .jsonl.zst trace (64 MiB bounded cap, TAINT_EXTERNAL_USER)
coppermind ingest-tinmind --repo my-service --json /path/to/trace.jsonl.zst
```

### D. Explore & Curate Interactively (`tui` / `ui`)

```bash
# Launch zero-dependency terminal Memory Explorer (requires a TTY)
coppermind tui

# Launch strictly 127.0.0.1 token-gated Web Explorer (add --allow-curate for proposal/inbox actions)
coppermind ui --allow-curate
```

### E. Install Shell Completions

```bash
# zsh
coppermind completion zsh > "${fpath[1]}/_coppermind"

# bash
coppermind completion bash > /usr/local/etc/bash_completion.d/coppermind

# fish
coppermind completion fish > ~/.config/fish/completions/coppermind.fish
```

---

## 6. Verification & Output

- `coppermind status --json` and `coppermind doctor --json` report the **exact same `db_path`**, `wal_mode: true`, and `schema_version: 10`.
- Unconfigured local-mode integrations (LiteLLM, PATH-only Locksmith) report `[INFO]` instead of false-green `[PASS]` or cluster offline warnings.
- Every `<subcmd> --help` prints exclusively to **STDOUT** with empty STDERR and exits **`0`**.
- Unknown flags/commands emit a concise `<=2`-line STDERR hint (or 1-line `UB-CLI-v2` FixForwardError JSON on STDERR in non-TTY/`--json` mode) with empty STDOUT and exit **`2`**.

---

## 7. Security Invariants & Blast Radius

- **In-Process `pkg/memguard` Quarantine:** All `remember`, `watch`, `ingest-tinmind`, and `distill` inputs pass through NFKC normalization, zero-width stripping, prompt-injection detection, and fail-closed secret quarantine (`exit 10`).
- **Fail-Closed Snapshot Imports:** `coppermind import` rejects unsigned or tampered SQLite snapshots with **`exit 10`** and zero disk writes unless `--allow-unsigned` is explicitly supplied; destructive commands (`import`, `vacuum`, `project delete`, `capsule merge`) support `--dry-run` and require `--yes` in non-TTY environments.
- **Anti-DoS & Non-TTY Safety:** `ingest-tinmind` enforces a `64 MiB` `io.LimitReader` decompression ceiling on `.jsonl.zst` streams and tags extracted records `TAINT_EXTERNAL_USER`; `tui`, `ui`, and `watch` exit `2` in `<50ms` when stdin is non-TTY without `--once` / `--headless`.
- **Authenticated TCP Daemon:** `coppermind daemon --listen` auto-generates a 256-bit CSPRNG token on loopback (`127.0.0.1`/`::1`) and fails closed (`exit 10`) on non-loopback TCP binds unless `--tls-cert`, `--tls-key`, and (`--auth-token` or `--tls-client-ca`) are supplied.

---

## 8. Troubleshooting & Common Pitfalls

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `tui` / `ui` / `watch` exits `2` immediately | Running in a non-TTY script, CI job, or subagent shell | Use `watch --once`, `ui --headless`, or machine commands (`recall --json`, `brief --json`) |
| `import` exits `10` with `unsigned` error | Snapshot was exported without `--key` | Sign via `coppermind export --key ed25519.key` or pass `--allow-unsigned --yes` for local drafts |
| `doctor` reports `[WARN]` on permissions or WAL | Legacy DB file created with `0644` or `delete` mode | Run `coppermind doctor --fix` |
| `daemon status` reports stale socket cleaned | Previous daemon crashed without removing `.sock`/`.pid` | Safe automatic cleanup via non-blocking `flock`; restart with `coppermind daemon start` |
