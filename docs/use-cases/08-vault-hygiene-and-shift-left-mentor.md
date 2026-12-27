# Recipe: Vault Hygiene & Shift-Left Mentor Guardrails

> **Use Case ID:** `COP-UC-08C`  
> **Target Audience:** Individual Developers, Security Engineers, Platform Maintainers  
> **Platform Engine:** `coppermind maintain` + `coppermind mentor distill` / `coppermind_mentor_distill` + `coppermind brief` Slot 4 (`## Guardrails`)

---

## 1. Problem Statement

As a local Coppermind vault grows across hundreds of commits and pre-commit audits, two operational problems emerge:
1. **Episodic & Inbox Drift:** Legacy unscoped memories (`scope=''`), stale pending lens inbox tickets, untouched aged `git_commit` nodes, and falsely quarantined signed commits accumulate over time.
2. **Reactive Security Loops:** Severe defects caught and resolved during pre-commit reviews stay buried in historical observations instead of coaching agents *before* they write the next similar handler, parser, or SQL query.

This workflow keeps local vaults crisp without breaking Merkle v3 tamper evidence and distills recurring resolved `CRITICAL`/`HIGH` findings into compact, passive `TIER_2_MENTOR_CAPSULE` guardrails surfaced in `<8ms` at session start.

---

## 2. Step 1: Safe-by-Default Vault Maintenance (`coppermind maintain`)

`coppermind maintain` runs in **`--dry-run` mode by default** unless `--yes` is explicitly passed. In non-TTY sessions, omitting both `--dry-run` and `--yes` exits with code `2`.

```bash
# 1. Preview all four hygiene tasks without modifying SQLite
coppermind maintain --dry-run --all --json

# 2. Apply approved maintenance atomically (acquires .maintain.lock, preserves TIER_0/1/2 & Merkle v3)
coppermind maintain --yes \
  --backfill-scopes \
  --prune-inbox --inbox-older-than 14d \
  --consolidate-commits --commit-ttl 30d \
  --unquarantine-signed

# 3. Verify vault integrity and Pillar 12 (Merkle Chain Integrity)
coppermind doctor --strict
```

Safety guarantees:
- **Never mutates `TIER_0_SOVEREIGN`, `TIER_1_ARCHITECTURE`, or `TIER_2_MENTOR_CAPSULE` rows.**
- **Never overwrites a non-empty `scope`.** Ambiguous records stay untouched and are reported under `ambiguous_scopes`.
- **Single-writer lock guard (`.maintain.lock`).** Duplicate concurrent runs fail fast rather than contending on SQLite WAL.
- **Cryptographic re-check on `--unquarantine-signed`.** Only commits verified via `VerifyCommitSignatureSafe` with clean provenance and zero OWASP LLM01 injection markers return to `ACTIVE`.

---

## 3. Step 2: Distill Recurring Severe Findings (`coppermind mentor distill`)

`coppermind mentor distill` (and MCP tool `coppermind_mentor_distill`) scans resolved `CRITICAL`/`HIGH` observations (`category='observation'`, `status='resolved'`, `severity IN ('critical','high')`), groups distinct occurrences by `(scope_or_org, normalized_pattern_key)`, and emits draft `TIER_2_MENTOR_CAPSULE` cards strictly for clusters with **`>=2` distinct resolved occurrences**.

### CLI Usage

```bash
# Preview distilled guardrail cards without persisting
coppermind mentor distill --dry-run --json

# Persist draft cards into isolated capsule local-distilled-v1
coppermind mentor distill --min-occurrences 2 --max-cards 50 --json

# Filter strictly to one hierarchical scope
coppermind mentor distill --scope myorg/myrepo --scope-mode ancestors --json
```

### MCP Usage

```json
{
  "name": "coppermind_mentor_distill",
  "arguments": {
    "scope": "myorg/myrepo",
    "scope_mode": "ancestors",
    "min_occurrences": 2,
    "max_cards": 50,
    "dry_run": false
  }
}
```

### Security & Hygiene Invariants

- **Strict `>=2` Occurrence Floor:** Passing `min_occurrences < 2` fails closed (exit `2` on CLI, `UB-MCP-v1` `exit_code: 10` on MCP) so one-off observations never become guardrail cards.
- **Prompt-Injection & Secret Quarantine:** Every candidate observation passes NFKC/homoglyph folding, invisible/bidi rune rejection, cognitive firewall checks, and `security.SanitizeMemory` before classification. Poisoned observations are dropped and counted under `skipped_injection_count` / `skipped_secret_count`.
- **Canonical Template Output (`<=120` tokens/card):** Distillation is fully deterministic (zero LLM calls) and constructs card text strictly from safe, canonical pattern templates rather than copying untrusted observation prose verbatim; every emitted card passes `capsule.VerifyMentorManifest` before atomic persistence.
- **Epistemic Lock & Capsule Isolation:** Distilled cards are hard-locked to `authority_tier: "TIER_2_MENTOR_CAPSULE"`, `provenance: "TAINT_UNVERIFIED_DRAFT"`, tagged `derived=true` and `local-distilled-v1` (with capsule names restricted to `local-distilled-<slug>`), and **can never override `TIER_0_SOVEREIGN` or `TIER_1_ARCHITECTURE` invariants** or overwrite signed curated capsules.

---

## 4. Step 3: Interpret `coppermind brief` Slot 4 (`## Guardrails`)

At session start, `coppermind brief` compiles up to 4 slots within the hard `<=800`-token / `<8ms` SLA. Slot 4 (`## Guardrails`) displays any active scratchpad handoff plus at most **`2` matched guardrail cards** (`<=120` tokens each), matched against touched file paths, file extensions (e.g. `.go`, `.py`, `.ts`, `.rs`, `.sql`), and optional `--sdks` / `detected_sdks` hints:

```bash
coppermind brief --scope myorg/myrepo --sdks go,mcp --why
```

Example Slot 4 output:

```markdown
## Guardrails
- [GUARDRAIL|TIER_2_MENTOR_CAPSULE|local-distilled-v1] Confine file reads and writes inside root: Validate relative paths and open files via os.OpenRoot with no-symlink guards.
- [MENTOR] Parameterized Queries: Bind untrusted values as query parameters instead of concatenating SQL.
```

How to read the tags:
- **`[GUARDRAIL|TIER_2_MENTOR_CAPSULE|local-distilled-v1]`:** Locally distilled from `>=2` resolved `CRITICAL`/`HIGH` observations in your vault matching your current scope (or org ancestor). Treat as advisory guardrails subordinate to `## Invariants` (`TIER_0`/`TIER_1`).
- **`[MENTOR]`:** Curated built-in or signed imported Mentor Capsule card.
- **Scope Isolation:** Distilled cards scoped to `myorg/repo-a` never appear in `myorg/repo-b`'s `coppermind brief` (nor in unscoped `ModeAncestors` workspaces). Cross-repo clusters shared under the same org promote cleanly to org-level `myorg` scope with generic pattern guidance only.

---

## 5. Recommended Milestone Cadence

1. **At RFC ideation:** Call `coppermind_lens_prepare` with `preset: "ideation"` (`["devils-advocate", "synthesizer"]`) to stress-test assumptions before writing code (see [COP-UC-03C](03c-zero-api-key-host-evaluated-lenses.md)).
2. **At session start:** Run `coppermind brief --scope <org>/<repo>` to load `TIER_0`/`TIER_1` invariants, strictly scoped alerts/inbox, recent decisions, and matched Slot 4 `## Guardrails`.
3. **After major milestones:** Run `coppermind maintain --dry-run` → review → `--yes`, then `coppermind mentor distill` so newly resolved severe defect clusters become shift-left guardrails for future sessions.
