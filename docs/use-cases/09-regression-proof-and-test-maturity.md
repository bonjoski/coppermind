# Recipe: Regression-Test Proof, Local Delta Coverage & Test-Maturity Scorecard

> **Use Case ID:** `COP-UC-09B`  
> **Target Audience:** Individual Developers, AI Agent Builders, Security & Quality Maintainers  
> **Platform Engine:** `coppermind_lens_prepare` / `submit` + `coppermind coverage` + `coppermind tests gaps` + `coppermind status --test-health`

---

## 1. Problem Statement

Fixing a security or reliability bug once during a pre-commit review does not prove the bug class cannot come back—nor does it tell you whether your test suite is measurably stronger after adopting Coppermind.

This workflow closes that loop locally (zero cloud SaaS, zero external coverage dashboards) across four deterministic stages:
1. **Diff-Paired Audit Context & `RecommendedTest` Blueprints:** `coppermind_lens_prepare` injects `<test_coverage_context>` showing which modified files lack paired tests, and findings include concrete `recommended_test` blueprints.
2. **Deterministic Round-2 Regression Proof Gate:** `coppermind_lens_submit` verifies that resolved `CRITICAL`/`HIGH` findings include a real added/modified test hunk (`regression_tests`) or an explicit `>=16`-character justification (`regression_waivers`).
3. **Local Delta Coverage & Risk-Weighted Gap Audits:** `coppermind coverage ingest` tracks overall delta since baseline and exact **diff-line coverage** from Go `coverprofile` or universal `LCOV`; `coppermind tests gaps` ranks recurring unproved severe patterns on low-coverage hotspots.
4. **Longitudinal Test-Maturity Scorecard:** `coppermind status --test-health --json` (and MCP `coppermind_status`) proves Conversion Rate, Pattern Recurrence Rate, Coverage Delta, Waiver Rate, and Adversarial Test Mix Trend.

---

## 2. Step 1: Capture Your Immutable Adoption Baseline

Run your existing test suite with local coverage output and ingest the first snapshot with `--baseline` (immutable per `(scope, repo_root_sha256)` unless explicitly reset with `--reset-baseline --confirm`):

### Go (`coverprofile`)

```bash
go test -race -coverprofile=cover.out ./...
coppermind coverage ingest --profile cover.out --baseline --json
```

### TypeScript / Python / Rust (`LCOV`)

```bash
# Examples producing coverage/lcov.info:
#   npx vitest run --coverage --coverage.reporter=lcov
#   pytest --cov=. --cov-report=lcov:lcov.info
#   cargo llvm-cov --lcov --output-path lcov.info
coppermind coverage ingest --profile lcov.info --format lcov --baseline --json
```

On subsequent commits, ingest normally without `--baseline` and pass `--base-ref` to measure exact **diff-line coverage** on modified executable lines:

```bash
go test -race -coverprofile=cover.out ./...
coppermind coverage ingest --profile cover.out --base-ref main --json
coppermind coverage diff --base-ref main --json
```

> **Note:** Doc-only or comment-only diffs report `"diff_line_pct": null` rather than a misleading `0%`. Symlinked profiles, `..` path traversals (`SF:../../etc/passwd`), and profiles exceeding `16 MiB` or `200,000` records are rejected fail-closed (`exit 10`).

---

## 3. Step 2: Verify Regression Tests on Round-2 Finding Closures

During a host-evaluated pre-commit lens audit (`coppermind_lens_prepare` → `coppermind_lens_submit`), Round-2 closures of `CRITICAL`/`HIGH` observations are checked deterministically against the working diff:

```json
{
  "name": "coppermind_lens_submit",
  "arguments": {
    "eval_token": "<round-2-token>",
    "findings_json": {
      "findings": [],
      "checked_surfaces": [
        "pkg/auth/verify.go",
        "pkg/auth/verify_test.go",
        "README.md"
      ]
    },
    "resolved_observation_ids": ["obs_auth_01", "obs_doc_02"],
    "regression_tests": {
      "obs_auth_01": "pkg/auth/verify_test.go:TestVerify_RejectsTamperedToken"
    },
    "regression_waivers": {
      "obs_doc_02": "Documentation-only fix in README.md with zero executable code change"
    }
  }
}
```

Verification rules:
- **Substantive body required:** Empty test stubs (`func TestFix(t *testing.T) {}`), comment-only additions, and `t.Skip(...)`-only bodies fail verification (`status: "invalid"`).
- **Advisory vs. Strict Mode:** Advisory mode (default) records `verified` / `waived` / `missing` / `invalid` outcomes into `finding_test_proofs` and reflects gaps on the scorecard. Opt-in `.coppermind.yaml` enforcement:
  ```yaml
  scope: myorg/myrepo
  require_test_proof: true
  ```
  fails closed (`UB-MCP-v1` `exit_code: 10`) if any Round-2 `CRITICAL`/`HIGH` closure lacks a verified test hunk or `>=16`-char waiver.
- **Waiver hygiene:** Waivers are never silently dropped; they are persisted durably and broken out separately via `waiver_rate_pct` so non-code waivers stay transparent.

---

## 4. Step 3: Surface Risk-Weighted Test Gaps

Audit recurring resolved `CRITICAL`/`HIGH` finding classes (and unproved `CRITICAL` findings) joined with paired-test resilience traits (`fuzz`, `negative_error_check`, `race_safe`, `table_driven`) and latest per-file coverage metrics:

```bash
coppermind tests gaps --json
```

When you touch a file that hosts a recurring severe finding class and either lacks a verified regression proof or sits below the repo's median coverage, `coppermind brief` automatically injects at most one compact hotspot warning inside Slot 4 (`## Guardrails`) within its `<=800`-token / `<8ms` budget.

---

## 5. Step 4: Inspect the Longitudinal Test-Maturity Scorecard

Query your per-repo scorecard read-only (`?mode=ro`) via CLI or MCP:

```bash
coppermind status --test-health --json
```

Or via `coppermind_status` MCP:

```json
{
  "name": "coppermind_status",
  "arguments": {
    "scope": "myorg/myrepo"
  }
}
```

### Scorecard Metrics & Targets

| Metric | Definition | Target / Behavior |
| :--- | :--- | :--- |
| **Finding-to-Test Conversion Rate** | `verified_test_proofs / (resolved_crit_high - waivers)` | `>= 90%` (`unavailable` if denominator is `0`) |
| **Waiver Rate** | `waived_proofs / resolved_crit_high` | Auditable transparency on non-code waivers |
| **Pattern Recurrence Rate** | `%` of `(scope, pattern_key)` clusters recurring in `>1` commit/diff | Trends toward `0%` |
| **Overall Coverage Delta Since Adoption** | `latest.total_line_pct - baseline.total_line_pct` (pp) | Strictly `unavailable` until `--baseline` is ingested |
| **Diff-Line Coverage Trend** | Rolling median `diff_line_pct` across up to 10 recent diff snapshots | `>= 85%` on modified executable lines |
| **Adversarial Test Mix Trend** | Count & delta since baseline of `Fuzz*`, negative-assertion, and race-tested files | Tracks upward shift in defensive test depth |

> **Zero-Baseline & Cross-Scope Guarantees:** Repos without an explicit `--baseline` snapshot report `overall_coverage_delta_status: "unavailable"` (never a fabricated `0%`). All scorecard queries isolate strictly on `(scope, scope_mode)` and never leak sibling repositories or bind CWD files onto foreign `--scope` queries.
