package lenses

import (
	"path/filepath"
	"strings"
)

const (
	// RiskProfileExpress marks low-blast-radius doc/test/tiny diffs with zero security sinks.
	RiskProfileExpress = "express"
	// RiskProfileStandard marks normal feature/CLI diffs touching zero security boundaries.
	RiskProfileStandard = "standard"
	// RiskProfileAdversarial marks security-boundary, truncated, or sink-matching diffs.
	RiskProfileAdversarial = "adversarial"

	// RecommendedModelDirect advises direct batched evaluation without spawning a subagent.
	RecommendedModelDirect = "direct"
	// RecommendedModelFlash advises a fast read-only non-author subagent (e.g. flash).
	RecommendedModelFlash = "flash"
	// RecommendedModelInherit advises a full-capability read-only non-author subagent.
	RecommendedModelInherit = "inherit"

	// ExpressMaxAddedLines caps added lines eligible for the Express risk profile on non-doc files.
	ExpressMaxAddedLines = 40
)

// DiffRiskAssessment carries advisory, fail-closed Gate 2 risk routing metadata.
// It never weakens PoC gates, XML fencing, or submit validation invariants.
type DiffRiskAssessment struct {
	Profile          string   `json:"risk_profile"`
	RecommendedModel string   `json:"recommended_model"`
	Reasons          []string `json:"risk_reasons,omitempty"`
}

var securityBoundarySubstrings = []string{
	"dockerfile",
	"hook",
	"sandbox",
	"seatbelt",
	"landlock",
	"seccomp",
	"auth",
	"crypto",
	"vault",
	"keychain",
	"enclave",
	"parser",
	"lexer",
	"scanner",
	"sanitizer",
	"policy",
}

func isBuildOrSupplyChainFile(lowerSlashPath string) (bool, string) {
	if strings.HasPrefix(lowerSlashPath, ".github/workflows/") || strings.Contains(lowerSlashPath, "/.github/workflows/") {
		return true, "ci_workflow_path"
	}
	if strings.HasPrefix(lowerSlashPath, ".github/actions/") || strings.Contains(lowerSlashPath, "/.github/actions/") {
		return true, "ci_action_path"
	}
	if lowerSlashPath == ".github/dependabot.yml" || lowerSlashPath == ".github/dependabot.yaml" ||
		strings.HasSuffix(lowerSlashPath, "/.github/dependabot.yml") || strings.HasSuffix(lowerSlashPath, "/.github/dependabot.yaml") {
		return true, "ci_dependabot_config"
	}
	base := filepath.Base(lowerSlashPath)
	switch base {
	case "makefile", "gnumakefile", "go.mod", "go.sum", "dockerfile", "containerfile",
		"cmakelists.txt", "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
		"cargo.toml", "cargo.lock", "pyproject.toml", "poetry.lock", "uv.lock",
		"pipfile", "pipfile.lock", "gemfile", "gemfile.lock", "pom.xml",
		"build.gradle", "build.gradle.kts":
		return true, "build_or_supply_chain_file"
	}
	if strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") {
		return true, "dockerfile_path"
	}
	if (strings.HasPrefix(base, "requirements") || strings.HasPrefix(base, "constraints")) && strings.HasSuffix(base, ".txt") {
		return true, "build_or_supply_chain_file"
	}
	return false, ""
}

func isPureDocFile(normSlashPath string) bool {
	lower := strings.ToLower(strings.TrimSpace(normSlashPath))
	if lower == "" {
		return false
	}
	if ok, _ := isBuildOrSupplyChainFile(lower); ok {
		return false
	}
	base := filepath.Base(lower)
	ext := filepath.Ext(base)
	if ext == ".md" || ext == ".rst" || ext == ".txt" {
		return true
	}
	if ext == "" {
		switch base {
		case "license", "changelog", "readme", "notice", "copying", "authors":
			return true
		}
	}
	return false
}

func isTestFile(normSlashPath string) bool {
	lowerBase := strings.ToLower(filepath.Base(normSlashPath))
	return strings.HasSuffix(lowerBase, "_test.go") ||
		strings.HasSuffix(lowerBase, "_test.py") ||
		strings.HasPrefix(lowerBase, "test_") && strings.HasSuffix(lowerBase, ".py") ||
		strings.HasSuffix(lowerBase, ".test.ts") ||
		strings.HasSuffix(lowerBase, ".test.js") ||
		strings.HasSuffix(lowerBase, ".spec.ts") ||
		strings.HasSuffix(lowerBase, ".spec.js")
}

func isSecurityBoundaryPath(normSlashPath string) (bool, string) {
	lower := strings.ToLower(strings.TrimSpace(normSlashPath))
	if lower == "" {
		return true, "empty_path_fail_closed"
	}
	if ok, reason := isBuildOrSupplyChainFile(lower); ok {
		return true, reason
	}
	base := filepath.Base(lower)
	ext := filepath.Ext(base)
	switch ext {
	case ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".sb", ".sbpl":
		return true, "shell_or_sandbox_script"
	}
	// Pure prose docs (e.g. docs/plans/*sandbox*.md) do not execute code, so only apply
	// keyword-based security-boundary path matching to non-doc files.
	if isPureDocFile(lower) {
		return false, ""
	}
	for _, needle := range securityBoundarySubstrings {
		if strings.Contains(lower, needle) {
			return true, "security_boundary_path:" + needle
		}
	}
	return false, ""
}

func countChangedDiffLines(diffContent string) int {
	changed := 0
	for _, line := range strings.Split(diffContent, "\n") {
		if (strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++")) ||
			(strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---")) {
			changed++
		}
	}
	return changed
}

// ClassifyDiffRisk deterministically classifies a git diff into express, standard, or adversarial
// profiles using fail-closed path, truncation, and security-sink checks.
func ClassifyDiffRisk(changedFiles []string, diffContent string, truncatedCount int, cfg *LensesConfig) DiffRiskAssessment {
	if len(changedFiles) == 0 {
		return DiffRiskAssessment{
			Profile:          RiskProfileAdversarial,
			RecommendedModel: RecommendedModelInherit,
			Reasons:          []string{"empty_changed_files_fail_closed"},
		}
	}

	var advReasons []string
	seenReason := make(map[string]bool)
	addReason := func(r string) {
		if r != "" && !seenReason[r] {
			seenReason[r] = true
			advReasons = append(advReasons, r)
		}
	}

	if truncatedCount > 0 {
		addReason("diff_truncated_over_24kib")
	}

	allPureDocs := true
	allDocsOrTests := true
	for _, raw := range changedFiles {
		norm := filepath.ToSlash(strings.TrimSpace(raw))
		if norm == "" {
			addReason("empty_path_fail_closed")
			allPureDocs = false
			allDocsOrTests = false
			continue
		}
		if boundary, reason := isSecurityBoundaryPath(norm); boundary {
			addReason(reason)
		}
		isDoc := isPureDocFile(norm)
		isTest := isTestFile(norm)
		if !isDoc {
			allPureDocs = false
		}
		if !isDoc && !isTest {
			allDocsOrTests = false
		}
	}

	// Only evaluate executable security sinks when at least one non-doc file is present
	// (preventing prose RFCs mentioning "exec.Command" or "syscall" from falsely escalating).
	if !allPureDocs && strings.TrimSpace(diffContent) != "" {
		effectiveCfg := cfg
		if effectiveCfg == nil {
			effectiveCfg = DefaultConfig()
		}
		for _, lensName := range []string{"security-architect", "red-team"} {
			if lc, ok := effectiveCfg.GetLens(lensName); ok && lc != nil {
				matched, mErr := lc.matchesPrefilterSafe(diffContent)
				if mErr != nil || matched {
					addReason("security_sink_match:" + lensName)
				}
			}
		}
	}

	if len(advReasons) > 0 {
		return DiffRiskAssessment{
			Profile:          RiskProfileAdversarial,
			RecommendedModel: RecommendedModelInherit,
			Reasons:          advReasons,
		}
	}

	if allPureDocs {
		return DiffRiskAssessment{
			Profile:          RiskProfileExpress,
			RecommendedModel: RecommendedModelDirect,
			Reasons:          []string{"docs_only_diff"},
		}
	}
	if allDocsOrTests {
		return DiffRiskAssessment{
			Profile:          RiskProfileExpress,
			RecommendedModel: RecommendedModelDirect,
			Reasons:          []string{"tests_only_no_security_sinks"},
		}
	}
	if countChangedDiffLines(diffContent) <= ExpressMaxAddedLines {
		return DiffRiskAssessment{
			Profile:          RiskProfileExpress,
			RecommendedModel: RecommendedModelDirect,
			Reasons:          []string{"small_diff_no_security_sinks"},
		}
	}

	return DiffRiskAssessment{
		Profile:          RiskProfileStandard,
		RecommendedModel: RecommendedModelFlash,
		Reasons:          []string{"standard_code_diff_no_security_boundaries"},
	}
}

func hasHighVerifyFixes(items []VerifyFixItem) bool {
	for _, it := range items {
		sev := strings.ToLower(strings.TrimSpace(it.Severity))
		if sev == "high" || sev == "critical" {
			return true
		}
	}
	return false
}
