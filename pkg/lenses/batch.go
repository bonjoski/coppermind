package lenses

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
)

const (
	// MaxBatchLenses caps how many lenses may be evaluated in a single batched bundle.
	MaxBatchLenses = 6
	// MaxAuditedFilesInClaims bounds the AuditedFiles slice stored inside HMAC EvalTokenClaims.
	MaxAuditedFilesInClaims = 64
	// MaxVerifyFixIDsInClaims bounds the VerifyFixIDs slice stored inside HMAC EvalTokenClaims.
	MaxVerifyFixIDsInClaims = 12
	// MinCheckedSurfaceLen enforces a minimum character length for a valid checked_surfaces entry.
	MinCheckedSurfaceLen = 8
	// MinCheckedSurfaceAlnum enforces at least 4 alphanumeric runes per checked_surfaces entry.
	MinCheckedSurfaceAlnum = 4

	// HostBatchFindingsOutputSchema documents the strict JSON schema expected for batched submits.
	HostBatchFindingsOutputSchema = `{"findings":[{"lens":"<one of requested lenses>","severity":"info|low|medium|high|critical","category":"differential_auth|unintended_side_effect|sink_injection|boundary_leak|layer_inversion|circular_dependency|adr_violation|concurrency_race|cross_os_bug|hygiene|synthesis|exploit|counterargument","entry_point":"string","sibling_inconsistency":"string","summary":"string","evidence":"string","poc":"executable reproduction command, test invocation, or file:line trigger trace","recommended_test":{"target_file":"string","test_name":"string","kind":"unit|table_negative|fuzz|race|integration","adversarial_input":"string","negative_assertion":"string"}}],"checked_surfaces":["file:function or security/concurrency invariant verified (at least 1 concrete >=8-char entry per lens)"]}`
)

// ErrInvalidBatchArgs indicates invalid or conflicting batched lens parameters.
var ErrInvalidBatchArgs = errors.New("invalid batch lens arguments")

// ActiveLenses returns the ordered slice of lenses covered by the token claims.
func (c *EvalTokenClaims) ActiveLenses() []string {
	if c == nil {
		return nil
	}
	if len(c.Lenses) > 0 {
		out := make([]string, len(c.Lenses))
		copy(out, c.Lenses)
		return out
	}
	if strings.TrimSpace(c.LensName) != "" {
		return []string{strings.TrimSpace(c.LensName)}
	}
	return nil
}

// IsBatch reports whether the token covers multiple lenses in one batched audit.
func (c *EvalTokenClaims) IsBatch() bool {
	return c != nil && len(c.Lenses) > 0
}

// BatchLensLabel formats a deterministic identifier for receipts and result summaries.
func BatchLensLabel(lenses []string) string {
	if len(lenses) == 0 {
		return ""
	}
	if len(lenses) == 1 {
		return lenses[0]
	}
	cp := make([]string, len(lenses))
	copy(cp, lenses)
	sort.Strings(cp)
	return "batch:" + strings.Join(cp, ",")
}

// ComputeRepoRootSHA256 computes a canonical SHA-256 digest of a resolved repository root path
// to isolate parallel worktrees sharing the same hierarchical repo scope.
func ComputeRepoRootSHA256(repoRoot string) string {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		return ""
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		abs = filepath.Clean(trimmed)
	}
	resolved := abs
	if eval, err := filepath.EvalSymlinks(abs); err == nil && strings.TrimSpace(eval) != "" {
		resolved = eval
	}
	canonical := filepath.ToSlash(filepath.Clean(resolved))
	if len(canonical) >= 2 && canonical[1] == ':' && canonical[0] >= 'a' && canonical[0] <= 'z' {
		canonical = strings.ToUpper(canonical[:1]) + canonical[1:]
	}
	sum := sha512.Sum512([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// PrepareBatchWithManager prepares a single consolidated multi-lens bundle sharing one diff read,
// one merged scoped recall, one sibling lookup (when security/red-team is requested), and one HMAC token.
func (e *DefaultHostEvaluator) PrepareBatchWithManager(ctx context.Context, mgr *brain.Manager, projectName string, lensConfigs []*LensConfig, candidate *brain.MemoryNode, force bool) (*PreparedLensBundle, error) {
	return e.PrepareBatchWithOptions(ctx, mgr, projectName, lensConfigs, candidate, force, nil)
}

// PrepareBatchWithOptions prepares a batched multi-lens bundle with optional Round 2+ delta lineage and <verify_fixes>.
func (e *DefaultHostEvaluator) PrepareBatchWithOptions(ctx context.Context, mgr *brain.Manager, projectName string, lensConfigs []*LensConfig, candidate *brain.MemoryNode, force bool, delta *DeltaContext) (*PreparedLensBundle, error) {
	if candidate == nil {
		return nil, fmt.Errorf("candidate artifact is required")
	}
	if len(lensConfigs) < 2 || len(lensConfigs) > MaxBatchLenses {
		return nil, fmt.Errorf("%w: batch requires between 2 and %d lenses, got %d", ErrInvalidBatchArgs, MaxBatchLenses, len(lensConfigs))
	}

	sortedConfigs := make([]*LensConfig, 0, len(lensConfigs))
	seenLens := make(map[string]bool, len(lensConfigs))
	for _, lc := range lensConfigs {
		if lc == nil || strings.TrimSpace(lc.Name) == "" {
			return nil, fmt.Errorf("%w: nil or unnamed lens in batch", ErrUnknownLens)
		}
		norm := strings.ToLower(strings.TrimSpace(lc.Name))
		if seenLens[norm] {
			return nil, fmt.Errorf("%w: duplicate lens %q in batch", ErrInvalidBatchArgs, norm)
		}
		seenLens[norm] = true
		sortedConfigs = append(sortedConfigs, lc)
	}
	sort.Slice(sortedConfigs, func(i, j int) bool {
		return strings.ToLower(strings.TrimSpace(sortedConfigs[i].Name)) < strings.ToLower(strings.TrimSpace(sortedConfigs[j].Name))
	})

	lensNames := make([]string, len(sortedConfigs))
	usesSiblings := false
	var unionCategories []string
	seenCat := make(map[string]bool)
	anyPrefilterMatch := force || (delta != nil && len(delta.VerifyFixes) > 0)
	for i, lc := range sortedConfigs {
		norm := strings.ToLower(strings.TrimSpace(lc.Name))
		lensNames[i] = norm
		if lensUsesSiblingEndpoints(norm) {
			usesSiblings = true
		}
		matched, mErr := lc.matchesPrefilterSafe(candidate.Content)
		if mErr != nil {
			return nil, mErr
		}
		if !anyPrefilterMatch && matched {
			anyPrefilterMatch = true
		}
		for _, cat := range lc.RecallCategories {
			cNorm := strings.ToLower(strings.TrimSpace(cat))
			if cNorm != "" && !seenCat[cNorm] {
				seenCat[cNorm] = true
				unionCategories = append(unionCategories, cNorm)
			}
		}
	}

	if strings.TrimSpace(projectName) == "" {
		projectName = e.project
	}
	if strings.TrimSpace(projectName) == "" {
		projectName = "default"
	}

	// Anti-recursion invariant: never evaluate derived records.
	if candidate.Derived {
		return &PreparedLensBundle{
			Skipped:    true,
			SkipReason: SkipReasonDerivedCandidate,
			LensName:   BatchLensLabel(lensNames),
			Lenses:     lensNames,
		}, nil
	}

	if !anyPrefilterMatch {
		return &PreparedLensBundle{
			Skipped:    true,
			SkipReason: SkipReasonPrefilterNoSinks,
			LensName:   BatchLensLabel(lensNames),
			Lenses:     lensNames,
		}, nil
	}

	// 1. Redact candidate secrets once.
	sanitizedContent := redactCandidateSecrets(candidate.Content)
	sanitizedCandidate := cloneMemoryNodeWithContent(candidate, sanitizedContent)

	// 2. Merged scoped recall once + sibling retrieval once (only when security/red-team present).
	var contextMemories []*brain.MemoryNode
	var siblings []*brain.MemoryNode
	if mgr != nil {
		contextMemories = recallContextForCategories(ctx, mgr, unionCategories, sanitizedCandidate, MaxBatchContextMemories)
		if usesSiblings {
			siblings = recallSiblingsForCandidate(ctx, mgr, sanitizedCandidate)
		}
	}
	if len(siblings) == 0 && usesSiblings && sanitizedCandidate.Metadata != nil {
		if rp := strings.TrimSpace(sanitizedCandidate.Metadata["repo_path"]); rp != "" {
			if cfList := extractCandidateFileList(sanitizedCandidate.Metadata, "changed_files_json", "changed_files"); len(cfList) > 0 {
				siblings = ReadLocalSiblingFiles(rp, cfList)
			}
		}
	}

	// 3. Build consolidated OWASP LLM01 XML-fenced batch prompts (including optional <verify_fixes> and Round 3+ <circuit_breaker>).
	var verifyFixes []VerifyFixItem
	roundNum := 1
	if delta != nil {
		verifyFixes = delta.VerifyFixes
		if delta.RoundNumber != 0 {
			if delta.RoundNumber < 1 || delta.RoundNumber > MaxAuditRoundNumber {
				return nil, ErrEvalTokenInvalid
			}
			roundNum = delta.RoundNumber
		}
	}
	testCovCtx := ""
	if sanitizedCandidate.Metadata != nil && strings.TrimSpace(sanitizedCandidate.Metadata["input_kind"]) == "git_diff" {
		rp := strings.TrimSpace(sanitizedCandidate.Metadata["repo_path"])
		cfList := extractCandidateFileList(sanitizedCandidate.Metadata, "changed_files_json", "changed_files")
		testCovCtx = BuildTestCoverageContext(rp, cfList, sanitizedCandidate.Content)
	}
	sysPrompt, userPrompt := BuildBatchEvaluationPromptWithContext(sortedConfigs, sanitizedCandidate, contextMemories, siblings, verifyFixes, roundNum, testCovCtx)

	// 4. Compute SHA-512 digest and mint batch HMAC eval_token (strict XOR: LensName="", Lenses=[...]).
	digest := sha512.Sum512([]byte(sanitizedCandidate.Content))
	targetSHA := hex.EncodeToString(digest[:])

	now := e.now()
	expiresAt := now.Add(e.ttl)
	tokenID, err := generateEvalTokenID()
	if err != nil {
		return nil, err
	}

	inputKind := classifyCandidateInputKind(sanitizedCandidate)
	changedFiles, truncatedFiles, diffMode, isPartial, repoRootSHA := extractCandidateDiffClaims(sanitizedCandidate)
	auditedFiles := computeAuditedFiles(changedFiles, truncatedFiles)
	var baseDiffSHA string
	var verifyFixIDs []string
	var deltaMode bool
	var deltaFiles []string
	var deltaWarnings []string
	if delta != nil {
		baseDiffSHA = strings.TrimSpace(delta.BaseDiffSHA256)
		verifyFixIDs = extractVerifyFixIDs(delta.VerifyFixes)
		deltaMode = delta.DeltaMode
		deltaFiles = delta.DeltaFiles
		deltaWarnings = delta.Warnings
		if deltaMode {
			isPartial = true
		}
	}

	requireTestProof := sanitizedCandidate.Metadata != nil && strings.EqualFold(strings.TrimSpace(sanitizedCandidate.Metadata["require_test_proof"]), "true")
	claims := EvalTokenClaims{
		TokenID:          tokenID,
		Project:          projectName,
		Scope:            strings.TrimSpace(candidate.Scope),
		RepoRootSHA256:   repoRootSHA,
		SessionID:        strings.TrimSpace(candidate.SessionID),
		Lenses:           lensNames,
		TargetID:         strings.TrimSpace(candidate.ID),
		TargetSHA256:     targetSHA,
		BaseDiffSHA256:   baseDiffSHA,
		InputKind:        inputKind,
		DiffMode:         diffMode,
		DiffBytes:        len(sanitizedCandidate.Content),
		IsPartialDiff:    isPartial,
		TruncatedCount:   len(truncatedFiles),
		AuditedFiles:     auditedFiles,
		VerifyFixIDs:     verifyFixIDs,
		RequireTestProof: requireTestProof,
		RoundNumber:      roundNum,
		IssuedAt:         now,
		ExpiresAt:        expiresAt,
	}
	token, err := e.signToken(claims)
	if err != nil {
		return nil, err
	}

	if inputKind == "git_diff" {
		e.RecordTestDiff(tokenID, ExtractTestFileDiff(sanitizedCandidate.Content, MaxCachedTestDiffBytes), now)
	}

	if sanitizedCandidate.Metadata != nil && diffMode == "working" {
		snapFiles := changedFiles
		if delta != nil && len(delta.FullChangedFiles) > 0 {
			snapFiles = delta.FullChangedFiles
		}
		e.RecordWorkingSnapshot(&claims, sanitizedCandidate.Metadata["repo_path"], snapFiles, truncatedFiles)
	}

	var warnings []string
	warnings = append(warnings, deltaWarnings...)
	if inputKind == "inline_prose" {
		warnings = append(warnings, "inline_prose_not_real_diff: pass repo_path and diff_mode='working' to bind audit to the actual git diff")
	}
	if len(truncatedFiles) > 0 {
		warnings = append(warnings, fmt.Sprintf("diff_truncated: %d additional changed file(s) omitted for budget; inspect truncated_files on disk", len(truncatedFiles)))
	}
	circuitBreakerTriggered := roundNum >= CircuitBreakerRoundThreshold
	if circuitBreakerTriggered {
		warnings = append(warnings, "circuit_breaker_round_3: halt automated point-patching and escalate a 2-option architectural decision to the user")
	}

	var riskProfile, recModel string
	var riskReasons []string
	if inputKind == "git_diff" {
		riskFiles := changedFiles
		if delta != nil && len(delta.FullChangedFiles) > 0 {
			riskFiles = delta.FullChangedFiles
		}
		risk := ClassifyDiffRisk(riskFiles, sanitizedCandidate.Content, len(truncatedFiles), e.config)
		if hasHighVerifyFixes(verifyFixes) && risk.Profile != RiskProfileAdversarial {
			risk.Profile = RiskProfileAdversarial
			risk.RecommendedModel = RecommendedModelInherit
			risk.Reasons = append(risk.Reasons, "verifying_prior_high_findings")
		}
		riskProfile = risk.Profile
		recModel = risk.RecommendedModel
		riskReasons = risk.Reasons
	}

	return &PreparedLensBundle{
		EvalToken:               token,
		Skipped:                 false,
		LensName:                BatchLensLabel(lensNames),
		Lenses:                  lensNames,
		InputKind:               inputKind,
		RoundNumber:             roundNum,
		CircuitBreakerTriggered: circuitBreakerTriggered,
		RiskProfile:             riskProfile,
		RecommendedModel:        recModel,
		RiskReasons:             riskReasons,
		DeltaMode:               deltaMode,
		DeltaFiles:              deltaFiles,
		DiffSHA256:              targetSHA,
		DiffBytes:               len(sanitizedCandidate.Content),
		ChangedFiles:            changedFiles,
		TruncatedFiles:          truncatedFiles,
		Warnings:                warnings,
		ExpiresAt:               expiresAt,
		SubmitTool:              HostEvalSubmitTool,
		OutputSchema:            HostBatchFindingsOutputSchema,
		SystemPrompt:            sysPrompt,
		UserPrompt:              userPrompt,
	}, nil
}

// ParseAndSanitizeBatchHostFindings parses host-evaluated batch JSON findings, enforces fail-closed
// primary-lens membership against allowedLenses, runs secret quarantine, and enforces EnforcePoCGate.
func ParseAndSanitizeBatchHostFindings(allowedLenses []string, rawContent string) (*ModelResponse, error) {
	if strings.TrimSpace(rawContent) == "" || extractJSON(rawContent) == "" {
		return nil, fmt.Errorf("%w: expected JSON object {\"findings\": [...]}", ErrInvalidFindingsJSON)
	}

	modelResp, err := parseAndSanitizeResponse(rawContent)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFindingsJSON, err)
	}

	allowed := make(map[string]bool, len(allowedLenses))
	for _, l := range allowedLenses {
		norm := strings.ToLower(strings.TrimSpace(l))
		if norm != "" {
			allowed[norm] = true
		}
	}

	for i := range modelResp.Findings {
		f := &modelResp.Findings[i]
		if f.Lens == "" || !allowed[f.Lens] {
			return nil, fmt.Errorf("%w: finding[%d] lens %q is not in allowed batch lenses %v", ErrInvalidFindingsJSON, i, f.Lens, allowedLenses)
		}
		if f.Lens == "security-architect" || f.Lens == "red-team" || f.Category == "exploit" {
			EnforcePoCGate(f)
		}
	}

	return modelResp, nil
}

// sanitizeAuxiliaryField runs secret quarantine on an auxiliary lens field and returns
// a truthful typed redaction label when SanitizeMemory rejects the value.
func sanitizeAuxiliaryField(raw string) string {
	if raw == "" {
		return ""
	}
	secRes, err := security.SanitizeMemory(raw)
	if err != nil {
		return security.RedactionLabel(err)
	}
	return secRes.SanitizedText
}

func clampRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func sanitizeFindingAuxiliaryFields(f *Finding) {
	f.EntryPoint = sanitizeAuxiliaryField(f.EntryPoint)
	f.SiblingInconsistency = sanitizeAuxiliaryField(f.SiblingInconsistency)
	if f.RecommendedTest != nil {
		rt := f.RecommendedTest
		rt.TargetFile = canonicalizeTestProofPath(sanitizeAuxiliaryField(clampRunes(strings.TrimSpace(sanitizeRunes(rt.TargetFile)), MaxVerifyFixChars)))
		rt.TestName = sanitizeAuxiliaryField(clampRunes(strings.TrimSpace(sanitizeRunes(rt.TestName)), MaxTestFuncNameLen))
		rt.AdversarialInput = sanitizeAuxiliaryField(clampRunes(strings.TrimSpace(sanitizeRunes(rt.AdversarialInput)), MaxVerifyFixChars))
		rt.NegativeAssertion = sanitizeAuxiliaryField(clampRunes(strings.TrimSpace(sanitizeRunes(rt.NegativeAssertion)), MaxVerifyFixChars))
		switch strings.ToLower(strings.TrimSpace(sanitizeRunes(rt.Kind))) {
		case "unit", "table_negative", "fuzz", "race", "integration":
			rt.Kind = strings.ToLower(strings.TrimSpace(sanitizeRunes(rt.Kind)))
		default:
			rt.Kind = "unit"
		}
		if rt.TargetFile == "" && rt.TestName == "" && rt.AdversarialInput == "" && rt.NegativeAssertion == "" {
			f.RecommendedTest = nil
		}
	}
}

// countValidCheckedSurfaces normalizes, deduplicates, and counts substantive checked_surfaces entries.
// Rejects empty strings, duplicates, strings shorter than MinCheckedSurfaceLen (8 runes), and
// punctuation-only placeholders with fewer than MinCheckedSurfaceAlnum (4) alphanumeric runes.
func countValidCheckedSurfaces(surfaces []string) int {
	if len(surfaces) == 0 {
		return 0
	}
	seen := make(map[string]bool, len(surfaces))
	valid := 0
	for _, raw := range surfaces {
		collapsed := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
		if utf8.RuneCountInString(collapsed) < MinCheckedSurfaceLen {
			continue
		}
		alnum := 0
		for _, r := range collapsed {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				alnum++
			}
		}
		if alnum < MinCheckedSurfaceAlnum {
			continue
		}
		key := strings.ToLower(collapsed)
		if seen[key] {
			continue
		}
		seen[key] = true
		valid++
	}
	return valid
}

// computeCrossLensFingerprint produces a canonical cross-lens deduplication key so identical defects
// reported under different lenses in a batch persist once under their primary lens.
func computeCrossLensFingerprint(project, targetScope, targetSHA, entryPoint, category, summary string) string {
	normEntry := strings.ToLower(strings.TrimSpace(entryPoint))
	normCat := strings.ToLower(strings.TrimSpace(category))
	tokens := normalizedTitleTokens(summary)
	raw := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(project)),
		strings.ToLower(strings.TrimSpace(targetScope)),
		strings.ToLower(strings.TrimSpace(targetSHA)),
		normEntry,
		normCat,
		tokens,
	}, "\x00")
	sum := sha512.Sum512([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func normalizedTitleTokens(summary string) string {
	lower := strings.ToLower(strings.TrimSpace(summary))
	parts := strings.FieldsFunc(lower, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	seen := make(map[string]bool, len(parts))
	var tokens []string
	for _, p := range parts {
		if len(p) < 3 || seen[p] {
			continue
		}
		seen[p] = true
		tokens = append(tokens, p)
	}
	if len(tokens) == 0 {
		return lower
	}
	sort.Strings(tokens)
	if len(tokens) > 64 {
		tokens = tokens[:64]
	}
	return strings.Join(tokens, " ")
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func lensTieBreakRank(lensName string) int {
	switch strings.ToLower(strings.TrimSpace(lensName)) {
	case "security-architect":
		return 4
	case "red-team":
		return 3
	case "systems-architect":
		return 2
	case "drift-auditor":
		return 1
	default:
		return 0
	}
}

func findingWinsCrossLensDedup(candidate, current Finding) bool {
	candSev, currSev := severityRank(candidate.Severity), severityRank(current.Severity)
	if candSev != currSev {
		return candSev > currSev
	}
	if candidate.UnverifiedPoC != current.UnverifiedPoC {
		// At info severity (where EnforcePoCGate places demoted findings), preserve UnverifiedPoC=true
		// so a plain info finding cannot mask a PoC-demoted HIGH/CRITICAL before DemotedNoPoCCount is tallied.
		if candSev == 0 {
			return candidate.UnverifiedPoC
		}
		return !candidate.UnverifiedPoC
	}
	return lensTieBreakRank(candidate.Lens) > lensTieBreakRank(current.Lens)
}

// deduplicateBatchFindings collapses duplicate cross-lens findings sharing the same canonical
// fingerprint while preserving the highest-severity, PoC-verified representative (preventing a
// low/info or unverified finding from shadowing a CRITICAL/HIGH defect).
func deduplicateBatchFindings(project, targetScope, targetSHA string, findings []Finding) ([]Finding, int) {
	if len(findings) <= 1 {
		return findings, 0
	}
	idxByFP := make(map[string]int, len(findings))
	deduped := make([]Finding, 0, len(findings))
	dropped := 0
	for _, f := range findings {
		fp := computeCrossLensFingerprint(project, targetScope, targetSHA, f.EntryPoint, f.Category, f.Summary)
		if existingIdx, exists := idxByFP[fp]; exists {
			dropped++
			if findingWinsCrossLensDedup(f, deduped[existingIdx]) {
				deduped[existingIdx] = f
			}
			continue
		}
		idxByFP[fp] = len(deduped)
		deduped = append(deduped, f)
	}
	return deduped, dropped
}

// formatLensTrailer formats a deterministic Coppermind-Lenses Git trailer from per-lens severity counts.
func formatLensTrailer(activeLenses []string, counts map[string]SeverityCounts, targetScope string) string {
	if len(activeLenses) == 0 {
		return ""
	}
	preferred := map[string]int{
		"security-architect": 0,
		"systems-architect":  1,
		"drift-auditor":      2,
		"red-team":           3,
	}
	ordered := make([]string, len(activeLenses))
	copy(ordered, activeLenses)
	sort.Slice(ordered, func(i, j int) bool {
		pi, okI := preferred[ordered[i]]
		pj, okJ := preferred[ordered[j]]
		if okI && okJ {
			return pi < pj
		}
		if okI != okJ {
			return okI
		}
		return ordered[i] < ordered[j]
	})

	parts := make([]string, 0, len(ordered))
	for _, l := range ordered {
		parts = append(parts, fmt.Sprintf("%s=%s", l, counts[l].FormatTrailerCount()))
	}
	trailer := "Coppermind-Lenses: " + strings.Join(parts, ", ")
	if sc := strings.TrimSpace(targetScope); sc != "" {
		trailer += fmt.Sprintf(" (scope=%s)", sc)
	}
	return trailer
}

func extractCandidateDiffClaims(candidate *brain.MemoryNode) (changedFiles, truncatedFiles []string, diffMode string, isPartial bool, repoRootSHA string) {
	if candidate == nil || candidate.Metadata == nil {
		return nil, nil, "", false, ""
	}
	changedFiles = extractCandidateFileList(candidate.Metadata, "changed_files_json", "changed_files")
	truncatedFiles = extractCandidateFileList(candidate.Metadata, "truncated_files_json", "truncated_files")
	diffMode = strings.ToLower(strings.TrimSpace(candidate.Metadata["diff_mode"]))
	isPartial = strings.EqualFold(strings.TrimSpace(candidate.Metadata["is_partial_diff"]), "true")
	if rp := strings.TrimSpace(candidate.Metadata["repo_path"]); rp != "" {
		repoRootSHA = ComputeRepoRootSHA256(rp)
	}
	return changedFiles, truncatedFiles, diffMode, isPartial, repoRootSHA
}

// extractCandidateFileList decodes lossless JSON-encoded path arrays first (preventing comma
// smuggling in valid OS filenames), falling back to legacy CSV keys only when JSON is absent.
func extractCandidateFileList(meta map[string]string, jsonKey, legacyCSVKey string) []string {
	if meta == nil {
		return nil
	}
	if rawJSON := strings.TrimSpace(meta[jsonKey]); rawJSON != "" {
		var parsed []string
		if err := json.Unmarshal([]byte(rawJSON), &parsed); err == nil {
			out := make([]string, 0, len(parsed))
			for _, item := range parsed {
				if trimmed := strings.TrimSpace(item); trimmed != "" {
					out = append(out, trimmed)
				}
			}
			return out
		}
	}
	if rawCSV := strings.TrimSpace(meta[legacyCSVKey]); rawCSV != "" {
		return splitNonEmptyCSV(rawCSV)
	}
	return nil
}

func splitNonEmptyCSV(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func computeAuditedFiles(changedFiles, truncatedFiles []string) []string {
	if len(changedFiles) == 0 {
		return nil
	}
	truncSet := make(map[string]bool, len(truncatedFiles))
	for _, tf := range truncatedFiles {
		truncSet[tf] = true
	}
	seen := make(map[string]bool, len(changedFiles))
	var out []string
	for _, f := range changedFiles {
		if f == "" || truncSet[f] || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
		if len(out) >= MaxAuditedFilesInClaims {
			break
		}
	}
	return out
}

const (
	// MaxLensRecallQueryChars bounds the extracted query string passed from lens prepare
	// into hybrid semantic+FTS5 recall, preventing 24 KiB diffs from blowing up BM25 queries.
	MaxLensRecallQueryChars = 512
	maxLensRecallScanBytes  = 8192
)

// extractLensRecallQuery builds a compact, high-signal recall query (<= maxChars) from a
// candidate artifact by combining changed file names, diff hunk headers, and top unique tokens.
func extractLensRecallQuery(candidate *brain.MemoryNode, maxChars int) string {
	if candidate == nil {
		return ""
	}
	if maxChars <= 0 {
		maxChars = MaxLensRecallQueryChars
	}
	var sb strings.Builder
	seen := make(map[string]bool)
	appendToken := func(tok string) bool {
		tok = strings.TrimSpace(tok)
		if len(tok) < 3 {
			return true
		}
		lower := strings.ToLower(tok)
		if seen[lower] {
			return true
		}
		need := len(tok)
		if sb.Len() > 0 {
			need++
		}
		if sb.Len()+need > maxChars {
			return false
		}
		seen[lower] = true
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(tok)
		return true
	}

	// 1. Prioritize changed filenames and path segments from candidate metadata.
	if candidate.Metadata != nil {
		var paths []string
		if cfList := extractCandidateFileList(candidate.Metadata, "changed_files_json", "changed_files"); len(cfList) > 0 {
			paths = append(paths, cfList...)
		}
		if fp := strings.TrimSpace(candidate.Metadata["file_path"]); fp != "" {
			paths = append(paths, fp)
		}
		for _, p := range paths {
			for _, seg := range strings.FieldsFunc(filepath.ToSlash(p), func(r rune) bool {
				return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
			}) {
				if !appendToken(seg) {
					return sb.String()
				}
			}
		}
	}

	// 2. Scan a bounded prefix of candidate.Content for diff headers and identifier tokens.
	content := candidate.Content
	if len(content) > maxLensRecallScanBytes {
		cut := maxLensRecallScanBytes
		for cut > 0 && !utf8.RuneStart(content[cut]) {
			cut--
		}
		content = content[:cut]
	}

	// First pass: diff hunk/file header lines carry high-signal symbol/function context.
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "+++ b/") || strings.HasPrefix(line, "@@ ") ||
			strings.HasPrefix(line, "+func ") || strings.HasPrefix(line, "+type ") ||
			strings.HasPrefix(line, "+def ") || strings.HasPrefix(line, "+class ") {
			for _, tok := range strings.FieldsFunc(line, func(r rune) bool {
				return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
			}) {
				if !appendToken(tok) {
					return sb.String()
				}
			}
		}
	}

	// Second pass: general unique >=4-char tokens from the bounded prefix.
	for _, tok := range strings.FieldsFunc(content, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
	}) {
		if len(tok) < 4 {
			continue
		}
		if !appendToken(tok) {
			break
		}
	}

	if sb.Len() > 0 {
		return sb.String()
	}
	trimmed := strings.TrimSpace(content)
	if len(trimmed) > maxChars {
		cut := maxChars
		for cut > 0 && !utf8.RuneStart(trimmed[cut]) {
			cut--
		}
		trimmed = trimmed[:cut]
	}
	return trimmed
}

func recallContextForCategories(ctx context.Context, mgr *brain.Manager, categories []string, candidate *brain.MemoryNode, maxGeneral int) []*brain.MemoryNode {
	if mgr == nil || len(categories) == 0 || strings.TrimSpace(candidate.Content) == "" {
		return nil
	}

	recallQuery := extractLensRecallQuery(candidate, MaxLensRecallQueryChars)
	if recallQuery == "" {
		return nil
	}

	var generalBuckets [][]*brain.MemoryNode
	var radarBuckets [][]*brain.MemoryNode
	seen := make(map[string]bool)
	if candidate.ID != "" {
		seen[candidate.ID] = true
	}

	falseDerived := false
	radarScope := deriveRadarScope(candidate.Scope)

	for _, cat := range categories {
		var recalled []*brain.SearchResult
		var err error

		if isRadarCategory(cat) {
			if radarScope != "" {
				recalled, err = mgr.Recall(ctx, brain.RecallRequest{
					Category:    cat,
					Scope:       radarScope,
					ScopeMode:   scope.ModeExact,
					ActiveScope: radarScope,
					Query:       recallQuery,
					Limit:       3,
					MinScore:    0.0,
					Hybrid:      true,
					Derived:     &falseDerived,
				})
			}
			if err != nil || len(recalled) == 0 {
				var scMode scope.Mode
				if candidate.Scope != "" {
					scMode = scope.ModeAncestors
				}
				recalled, err = mgr.Recall(ctx, brain.RecallRequest{
					Category:    cat,
					Scope:       candidate.Scope,
					ScopeMode:   scMode,
					ActiveScope: candidate.Scope,
					Query:       recallQuery,
					Limit:       3,
					MinScore:    0.0,
					Hybrid:      true,
					Derived:     &falseDerived,
				})
			}
		} else {
			var scMode scope.Mode
			if candidate.Scope != "" {
				scMode = scope.ModeAncestors
			}
			recalled, err = mgr.Recall(ctx, brain.RecallRequest{
				SessionID:   candidate.SessionID,
				Category:    cat,
				Scope:       candidate.Scope,
				ScopeMode:   scMode,
				ActiveScope: candidate.Scope,
				Query:       recallQuery,
				Limit:       3,
				MinScore:    0.0,
				Hybrid:      true,
				Derived:     &falseDerived,
			})
			if (err != nil || len(recalled) == 0) && candidate.SessionID != "" {
				recalled, err = mgr.Recall(ctx, brain.RecallRequest{
					Category:    cat,
					Scope:       candidate.Scope,
					ScopeMode:   scMode,
					ActiveScope: candidate.Scope,
					Query:       recallQuery,
					Limit:       3,
					MinScore:    0.0,
					Hybrid:      true,
					Derived:     &falseDerived,
				})
			}
		}
		if err != nil {
			continue
		}
		var bucket []*brain.MemoryNode
		for _, r := range recalled {
			if r != nil && r.Node != nil && !r.Node.Derived && !seen[r.Node.ID] {
				seen[r.Node.ID] = true
				bucket = append(bucket, r.Node)
			}
		}
		if len(bucket) > 0 {
			if isRadarCategory(cat) {
				radarBuckets = append(radarBuckets, bucket)
			} else {
				generalBuckets = append(generalBuckets, bucket)
			}
		}
	}

	out := roundRobinBuckets(generalBuckets, maxGeneral)
	out = append(out, roundRobinBuckets(radarBuckets, MaxRadarMemories)...)
	return out
}

func normalizeObsSessionID(claimSession, callerSession string) string {
	if s := strings.TrimSpace(claimSession); s != "" {
		return s
	}
	if s := strings.TrimSpace(callerSession); s != "" {
		return s
	}
	return "default"
}
