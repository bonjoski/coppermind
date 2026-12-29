package lenses

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/security"
)

const (
	// DefaultEvalTokenTTL is the lifetime of a single-use host-evaluated lens token.
	DefaultEvalTokenTTL = 15 * time.Minute

	// HostEvalSubmitTool is the canonical MCP tool that accepts host-evaluated lens findings.
	HostEvalSubmitTool = "coppermind_lens_submit"

	// TierDerivedObservation is the authority tier ceiling for host-evaluated derived observations.
	TierDerivedObservation = "TIER_3_DERIVED"

	// SkipReasonPrefilterNoSinks indicates the zero-cost pre-filter gate bypassed the candidate.
	SkipReasonPrefilterNoSinks = "prefilter_no_sinks"

	// SkipReasonDerivedCandidate indicates the candidate is already a derived observation (anti-recursion).
	SkipReasonDerivedCandidate = "derived_candidate"

	// HostFindingsOutputSchema documents the strict JSON schema expected by coppermind_lens_submit.
	HostFindingsOutputSchema = `{"findings":[{"severity":"info|low|medium|high|critical","category":"differential_auth|unintended_side_effect|sink_injection|boundary_leak|layer_inversion|circular_dependency|adr_violation|concurrency_race|cross_os_bug|hygiene|synthesis|exploit|counterargument","entry_point":"string","sibling_inconsistency":"string","summary":"string","evidence":"string","poc":"executable reproduction command, test invocation, or file:line trigger trace","recommended_test":{"target_file":"string","test_name":"string","kind":"unit|table_negative|fuzz|race|integration","adversarial_input":"string","negative_assertion":"string"}}],"checked_surfaces":["file:function or security/concurrency invariant verified"]}`

	evalTokenVersion = "cmlens1"
	evalReplayShards = 16

	// MaxAuditRoundNumber bounds monotonic delta round lineage claims fail-closed.
	MaxAuditRoundNumber = 32
	// CircuitBreakerRoundThreshold triggers an enforced <circuit_breaker> directive on Round 3+.
	CircuitBreakerRoundThreshold = 3
	// PresetGate2 expands to the canonical 4-lens pre-commit Gate 2 batch.
	PresetGate2 = "gate2"
	// PresetIdeation expands to the canonical 2-lens Phase 1/2 ideation stress-test batch.
	PresetIdeation = "ideation"
)

// ResolveLensPreset expands a strictly allowlisted preset name into a fresh canonical lens slice.
func ResolveLensPreset(preset string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case PresetGate2:
		return []string{"drift-auditor", "red-team", "security-architect", "systems-architect"}, nil
	case PresetIdeation:
		return []string{"devils-advocate", "synthesizer"}, nil
	default:
		return nil, fmt.Errorf("%w: unknown preset %q (supported: %q, %q)", ErrInvalidBatchArgs, strings.TrimSpace(preset), PresetGate2, PresetIdeation)
	}
}

var (
	// ErrEvalTokenInvalid indicates a malformed, untrusted, or signature-mismatched eval_token.
	ErrEvalTokenInvalid = errors.New("eval_token invalid or forged")
	// ErrEvalTokenExpired indicates an eval_token has passed its expiration timestamp.
	ErrEvalTokenExpired = errors.New("eval_token expired")
	// ErrEvalTokenReplayed indicates an eval_token was already redeemed.
	ErrEvalTokenReplayed = errors.New("eval_token already redeemed (replay rejected)")
	// ErrEvalTokenSessionMismatch indicates the submit session_id does not match the bound token session.
	ErrEvalTokenSessionMismatch = errors.New("eval_token session_id mismatch")
	// ErrInvalidFindingsJSON indicates the host model returned malformed or non-JSON findings.
	ErrInvalidFindingsJSON = errors.New("invalid findings JSON")
	// ErrUnknownLens indicates the requested lens is not configured.
	ErrUnknownLens = errors.New("unknown lens")

	rePrivateKeyBlock = regexp.MustCompile(`-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY(?: BLOCK)?-----`)
	rePrivateKeyLine  = regexp.MustCompile(`(?m)^.*-----BEGIN .*PRIVATE KEY.*$`)
)

// EvalTokenClaims cryptographically binds a host-evaluated lens prompt to its exact
// candidate artifact and lens config, preventing cross-lens or forged submission injection.
type EvalTokenClaims struct {
	TokenID        string    `json:"tid"`
	Project        string    `json:"proj"`
	Scope          string    `json:"scope,omitempty"`
	RepoRootSHA256 string    `json:"repo_sha,omitempty"`
	SessionID      string    `json:"sess"`
	LensName       string    `json:"lens,omitempty"`
	Lenses         []string  `json:"lenses,omitempty"`
	TargetID       string    `json:"target_id,omitempty"`
	TargetSHA256   string    `json:"target_sha256"`
	BaseDiffSHA256 string    `json:"base_sha,omitempty"`
	InputKind      string    `json:"input_kind,omitempty"`
	DiffMode       string    `json:"diff_mode,omitempty"`
	DiffBytes      int       `json:"diff_bytes,omitempty"`
	IsPartialDiff  bool      `json:"partial,omitempty"`
	TruncatedCount int       `json:"trunc_cnt,omitempty"`
	AuditedFiles     []string  `json:"files,omitempty"`
	VerifyFixIDs     []string  `json:"vfix_ids,omitempty"`
	RequireTestProof bool      `json:"req_test_proof,omitempty"`
	RoundNumber      int       `json:"rnd,omitempty"`
	IssuedAt       time.Time `json:"iat"`
	ExpiresAt      time.Time `json:"exp"`
}

// PreparedLensBundle is returned by coppermind_lens_prepare for zero-API-key evaluation
// by the user's already-authenticated IDE model (Claude, Cursor, Gemini, Codex).
// eval_token and metadata are ordered first so host tool output truncation never obscures them.
type PreparedLensBundle struct {
	EvalToken               string    `json:"eval_token,omitempty"`
	Skipped                 bool      `json:"skipped"`
	SkipReason              string    `json:"skip_reason,omitempty"`
	LensName                string    `json:"lens"`
	Lenses                  []string  `json:"lenses,omitempty"`
	InputKind               string    `json:"input_kind,omitempty"`
	RoundNumber             int       `json:"round_number,omitempty"`
	CircuitBreakerTriggered bool      `json:"circuit_breaker_triggered,omitempty"`
	RiskProfile             string    `json:"risk_profile,omitempty"`
	RecommendedModel        string    `json:"recommended_model,omitempty"`
	RiskReasons             []string  `json:"risk_reasons,omitempty"`
	DeltaMode               bool      `json:"delta_mode,omitempty"`
	DeltaFiles              []string  `json:"delta_files,omitempty"`
	DiffSHA256              string    `json:"diff_sha256,omitempty"`
	DiffBytes               int       `json:"diff_bytes,omitempty"`
	ChangedFiles            []string  `json:"changed_files,omitempty"`
	TruncatedFiles          []string  `json:"truncated_files,omitempty"`
	Warnings                []string  `json:"warnings,omitempty"`
	ExpiresAt               time.Time `json:"expires_at,omitempty"`
	SubmitTool              string    `json:"submit_tool,omitempty"`
	OutputSchema            string    `json:"output_schema,omitempty"`
	SystemPrompt            string    `json:"system_prompt,omitempty"`
	UserPrompt              string    `json:"user_prompt,omitempty"`
}

// HostEvalSubmissionResult summarizes deterministic PoC-gate & quarantine outcomes.
type HostEvalSubmissionResult struct {
	LensName             string                    `json:"lens"`
	Lenses               []string                  `json:"lenses,omitempty"`
	InputKind            string                    `json:"input_kind,omitempty"`
	AcceptedCount        int                       `json:"accepted_count"`
	DemotedNoPoCCount    int                       `json:"demoted_no_poc_count"`
	DeduplicatedCount    int                       `json:"deduplicated_count"`
	CheckedSurfacesCount int                       `json:"checked_surfaces_count"`
	RubberStampRisk      bool                      `json:"rubber_stamp_risk,omitempty"`
	PerLensCounts        map[string]SeverityCounts `json:"per_lens_counts,omitempty"`
	TrailerLine          string                    `json:"trailer_line,omitempty"`
	ResolvedPriorCount   int64                     `json:"resolved_prior_count,omitempty"`
	TestProofStatus      string                    `json:"test_proof_status,omitempty"`
	TestProofs           []RegressionTestProof     `json:"test_proofs,omitempty"`
	Warnings             []string                  `json:"warnings,omitempty"`
	Observations         []*brain.MemoryNode       `json:"observations,omitempty"`
	ReceiptID            string                    `json:"receipt_id,omitempty"`
}

// HostEvaluator prepares fenced bundles and validates/ingests host-evaluated JSON findings.
type HostEvaluator interface {
	Prepare(ctx context.Context, lens *LensConfig, candidate *brain.MemoryNode, force bool) (*PreparedLensBundle, error)
	Submit(ctx context.Context, evalToken string, rawFindings string, sessionID string) (*HostEvalSubmissionResult, error)
}

// ParseAndSanitizeHostFindings parses raw host-evaluated JSON findings by reusing
// Coppermind's canonical parseAndSanitizeResponse and EnforcePoCGate pipelines.
func ParseAndSanitizeHostFindings(lensName string, rawContent string) (*ModelResponse, error) {
	if strings.TrimSpace(rawContent) == "" || extractJSON(rawContent) == "" {
		return nil, fmt.Errorf("%w: expected JSON object {\"findings\": [...]}", ErrInvalidFindingsJSON)
	}

	modelResp, err := parseAndSanitizeResponse(rawContent)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFindingsJSON, err)
	}

	normLens := strings.ToLower(strings.TrimSpace(lensName))
	enforceAll := normLens == "security-architect" || normLens == "red-team"
	for i := range modelResp.Findings {
		f := &modelResp.Findings[i]
		if enforceAll || f.Category == "exploit" {
			EnforcePoCGate(f)
		}
	}

	return modelResp, nil
}

// MaxInvalidJSONRetries bounds repeated malformed-JSON retries before burning an eval_token.
const MaxInvalidJSONRetries = 3

type evalReplayShard struct {
	mu      sync.Mutex
	used    map[string]time.Time
	retries map[string]evalRetryEntry
}

type evalRetryEntry struct {
	count int
	exp   time.Time
}

// DefaultHostEvaluator implements HostEvaluator with an ephemeral per-process 256-bit CSPRNG
// HMAC-SHA256 signing key, a 16-shard lock-striped single-use replay cache, and a bounded
// working-tree snapshot ring for Round 2+ incremental delta re-verification.
type DefaultHostEvaluator struct {
	manager       *brain.Manager
	project       string
	config        *LensesConfig
	signingKey    []byte
	ttl           time.Duration
	nowFn         func() time.Time
	replayShards  [evalReplayShards]evalReplayShard
	snapshotCache *WorkingDiffSnapshotCache
	testDiffsMu   sync.Mutex
	testDiffs     map[string]cachedTestDiff
	testDiffOrder []string
}

// RecordTestDiff retains a bounded test-file-only diff slice keyed by eval tokenID for Round-2 proof verification.
func (e *DefaultHostEvaluator) RecordTestDiff(tokenID, testDiff string, now time.Time) {
	if e == nil || strings.TrimSpace(tokenID) == "" || strings.TrimSpace(testDiff) == "" {
		return
	}
	if len(testDiff) > MaxCachedTestDiffBytes {
		cut := MaxCachedTestDiffBytes
		for cut > 0 && !utf8.RuneStart(testDiff[cut]) {
			cut--
		}
		testDiff = testDiff[:cut]
	}
	e.testDiffsMu.Lock()
	defer e.testDiffsMu.Unlock()
	if e.testDiffs == nil {
		e.testDiffs = make(map[string]cachedTestDiff, MaxSnapshotCacheEntries)
	}
	// Prune expired entries and remove any prior entry for tokenID to avoid duplicates.
	kept := e.testDiffOrder[:0]
	for _, id := range e.testDiffOrder {
		entry, ok := e.testDiffs[id]
		if !ok || id == tokenID || now.Sub(entry.createdAt) > DefaultDeltaLineageTTL {
			delete(e.testDiffs, id)
			continue
		}
		kept = append(kept, id)
	}
	e.testDiffOrder = kept
	// Evict oldest while at capacity.
	for len(e.testDiffOrder) >= MaxSnapshotCacheEntries {
		oldest := e.testDiffOrder[0]
		e.testDiffOrder = e.testDiffOrder[1:]
		delete(e.testDiffs, oldest)
	}
	e.testDiffs[tokenID] = cachedTestDiff{diff: testDiff, createdAt: now}
	e.testDiffOrder = append(e.testDiffOrder, tokenID)
}

func (e *DefaultHostEvaluator) consumeTestDiff(tokenID string) string {
	if e == nil || strings.TrimSpace(tokenID) == "" {
		return ""
	}
	e.testDiffsMu.Lock()
	defer e.testDiffsMu.Unlock()
	entry, ok := e.testDiffs[tokenID]
	if !ok {
		return ""
	}
	delete(e.testDiffs, tokenID)
	return entry.diff
}

var _ HostEvaluator = (*DefaultHostEvaluator)(nil)

// NewDefaultHostEvaluator constructs a DefaultHostEvaluator backed by a fresh 256-bit CSPRNG HMAC key.
func NewDefaultHostEvaluator(mgr *brain.Manager, projectName string, cfg *LensesConfig) (*DefaultHostEvaluator, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if strings.TrimSpace(projectName) == "" {
		projectName = "default"
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed generating ephemeral host-eval HMAC key: %w", err)
	}

	ev := &DefaultHostEvaluator{
		manager:       mgr,
		project:       projectName,
		config:        cfg,
		signingKey:    key,
		ttl:           DefaultEvalTokenTTL,
		nowFn:         time.Now,
		snapshotCache: NewWorkingDiffSnapshotCache(MaxSnapshotCacheEntries, DefaultDeltaLineageTTL),
	}
	for i := range ev.replayShards {
		ev.replayShards[i].used = make(map[string]time.Time)
		ev.replayShards[i].retries = make(map[string]evalRetryEntry)
	}
	return ev, nil
}

// SetTTL overrides the eval_token TTL (primarily for testing).
func (e *DefaultHostEvaluator) SetTTL(d time.Duration) {
	if d > 0 {
		e.ttl = d
	}
}

// SetDefaultProject sets the default project vault name used when callers omit project.
// Preserves exact trimmed case to match case-sensitive vault directory names across OSes.
func (e *DefaultHostEvaluator) SetDefaultProject(projectName string) {
	if trimmed := strings.TrimSpace(projectName); trimmed != "" {
		e.project = trimmed
	}
}

// SetNowFunc overrides the clock source (primarily for deterministic expiry testing).
func (e *DefaultHostEvaluator) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		e.nowFn = fn
	}
}

func (e *DefaultHostEvaluator) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn().UTC()
	}
	return time.Now().UTC()
}

// Prepare executes the zero-cost pre-filter, redacts candidate secrets, retrieves sibling endpoints
// and recalled context, builds an XML-fenced prompt, and mints a signed single-use eval_token.
func (e *DefaultHostEvaluator) Prepare(ctx context.Context, lens *LensConfig, candidate *brain.MemoryNode, force bool) (*PreparedLensBundle, error) {
	return e.PrepareWithManager(ctx, e.manager, e.project, lens, candidate, force)
}

// PrepareWithManager prepares a lens bundle against an explicit brain manager and project vault name.
func (e *DefaultHostEvaluator) PrepareWithManager(ctx context.Context, mgr *brain.Manager, projectName string, lens *LensConfig, candidate *brain.MemoryNode, force bool) (*PreparedLensBundle, error) {
	return e.PrepareWithOptions(ctx, mgr, projectName, lens, candidate, force, nil)
}

// PrepareWithOptions prepares a single-lens bundle with optional Round 2+ delta lineage and <verify_fixes>.
func (e *DefaultHostEvaluator) PrepareWithOptions(ctx context.Context, mgr *brain.Manager, projectName string, lens *LensConfig, candidate *brain.MemoryNode, force bool, delta *DeltaContext) (*PreparedLensBundle, error) {
	if lens == nil {
		return nil, fmt.Errorf("%w: nil lens config", ErrUnknownLens)
	}
	if candidate == nil {
		return nil, fmt.Errorf("candidate artifact is required")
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
			LensName:   lens.Name,
		}, nil
	}

	// 1. Zero-cost Pre-Filter Gate (race-free, non-mutating regex evaluation; bypassed when verifying prior fixes).
	effectiveForce := force || (delta != nil && len(delta.VerifyFixes) > 0)
	matched, mErr := lens.matchesPrefilterSafe(candidate.Content)
	if mErr != nil {
		return nil, mErr
	}
	if !effectiveForce && !matched {
		return &PreparedLensBundle{
			Skipped:    true,
			SkipReason: SkipReasonPrefilterNoSinks,
			LensName:   lens.Name,
		}, nil
	}

	// 2. Redact candidate secrets before handing content to host AI.
	sanitizedContent := redactCandidateSecrets(candidate.Content)
	sanitizedCandidate := cloneMemoryNodeWithContent(candidate, sanitizedContent)

	// 3. Recall relevant project/radar context and (for security/red-team lenses only) sibling endpoints.
	var contextMemories []*brain.MemoryNode
	var siblings []*brain.MemoryNode
	if mgr != nil {
		contextMemories = recallContextForLens(ctx, mgr, lens, sanitizedCandidate)
		if lensUsesSiblingEndpoints(lens.Name) {
			siblings = recallSiblingsForCandidate(ctx, mgr, sanitizedCandidate)
		}
	}
	if len(siblings) == 0 && lensUsesSiblingEndpoints(lens.Name) && sanitizedCandidate.Metadata != nil {
		if rp := strings.TrimSpace(sanitizedCandidate.Metadata["repo_path"]); rp != "" {
			if cfList := extractCandidateFileList(sanitizedCandidate.Metadata, "changed_files_json", "changed_files"); len(cfList) > 0 {
				siblings = ReadLocalSiblingFiles(rp, cfList)
			}
		}
	}

	// 4. Build strict OWASP LLM01 XML-fenced prompts (including optional <verify_fixes> and Round 3+ <circuit_breaker>).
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
	sysPrompt, userPrompt := BuildEvaluationPromptWithContext(lens, sanitizedCandidate, contextMemories, siblings, verifyFixes, roundNum, testCovCtx)

	// 5. Compute SHA-512 digest of candidate content and mint signed eval_token.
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
	normLensName := strings.ToLower(strings.TrimSpace(lens.Name))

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
		LensName:         normLensName,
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
	if inputKind == "git_diff" && diffMode == "working" {
		warnings = append(warnings, "prefer_batched_lenses: pass preset='gate2' or lenses=[...] to avoid 4x sequential round trips")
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
		LensName:                normLensName,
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
		OutputSchema:            HostFindingsOutputSchema,
		SystemPrompt:            sysPrompt,
		UserPrompt:              userPrompt,
	}, nil
}

// VerifyTokenClaims validates HMAC signature, token structure, and expiration without consuming
// the single-use replay cache. Used by callers needing to inspect bound project metadata first.
func (e *DefaultHostEvaluator) VerifyTokenClaims(evalToken string) (*EvalTokenClaims, error) {
	claims, err := e.verifySignatureAndDecode(evalToken)
	if err != nil {
		return nil, err
	}
	if !e.now().Before(claims.ExpiresAt) {
		return nil, ErrEvalTokenExpired
	}
	return claims, nil
}

// Submit validates the eval_token (HMAC, expiry, session binding, single-use replay), runs
// ParseAndSanitizeHostFindings, deduplicates via ComputeDedupHash, and persists derived observations.
func (e *DefaultHostEvaluator) Submit(ctx context.Context, evalToken string, rawFindings string, sessionID string) (*HostEvalSubmissionResult, error) {
	return e.SubmitWithManager(ctx, e.manager, evalToken, rawFindings, sessionID)
}

// SubmitWithManager validates and persists host-evaluated findings into the specified brain manager.
func (e *DefaultHostEvaluator) SubmitWithManager(ctx context.Context, mgr *brain.Manager, evalToken string, rawFindings string, sessionID string) (*HostEvalSubmissionResult, error) {
	return e.SubmitWithOptions(ctx, mgr, evalToken, rawFindings, sessionID, nil)
}

// SubmitWithOptions validates and persists host-evaluated findings, and optionally auto-resolves
// superseded pre-commit working-tree observations on eligible clean submissions.
func (e *DefaultHostEvaluator) SubmitWithOptions(ctx context.Context, mgr *brain.Manager, evalToken string, rawFindings string, sessionID string, opts *SubmitOptions) (*HostEvalSubmissionResult, error) {
	// 1. Verify HMAC signature and decode claims (constant-time).
	claims, err := e.verifySignatureAndDecode(evalToken)
	if err != nil {
		return nil, err
	}

	// 2. Enforce token TTL expiry.
	now := e.now()
	if !now.Before(claims.ExpiresAt) {
		return nil, ErrEvalTokenExpired
	}

	// 3. Enforce session binding when the token is bound to a non-empty session.
	cleanSession := strings.TrimSpace(sessionID)
	if claims.SessionID != "" && cleanSession != claims.SessionID {
		return nil, fmt.Errorf("%w: token bound to session %q", ErrEvalTokenSessionMismatch, claims.SessionID)
	}

	// 4. Read-only replay pre-check so malformed JSON submissions don't burn the token.
	if e.isTokenReplayed(claims.TokenID, now) {
		return nil, ErrEvalTokenReplayed
	}

	// 5. Parse, sanitize, quarantine secrets, and enforce PoC gate via shared pipeline.
	var modelResp *ModelResponse
	if claims.IsBatch() {
		modelResp, err = ParseAndSanitizeBatchHostFindings(claims.Lenses, rawFindings)
	} else {
		modelResp, err = ParseAndSanitizeHostFindings(claims.LensName, rawFindings)
	}
	if err != nil {
		if errors.Is(err, ErrInvalidFindingsJSON) {
			e.recordInvalidJSONAttempt(claims.TokenID, claims.ExpiresAt, e.now())
		}
		return nil, err
	}

	// 6. Atomically redeem the single-use eval_token with a fresh clock read (prevents expiry-spanning double-spend).
	if err := e.consumeTokenReplay(claims.TokenID, claims.ExpiresAt, e.now()); err != nil {
		return nil, err
	}

	activeLenses := claims.ActiveLenses()
	lensLabel := BatchLensLabel(activeLenses)
	validSurfaces := countValidCheckedSurfaces(modelResp.CheckedSurfaces)
	minSurfaces := len(activeLenses)
	if minSurfaces < 1 {
		minSurfaces = 1
	}

	perLensCounts := make(map[string]SeverityCounts, len(activeLenses))
	for _, l := range activeLenses {
		perLensCounts[l] = SeverityCounts{}
	}

	result := &HostEvalSubmissionResult{
		LensName:             lensLabel,
		InputKind:            claims.InputKind,
		CheckedSurfacesCount: validSurfaces,
		PerLensCounts:        perLensCounts,
	}
	if claims.IsBatch() {
		result.Lenses = activeLenses
	}
	if claims.InputKind == "inline_prose" {
		result.Warnings = append(result.Warnings, "audited inline_prose rather than real git_diff")
	}
	if validSurfaces < minSurfaces {
		result.RubberStampRisk = true
		result.Warnings = append(result.Warnings, fmt.Sprintf("insufficient checked_surfaces (%d valid unique >=8-char entries; required >=%d); list inspected files/invariants per lens to confirm a real audit", validSurfaces, minSurfaces))
	}

	obsSessionID := normalizeObsSessionID(claims.SessionID, cleanSession)

	if len(modelResp.Findings) == 0 {
		result.TrailerLine = formatLensTrailer(activeLenses, perLensCounts, claims.Scope)
		cachedDiff := e.consumeTestDiff(claims.TokenID)
		resolved, rErr := tryAutoResolveWorkingObservationsWithDiff(ctx, mgr, claims, obsSessionID, result, opts, cachedDiff)
		if rErr != nil {
			if errors.Is(rErr, ErrTestProofRequired) {
				return result, rErr
			}
			result.Warnings = append(result.Warnings, fmt.Sprintf("auto_resolve_prior_failed: %v", rErr))
		} else {
			result.ResolvedPriorCount = resolved
		}
		return result, nil
	}

	var parentIDs []string
	if claims.TargetID != "" {
		parentIDs = []string{claims.TargetID}
	}

	// 6. Persist verified derived observations with severity-preserving cross-lens & DB idempotency.
	findingsToProcess := modelResp.Findings
	if claims.IsBatch() {
		var crossDropped int
		findingsToProcess, crossDropped = deduplicateBatchFindings(claims.Project, claims.Scope, claims.TargetSHA256, modelResp.Findings)
		result.DeduplicatedCount += crossDropped
	}

	for _, finding := range findingsToProcess {
		findingLens := strings.ToLower(strings.TrimSpace(claims.LensName))
		if claims.IsBatch() {
			findingLens = finding.Lens
		}

		if finding.UnverifiedPoC {
			result.DemotedNoPoCCount++
		}

		// Always attribute active severity counts before DB dedup skip so repeat submits against
		// an unmodified diff never emit a false-clean "=0" trailer or zeroed receipt counts.
		cnt := perLensCounts[findingLens]
		cnt.Add(finding.Severity)
		perLensCounts[findingLens] = cnt

		dedupHash := ComputeDedupHash(claims.Project, findingLens, claims.TargetSHA256, finding.Summary)

		if mgr != nil {
			if existing, err := mgr.GetByDedupHash(ctx, dedupHash); err == nil && existing != nil {
				result.DeduplicatedCount++
				continue
			}
		}

		obsContent := formatObservationContent(findingLens, finding)
		meta := buildObservationMetadata(claims, findingLens, finding)

		if mgr != nil {
			obsNode, err := mgr.Remember(ctx, brain.RememberRequest{
				SessionID:     obsSessionID,
				Scope:         claims.Scope,
				Category:      "observation",
				Content:       obsContent,
				Provenance:    brain.ProvenanceLocalWorkspace,
				Metadata:      meta,
				Derived:       true,
				SourceLens:    findingLens,
				ParentIDs:     parentIDs,
				Severity:      finding.Severity,
				Status:        "open",
				DedupHash:     dedupHash,
				Deduplicate:   false,
				AuthorityTier: TierDerivedObservation,
			})
			if err != nil {
				return result, fmt.Errorf("failed to persist host-evaluated observation: %w", err)
			}
			result.Observations = append(result.Observations, obsNode)
		}

		result.AcceptedCount++
	}

	result.PerLensCounts = perLensCounts
	result.TrailerLine = formatLensTrailer(activeLenses, perLensCounts, claims.Scope)
	cachedDiff := e.consumeTestDiff(claims.TokenID)
	resolved, rErr := tryAutoResolveWorkingObservationsWithDiff(ctx, mgr, claims, obsSessionID, result, opts, cachedDiff)
	if rErr != nil {
		if errors.Is(rErr, ErrTestProofRequired) {
			return result, rErr
		}
		result.Warnings = append(result.Warnings, fmt.Sprintf("auto_resolve_prior_failed: %v", rErr))
	} else {
		result.ResolvedPriorCount = resolved
	}
	return result, nil
}

func (e *DefaultHostEvaluator) signToken(claims EvalTokenClaims) (string, error) {
	rawClaims, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal eval_token claims: %w", err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(rawClaims)
	signingInput := evalTokenVersion + "." + payloadB64

	mac := hmac.New(sha512.New, e.signingKey)
	_, _ = mac.Write([]byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return signingInput + "." + sigB64, nil
}

func (e *DefaultHostEvaluator) verifySignatureAndDecode(evalToken string) (*EvalTokenClaims, error) {
	trimmed := strings.TrimSpace(evalToken)
	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 || parts[0] != evalTokenVersion || parts[1] == "" || parts[2] == "" {
		return nil, ErrEvalTokenInvalid
	}

	gotMAC, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(gotMAC) != sha512.Size {
		return nil, ErrEvalTokenInvalid
	}

	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha512.New, e.signingKey)
	_, _ = mac.Write([]byte(signingInput))
	expectedMAC := mac.Sum(nil)

	if !hmac.Equal(expectedMAC, gotMAC) {
		return nil, ErrEvalTokenInvalid
	}

	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrEvalTokenInvalid
	}

	var claims EvalTokenClaims
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		return nil, ErrEvalTokenInvalid
	}

	if claims.TokenID == "" || claims.TargetSHA256 == "" || claims.ExpiresAt.IsZero() {
		return nil, ErrEvalTokenInvalid
	}
	if claims.RoundNumber < 0 || claims.RoundNumber > MaxAuditRoundNumber {
		return nil, ErrEvalTokenInvalid
	}
	hasSingle := claims.LensName != ""
	hasBatch := len(claims.Lenses) > 0
	if hasSingle == hasBatch {
		return nil, ErrEvalTokenInvalid
	}
	if hasSingle {
		norm := strings.ToLower(strings.TrimSpace(claims.LensName))
		if norm == "" || norm != claims.LensName {
			return nil, ErrEvalTokenInvalid
		}
	}
	if hasBatch {
		if len(claims.Lenses) < 2 || len(claims.Lenses) > MaxBatchLenses {
			return nil, ErrEvalTokenInvalid
		}
		for i, l := range claims.Lenses {
			norm := strings.ToLower(strings.TrimSpace(l))
			if norm == "" || norm != l {
				return nil, ErrEvalTokenInvalid
			}
			if i > 0 && claims.Lenses[i-1] >= l {
				return nil, ErrEvalTokenInvalid
			}
		}
	}
	if len(claims.AuditedFiles) > MaxAuditedFilesInClaims || len(claims.VerifyFixIDs) > MaxVerifyFixIDsInClaims {
		return nil, ErrEvalTokenInvalid
	}
	return &claims, nil
}

func (e *DefaultHostEvaluator) isTokenReplayed(tokenID string, now time.Time) bool {
	shardIdx := fnv1aShardIndex(tokenID)
	shard := &e.replayShards[shardIdx]

	shard.mu.Lock()
	defer shard.mu.Unlock()

	exp, exists := shard.used[tokenID]
	return exists && now.Before(exp)
}

func (e *DefaultHostEvaluator) recordInvalidJSONAttempt(tokenID string, expiresAt, now time.Time) bool {
	if !now.Before(expiresAt) {
		return true
	}
	shard := &e.replayShards[fnv1aShardIndex(tokenID)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	if exp, exists := shard.used[tokenID]; exists && now.Before(exp) {
		return true
	}
	if shard.retries == nil {
		shard.retries = make(map[string]evalRetryEntry)
	}
	if len(shard.retries) >= 64 {
		for id, entry := range shard.retries {
			if !now.Before(entry.exp) {
				delete(shard.retries, id)
			}
		}
	}
	entry := shard.retries[tokenID]
	entry.count++
	entry.exp = expiresAt
	if entry.count >= MaxInvalidJSONRetries {
		delete(shard.retries, tokenID)
		shard.used[tokenID] = expiresAt
		return true
	}
	shard.retries[tokenID] = entry
	return false
}

func (e *DefaultHostEvaluator) consumeTokenReplay(tokenID string, expiresAt, now time.Time) error {
	if expiresAt.IsZero() || !now.Before(expiresAt) {
		return ErrEvalTokenExpired
	}
	shardIdx := fnv1aShardIndex(tokenID)
	shard := &e.replayShards[shardIdx]

	shard.mu.Lock()
	defer shard.mu.Unlock()

	if exp, exists := shard.used[tokenID]; exists {
		if now.Before(exp) {
			return ErrEvalTokenReplayed
		}
		delete(shard.used, tokenID)
	}

	// Opportunistically prune expired entries to keep memory strictly bounded.
	if len(shard.used) >= 64 {
		for id, exp := range shard.used {
			if !now.Before(exp) {
				delete(shard.used, id)
			}
		}
	}
	if len(shard.retries) >= 64 {
		for id, entry := range shard.retries {
			if !now.Before(entry.exp) {
				delete(shard.retries, id)
			}
		}
	}
	delete(shard.retries, tokenID)

	shard.used[tokenID] = expiresAt
	return nil
}

func fnv1aShardIndex(s string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return int(h & (evalReplayShards - 1))
}

func generateEvalTokenID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("failed generating eval_token ID: %w", err)
	}
	return "etok_" + hex.EncodeToString(b[:]), nil
}

// redactCandidateSecrets redacts private keys and embedded credentials from candidate artifacts
// before handing them to the host AI model so raw secrets never leave Coppermind.
func redactCandidateSecrets(content string) string {
	// First scrub any private key blocks so security.SanitizeMemory can still redact
	// remaining inline tokens without aborting the entire artifact.
	cleaned := rePrivateKeyBlock.ReplaceAllString(content, "[REDACTED_PRIVATE_KEY]")
	cleaned = rePrivateKeyLine.ReplaceAllString(cleaned, "[REDACTED_PRIVATE_KEY]")

	secRes, err := security.SanitizeMemory(cleaned)
	if err != nil {
		return "[REDACTED_SECRET_ARTIFACT]"
	}
	return secRes.SanitizedText
}

func cloneMemoryNodeWithContent(src *brain.MemoryNode, content string) *brain.MemoryNode {
	cp := *src
	cp.Content = content
	if src.Metadata != nil {
		cp.Metadata = make(map[string]string, len(src.Metadata))
		for k, v := range src.Metadata {
			cp.Metadata[k] = v
		}
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	return &cp
}

func lensUsesSiblingEndpoints(lensName string) bool {
	switch strings.ToLower(strings.TrimSpace(lensName)) {
	case "security-architect", "red-team":
		return true
	default:
		return false
	}
}

func isRadarCategory(cat string) bool {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "industry_radar", "threat_mitigation":
		return true
	default:
		return false
	}
}

// deriveRadarScope maps a scoped candidate (e.g. "bonjoski/airlock") to its sibling threat-radar
// scope ("bonjoski/radar"). Returns "" for unscoped candidates.
func deriveRadarScope(candidateScope string) string {
	trimmed := strings.TrimSpace(candidateScope)
	if trimmed == "" {
		return ""
	}
	orgRoot := trimmed
	if idx := strings.IndexByte(trimmed, '/'); idx > 0 {
		orgRoot = trimmed[:idx]
	}
	if orgRoot == "" {
		return ""
	}
	return orgRoot + "/radar"
}

func classifyCandidateInputKind(candidate *brain.MemoryNode) string {
	if candidate == nil {
		return "inline_prose"
	}
	if candidate.Metadata != nil {
		if k := strings.TrimSpace(candidate.Metadata["input_kind"]); k != "" {
			return k
		}
	}
	if strings.TrimSpace(candidate.ID) != "" {
		return "memory_node"
	}
	if looksLikeGitDiff(candidate.Content) {
		return "git_diff"
	}
	if looksLikeSourceCode(candidate.Content) {
		return "file_content"
	}
	return "inline_prose"
}

var (
	reGitDiffMarker = regexp.MustCompile(`(?m)^(?:diff --git |@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@|\+\+\+ b/)`)
	reCodeStructure = regexp.MustCompile(`(?m)(?:^\s*(?:package|import|func|type|struct|interface|class|def|fn|pub|const|var|val|fun|let|enum|async|return)\b|:=|\{\s*$|\}\s*$)`)
)

func looksLikeGitDiff(s string) bool {
	return reGitDiffMarker.MatchString(s)
}

func looksLikeSourceCode(s string) bool {
	return reCodeStructure.MatchString(s)
}

func recallContextForLens(ctx context.Context, mgr *brain.Manager, lens *LensConfig, candidate *brain.MemoryNode) []*brain.MemoryNode {
	if lens == nil {
		return nil
	}
	return recallContextForCategories(ctx, mgr, lens.RecallCategories, candidate, MaxContextMemories)
}

func roundRobinBuckets(buckets [][]*brain.MemoryNode, limit int) []*brain.MemoryNode {
	if len(buckets) == 0 || limit <= 0 {
		return nil
	}
	var out []*brain.MemoryNode
	for depth := 0; len(out) < limit; depth++ {
		added := false
		for _, b := range buckets {
			if depth < len(b) {
				out = append(out, b[depth])
				added = true
				if len(out) >= limit {
					break
				}
			}
		}
		if !added {
			break
		}
	}
	return out
}

func recallSiblingsForCandidate(ctx context.Context, mgr *brain.Manager, candidate *brain.MemoryNode) []*brain.MemoryNode {
	if mgr == nil || candidate == nil {
		return nil
	}
	siblings := RetrieveSiblingEndpoints(ctx, mgr, candidate)
	if len(siblings) == 0 && candidate.SessionID != "" {
		globalCand := cloneMemoryNodeWithContent(candidate, candidate.Content)
		globalCand.SessionID = ""
		siblings = RetrieveSiblingEndpoints(ctx, mgr, globalCand)
	}
	return siblings
}

func formatObservationContent(lensName string, finding Finding) string {
	obsContent := fmt.Sprintf("[%s] %s: %s", strings.ToUpper(finding.Severity), lensName, finding.Summary)
	if finding.Evidence != "" {
		obsContent += fmt.Sprintf("\nEvidence: %s", finding.Evidence)
	}
	if finding.EntryPoint != "" {
		obsContent += fmt.Sprintf("\nEntry Point: %s", finding.EntryPoint)
	}
	if finding.SiblingInconsistency != "" {
		obsContent += fmt.Sprintf("\nSibling Inconsistency: %s", finding.SiblingInconsistency)
	}
	if finding.PoC != "" {
		obsContent += fmt.Sprintf("\nPoC: %s", finding.PoC)
	}
	return obsContent
}

func buildObservationMetadata(claims *EvalTokenClaims, findingLens string, finding Finding) map[string]string {
	meta := map[string]string{
		"lens":             findingLens,
		"severity":         finding.Severity,
		"finding_category": finding.Category,
		"project":          claims.Project,
		"eval_mode":        "host_evaluated",
		"target_sha256":    claims.TargetSHA256,
	}
	if claims.Scope != "" {
		meta["scope"] = claims.Scope
	}
	if claims.RepoRootSHA256 != "" {
		meta["repo_root_sha256"] = claims.RepoRootSHA256
	}
	if claims.InputKind != "" {
		meta["input_kind"] = claims.InputKind
	}
	if claims.DiffMode != "" {
		meta["diff_mode"] = claims.DiffMode
	}
	if stage := auditStageForDiffMode(claims.InputKind, claims.DiffMode); stage != "" {
		meta["audit_stage"] = stage
		meta["diff_sha256"] = claims.TargetSHA256
	}
	if finding.EntryPoint != "" {
		meta["entry_point"] = finding.EntryPoint
	}
	if finding.SiblingInconsistency != "" {
		meta["sibling_inconsistency"] = finding.SiblingInconsistency
	}
	if finding.PoC != "" {
		meta["poc"] = finding.PoC
	}
	if finding.UnverifiedPoC {
		meta["unverified_poc"] = "true"
	}
	if finding.RecommendedTest != nil {
		if rawRT, err := json.Marshal(finding.RecommendedTest); err == nil {
			meta["recommended_test_json"] = string(rawRT)
		}
		if finding.RecommendedTest.TargetFile != "" {
			meta["recommended_test_target"] = finding.RecommendedTest.TargetFile
		}
	}
	return meta
}
