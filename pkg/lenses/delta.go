package lenses

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/security"
	"github.com/bonjoski/coppermind/pkg/storage"
)

const (
	// DefaultDeltaLineageTTL bounds how long a prior round's eval_token remains valid for
	// Round 2+ delta lineage verification (independent of the 15m single-use submit TTL).
	DefaultDeltaLineageTTL = 60 * time.Minute
	// MaxSnapshotCacheEntries caps in-memory working-tree snapshot ring capacity.
	MaxSnapshotCacheEntries = 64
	// MaxSnapshotFiles caps how many changed files are hashed per snapshot before failing closed.
	MaxSnapshotFiles = 512
	// MaxVerifyFixChars caps each sanitized <verify_fixes> summary excerpt.
	MaxVerifyFixChars = 300

	sentinelDeletedFile       = "<deleted>"
	sentinelUnsafeOrOversized = "<unsafe-or-oversized>"
)

// VerifyFixItem represents one prior-round open working-tree observation injected into <verify_fixes>.
type VerifyFixItem struct {
	ID         string `json:"id"`
	Lens       string `json:"lens"`
	Severity   string `json:"severity"`
	EntryPoint string `json:"entry_point,omitempty"`
	Summary    string `json:"summary"`
}

// DeltaContext carries Round 2+ incremental delta state and <verify_fixes> items into prompt/token construction.
type DeltaContext struct {
	BaseDiffSHA256   string
	RoundNumber      int
	DeltaMode        bool
	DeltaFiles       []string
	FullChangedFiles []string
	VerifyFixes      []VerifyFixItem
	Warnings         []string
}

// NextRoundNumber derives the monotonic next audit round number from prior HMAC-verified claims.
// Legacy tokens with RoundNumber==0 are treated as Round 1; negative or >=MaxAuditRoundNumber fail closed.
func NextRoundNumber(prior *EvalTokenClaims) (int, error) {
	if prior == nil {
		return 1, nil
	}
	base := prior.RoundNumber
	if base == 0 {
		base = 1
	}
	if base < 0 || base >= MaxAuditRoundNumber {
		return 0, ErrEvalTokenInvalid
	}
	return base + 1, nil
}

// WorkingSnapshotKey uniquely isolates a cached working-tree snapshot by token, worktree, session, and scope.
type WorkingSnapshotKey struct {
	TokenID        string
	RepoRootSHA256 string
	SessionID      string
	Scope          string
}

// WorkingDiffSnapshot records bounded file hashes and Round 1 truncation metadata for delta computation.
type WorkingDiffSnapshot struct {
	Key             WorkingSnapshotKey
	TargetSHA256    string
	FileHashes      map[string]string
	TruncatedFiles  []string
	HashCapExceeded bool
	HasUnsafeFile   bool
	CreatedAt       time.Time
}

// WorkingDiffSnapshotCache is a thread-safe bounded ring (max 64 entries, 60m TTL) storing
// only file SHA-256 digests (zero raw file contents in RAM).
type WorkingDiffSnapshotCache struct {
	mu      sync.RWMutex
	maxSize int
	ttl     time.Duration
	entries map[WorkingSnapshotKey]*WorkingDiffSnapshot
	order   []WorkingSnapshotKey
}

// NewWorkingDiffSnapshotCache creates a bounded snapshot cache with maxSize entries and ttl expiry.
func NewWorkingDiffSnapshotCache(maxSize int, ttl time.Duration) *WorkingDiffSnapshotCache {
	if maxSize <= 0 {
		maxSize = MaxSnapshotCacheEntries
	}
	if ttl <= 0 {
		ttl = DefaultDeltaLineageTTL
	}
	return &WorkingDiffSnapshotCache{
		maxSize: maxSize,
		ttl:     ttl,
		entries: make(map[WorkingSnapshotKey]*WorkingDiffSnapshot, maxSize),
		order:   make([]WorkingSnapshotKey, 0, maxSize),
	}
}

// Put stores a working-tree snapshot, pruning expired entries and evicting the oldest if at capacity.
func (c *WorkingDiffSnapshotCache) Put(snap *WorkingDiffSnapshot, now time.Time) {
	if c == nil || snap == nil || snap.Key.TokenID == "" || snap.Key.RepoRootSHA256 == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	c.pruneExpiredLocked(now)
	if _, exists := c.entries[snap.Key]; exists {
		c.entries[snap.Key] = snap
		return
	}
	for len(c.order) >= c.maxSize {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
	c.entries[snap.Key] = snap
	c.order = append(c.order, snap.Key)
}

// Get retrieves an unexpired snapshot matching exact (TokenID, RepoRootSHA256, SessionID, Scope).
func (c *WorkingDiffSnapshotCache) Get(key WorkingSnapshotKey, now time.Time) (*WorkingDiffSnapshot, bool) {
	if c == nil || key.TokenID == "" || key.RepoRootSHA256 == "" {
		return nil, false
	}
	c.mu.RLock()
	snap, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || snap == nil {
		return nil, false
	}
	if now.Sub(snap.CreatedAt) > c.ttl {
		return nil, false
	}
	return snap, true
}

func (c *WorkingDiffSnapshotCache) pruneExpiredLocked(now time.Time) {
	if len(c.order) == 0 {
		return
	}
	kept := c.order[:0]
	for _, k := range c.order {
		snap, ok := c.entries[k]
		if !ok || snap == nil || now.Sub(snap.CreatedAt) > c.ttl {
			delete(c.entries, k)
			continue
		}
		kept = append(kept, k)
	}
	c.order = kept
}

// HashWorkingTreeFiles safely hashes up to MaxSnapshotFiles relative paths under repoRoot using
// os.OpenRoot + root.Lstat + build-tagged Unix O_NONBLOCK + post-open Mode().IsRegular() +
// io.LimitReader(MaxRawGitDiffBytes). Non-regular or oversized entries record sentinelUnsafeOrOversized,
// ENOENT entries record sentinelDeletedFile, and >512 files sets hashCapExceeded=true fail-closed.
func HashWorkingTreeFiles(repoRoot string, relPaths []string) (hashes map[string]string, hashCapExceeded bool, hasUnsafe bool, err error) {
	cleanPaths, err := validateRelativeGitPaths(relPaths)
	if err != nil {
		return nil, false, true, err
	}
	// Deduplicate cleaned paths while preserving order.
	seen := make(map[string]bool, len(cleanPaths))
	unique := make([]string, 0, len(cleanPaths))
	for _, p := range cleanPaths {
		if !seen[p] {
			seen[p] = true
			unique = append(unique, p)
		}
	}
	if len(unique) > MaxSnapshotFiles {
		return nil, true, false, nil
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, false, true, fmt.Errorf("open root for snapshot hashing: %w", err)
	}
	defer root.Close()

	hashes = make(map[string]string, len(unique))
	for _, rel := range unique {
		digest, unsafe := hashSingleRootFile(root, rel)
		hashes[rel] = digest
		if unsafe {
			hasUnsafe = true
		}
	}
	return hashes, false, hasUnsafe, nil
}

func hashSingleRootFile(root *os.Root, rel string) (string, bool) {
	info, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sentinelDeletedFile, false
		}
		return sentinelUnsafeOrOversized, true
	}
	if !info.Mode().IsRegular() || info.Size() > MaxRawGitDiffBytes {
		return sentinelUnsafeOrOversized, true
	}

	f, err := openRootRegularNoBlock(root, rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sentinelDeletedFile, false
		}
		return sentinelUnsafeOrOversized, true
	}
	defer f.Close()

	fInfo, err := f.Stat()
	if err != nil || !fInfo.Mode().IsRegular() || fInfo.Size() > MaxRawGitDiffBytes {
		return sentinelUnsafeOrOversized, true
	}

	h := sha256.New()
	_, _ = fmt.Fprintf(h, "mode:%04o\x00", fInfo.Mode().Perm())
	n, err := io.Copy(h, io.LimitReader(f, MaxRawGitDiffBytes+1))
	if err != nil || n > MaxRawGitDiffBytes {
		return sentinelUnsafeOrOversized, true
	}
	return hex.EncodeToString(h.Sum(nil)), false
}

// VerifyDeltaTokenIntegrityAndTTL checks HMAC signature, strict XOR claims, and maxAge (60m)
// up front before running git diff so forged or expired tokens fail fast with zero subprocess tax.
func (e *DefaultHostEvaluator) VerifyDeltaTokenIntegrityAndTTL(evalToken string, maxAge time.Duration) (*EvalTokenClaims, error) {
	claims, err := e.verifySignatureAndDecode(evalToken)
	if err != nil {
		return nil, err
	}
	if maxAge <= 0 {
		maxAge = DefaultDeltaLineageTTL
	}
	now := e.now()
	if claims.IssuedAt.IsZero() || now.Sub(claims.IssuedAt) > maxAge || claims.IssuedAt.After(now.Add(time.Minute)) {
		return nil, ErrEvalTokenExpired
	}
	return claims, nil
}

// VerifyDeltaLineageToken verifies HMAC integrity, strict XOR claims, maxAge (up to 60m),
// and exact (Project, Scope, RepoRootSHA256, SessionID) lineage binding WITHOUT consuming
// the single-use submit replay cache.
func (e *DefaultHostEvaluator) VerifyDeltaLineageToken(evalToken, expectedProject, expectedScope, expectedRepoRootSHA, expectedSessionID string, maxAge time.Duration) (*EvalTokenClaims, error) {
	claims, err := e.VerifyDeltaTokenIntegrityAndTTL(evalToken, maxAge)
	if err != nil {
		return nil, err
	}

	normProj := strings.TrimSpace(expectedProject)
	if normProj == "" {
		normProj = "default"
	}
	if claims.Project != normProj {
		return nil, fmt.Errorf("%w: delta lineage project mismatch", ErrEvalTokenInvalid)
	}
	if strings.TrimSpace(claims.Scope) != strings.TrimSpace(expectedScope) {
		return nil, fmt.Errorf("%w: delta lineage scope mismatch", ErrEvalTokenInvalid)
	}
	if claims.RepoRootSHA256 == "" || expectedRepoRootSHA == "" || claims.RepoRootSHA256 != expectedRepoRootSHA {
		return nil, fmt.Errorf("%w: delta lineage worktree mismatch", ErrEvalTokenSessionMismatch)
	}
	if strings.TrimSpace(claims.SessionID) != strings.TrimSpace(expectedSessionID) {
		return nil, fmt.Errorf("%w: delta lineage session mismatch", ErrEvalTokenSessionMismatch)
	}
	return claims, nil
}

// LensesCoveredByPrior reports whether every requested Round 2 lens was already audited in priorClaims.
// If a Round 2 request introduces lenses not covered by Round 1 (e.g. R1 ran drift-auditor only and R2
// requests security-architect/red-team), callers must fail closed to a full diff audit.
func LensesCoveredByPrior(requested []string, prior *EvalTokenClaims) bool {
	if prior == nil || len(requested) == 0 {
		return false
	}
	covered := make(map[string]bool)
	for _, l := range prior.ActiveLenses() {
		if norm := strings.ToLower(strings.TrimSpace(l)); norm != "" {
			covered[norm] = true
		}
	}
	for _, r := range requested {
		norm := strings.ToLower(strings.TrimSpace(r))
		if norm == "" || !covered[norm] {
			return false
		}
	}
	return true
}

// RecordWorkingSnapshot stores a working-tree file hash snapshot keyed to the issued token claims.
func (e *DefaultHostEvaluator) RecordWorkingSnapshot(claims *EvalTokenClaims, repoRoot string, changedFiles, truncatedFiles []string) {
	if e == nil || e.snapshotCache == nil || claims == nil || claims.TokenID == "" || claims.RepoRootSHA256 == "" {
		return
	}
	if claims.DiffMode != "working" || strings.TrimSpace(repoRoot) == "" {
		return
	}
	hashes, capExceeded, hasUnsafe, err := HashWorkingTreeFiles(repoRoot, changedFiles)
	if err != nil {
		capExceeded = false
		hasUnsafe = true
		hashes = nil
	}
	truncCopy := make([]string, len(truncatedFiles))
	copy(truncCopy, truncatedFiles)

	key := WorkingSnapshotKey{
		TokenID:        claims.TokenID,
		RepoRootSHA256: claims.RepoRootSHA256,
		SessionID:      strings.TrimSpace(claims.SessionID),
		Scope:          strings.TrimSpace(claims.Scope),
	}
	e.snapshotCache.Put(&WorkingDiffSnapshot{
		Key:             key,
		TargetSHA256:    claims.TargetSHA256,
		FileHashes:      hashes,
		TruncatedFiles:  truncCopy,
		HashCapExceeded: capExceeded,
		HasUnsafeFile:   hasUnsafe,
		CreatedAt:       e.now(),
	}, e.now())
}

// ComputeDeltaFiles compares the current working tree (including currentTruncated files such as
// untracked #13+ or 2 MiB overflow sentinels) against the prior round's cached snapshot.
// Returns (deltaFiles, allCurrentFiles, fallbackFull, warning). Fail-closed: sets fallbackFull=true
// whenever the prior snapshot is missing/expired, HashCapExceeded/HasUnsafeFile is set, synthetic
// truncation sentinels exist in prior OR current rounds, deltaFiles is empty, or >50% of current
// files changed.
func (e *DefaultHostEvaluator) ComputeDeltaFiles(priorClaims *EvalTokenClaims, repoRoot string, currentChanged, currentTruncated, explicitFilePaths []string) ([]string, []string, bool, string) {
	if e == nil || e.snapshotCache == nil || priorClaims == nil {
		return nil, currentChanged, true, "delta_fallback_full_diff"
	}
	key := WorkingSnapshotKey{
		TokenID:        priorClaims.TokenID,
		RepoRootSHA256: priorClaims.RepoRootSHA256,
		SessionID:      strings.TrimSpace(priorClaims.SessionID),
		Scope:          strings.TrimSpace(priorClaims.Scope),
	}
	prior, ok := e.snapshotCache.Get(key, e.now())
	if !ok || prior == nil || prior.HashCapExceeded || prior.HasUnsafeFile {
		return nil, currentChanged, true, "delta_fallback_full_diff"
	}

	// Validate prior and current truncated file lists; any synthetic "<...>" sentinel (e.g.
	// <raw_git_diff_exceeded_2MiB>) forces immediate fail-closed full-diff fallback.
	carryoverTruncated, hasSentinel := extractRealTruncatedPaths(prior.TruncatedFiles)
	if hasSentinel {
		return nil, currentChanged, true, "delta_fallback_full_diff"
	}
	currTruncReal, currHasSentinel := extractRealTruncatedPaths(currentTruncated)
	if currHasSentinel {
		return nil, currentChanged, true, "delta_fallback_full_diff"
	}

	// Union currentChanged + current real truncated paths (e.g. untracked #13+) so every dirty
	// working-tree file is hashed, compared, and tracked into Round 2 -> Round 3 snapshots.
	seenAll := make(map[string]bool, len(currentChanged)+len(currTruncReal))
	allCurrent := make([]string, 0, len(currentChanged)+len(currTruncReal))
	for _, raw := range append(append([]string(nil), currentChanged...), currTruncReal...) {
		cleanSlice, cErr := validateRelativeGitPaths([]string{raw})
		if cErr != nil || len(cleanSlice) == 0 {
			return nil, currentChanged, true, "delta_fallback_full_diff"
		}
		cf := cleanSlice[0]
		if !seenAll[cf] {
			seenAll[cf] = true
			allCurrent = append(allCurrent, cf)
		}
	}

	currHashes, currCapExceeded, currUnsafe, err := HashWorkingTreeFiles(repoRoot, allCurrent)
	if err != nil || currCapExceeded || currUnsafe {
		return nil, allCurrent, true, "delta_fallback_full_diff"
	}

	seenDelta := make(map[string]bool)
	var deltaFiles []string
	addDelta := func(p string) {
		if p != "" && !seenDelta[p] {
			seenDelta[p] = true
			deltaFiles = append(deltaFiles, p)
		}
	}

	// 1. Any currently dirty file (changed or newly truncated untracked) whose hash/mode differs from Round 1.
	for _, cf := range allCurrent {
		priorHash, existed := prior.FileHashes[cf]
		currHash := currHashes[cf]
		if !existed || priorHash != currHash {
			addDelta(cf)
		}
	}

	// 2. Carry over Round 1 truncated files so they can never vanish silently in Round 2.
	for _, tf := range carryoverTruncated {
		addDelta(tf)
	}

	// 3. Merge explicit caller file_paths (re-validated fail-closed).
	if len(explicitFilePaths) > 0 {
		cleanExplicit, eErr := validateRelativeGitPaths(explicitFilePaths)
		if eErr != nil {
			return nil, allCurrent, true, "delta_fallback_full_diff"
		}
		for _, ep := range cleanExplicit {
			addDelta(ep)
		}
	}

	// 4. Fail-closed full-diff fallback if nothing narrowed or >50% of dirty files are in delta.
	if len(deltaFiles) == 0 || (len(allCurrent) > 0 && len(deltaFiles)*2 > len(allCurrent)) {
		return nil, allCurrent, true, "delta_fallback_full_diff"
	}

	return deltaFiles, allCurrent, false, ""
}

func extractRealTruncatedPaths(list []string) ([]string, bool) {
	if len(list) == 0 {
		return nil, false
	}
	var rawPaths []string
	for _, tf := range list {
		trimmed := strings.TrimSpace(tf)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "<") {
			return nil, true
		}
		rawPaths = append(rawPaths, trimmed)
	}
	if len(rawPaths) == 0 {
		return nil, false
	}
	cleaned, err := validateRelativeGitPaths(rawPaths)
	if err != nil {
		return nil, true
	}
	return cleaned, false
}

// CollectVerifyFixes loads up to MaxVerifyFixIDsInClaims (12) open working-tree observations
// matching the prior round's exact (scope, repo_root_sha256, obsSessionID, target_sha256)
// for sanitized <verify_fixes> injection and HMAC claims.VerifyFixIDs binding.
func CollectVerifyFixes(ctx context.Context, mgr *brain.Manager, priorClaims *EvalTokenClaims, callerSessionID string) []VerifyFixItem {
	if mgr == nil || mgr.Store() == nil || priorClaims == nil || priorClaims.TargetSHA256 == "" || priorClaims.RepoRootSHA256 == "" {
		return nil
	}

	obsSessionID := normalizeObsSessionID(priorClaims.SessionID, callerSessionID)
	var nodes []*brain.MemoryNode
	var err error
	if scopedStore, ok := mgr.Store().(storage.ScopedObservationStore); ok {
		nodes, err = scopedStore.ListObservationsScoped(ctx, obsSessionID, priorClaims.Scope, "", "open", "", 256)
	} else {
		nodes, err = mgr.ListObservations(ctx, obsSessionID, "", "open", "", 256)
	}
	if err != nil || len(nodes) == 0 {
		return nil
	}

	var matched []*brain.MemoryNode
	for _, n := range nodes {
		if n == nil || !n.Derived || n.Status != "open" || n.Metadata == nil {
			continue
		}
		if strings.TrimSpace(n.Scope) != strings.TrimSpace(priorClaims.Scope) {
			continue
		}
		if n.Metadata["input_kind"] != "git_diff" {
			continue
		}
		if n.Metadata["diff_mode"] != priorClaims.DiffMode {
			continue
		}
		if n.Metadata["target_sha256"] != priorClaims.TargetSHA256 {
			continue
		}
		if n.Metadata["repo_root_sha256"] != priorClaims.RepoRootSHA256 {
			continue
		}
		matched = append(matched, n)
	}
	if len(matched) == 0 {
		return nil
	}

	// Prioritize highest severity first, then newest.
	sort.Slice(matched, func(i, j int) bool {
		ri, rj := severityRank(matched[i].Severity), severityRank(matched[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return matched[i].CreatedAt.After(matched[j].CreatedAt)
	})
	if len(matched) > MaxVerifyFixIDsInClaims {
		matched = matched[:MaxVerifyFixIDsInClaims]
	}

	items := make([]VerifyFixItem, 0, len(matched))
	for _, n := range matched {
		summary := firstLineOrFull(n.Content)
		summary = sanitizeVerifyFixField(summary, MaxVerifyFixChars)
		entryPoint := sanitizeVerifyFixField(n.Metadata["entry_point"], 160)
		items = append(items, VerifyFixItem{
			ID:         n.ID,
			Lens:       strings.ToLower(strings.TrimSpace(n.SourceLens)),
			Severity:   strings.ToLower(strings.TrimSpace(n.Severity)),
			EntryPoint: entryPoint,
			Summary:    summary,
		})
	}
	return items
}

func firstLineOrFull(s string) string {
	trimmed := strings.TrimSpace(s)
	if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
		return strings.TrimSpace(trimmed[:idx])
	}
	return trimmed
}

func sanitizeVerifyFixField(raw string, maxChars int) string {
	clean := strings.TrimSpace(sanitizeRunes(raw))
	if clean == "" {
		return ""
	}
	if secRes, err := security.SanitizeMemory(clean); err == nil {
		clean = secRes.SanitizedText
	} else {
		clean = "[REDACTED_PRIVATE_KEY]"
	}
	clean = escapeXMLContent(clean)
	if maxChars > 0 {
		runes := []rune(clean)
		if len(runes) > maxChars {
			clean = string(runes[:maxChars]) + "..."
		}
	}
	return clean
}

func extractVerifyFixIDs(items []VerifyFixItem) []string {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		id := strings.TrimSpace(it.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
		if len(ids) >= MaxVerifyFixIDsInClaims {
			break
		}
	}
	return ids
}
