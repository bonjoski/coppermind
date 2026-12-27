package maintain

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/hook"
	"github.com/bonjoski/coppermind/pkg/memguard"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/security"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

const (
	// DefaultInboxOlderThan is the default age threshold for --prune-inbox.
	DefaultInboxOlderThan = 14 * 24 * time.Hour
	// DefaultCommitTTL is the default age threshold for --consolidate-commits.
	DefaultCommitTTL = 30 * 24 * time.Hour

	maxConsolidateSummaryChars = 4000
	maxDryRunPreviewEntries    = 100
)

var (
	hexCommitSHARe    = regexp.MustCompile(`^[0-9a-fA-F]{40,64}$`)
	nonScopeSegCharRe = regexp.MustCompile(`[^a-z0-9._-]+`)
)

// Options configures a coppermind maintain execution.
type Options struct {
	Project            string
	VaultDir           string
	RepoDir            string
	OrgScope           string
	DryRun             bool
	SealLegacyUnhashed bool
	BackfillScopes     bool
	PruneInbox         bool
	InboxOlderThan     time.Duration
	ConsolidateCommits bool
	CommitTTL          time.Duration
	UnquarantineSigned bool
	Now                time.Time
}

// ScopeBackfillEntry previews or records a scope inference assignment.
type ScopeBackfillEntry struct {
	ID        string `json:"id"`
	SessionID string `json:"session_id"`
	Category  string `json:"category"`
	NewScope  string `json:"new_scope"`
}

// AmbiguousScopeEntry records a scope='' node left untouched due to ambiguous provenance.
type AmbiguousScopeEntry struct {
	ID        string `json:"id"`
	SessionID string `json:"session_id"`
	Category  string `json:"category"`
	Reason    string `json:"reason"`
}

// ConsolidationClusterReport summarizes one (scope, iso_week) episodic commit rollup.
type ConsolidationClusterReport struct {
	Scope       string `json:"scope"`
	ISOWeek     string `json:"iso_week"`
	CommitCount int    `json:"commit_count"`
	SummaryID   string `json:"summary_id,omitempty"`
}

// UnquarantineSkipped records why a quarantined_observations node remained quarantined.
type UnquarantineSkipped struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// Report summarizes planned or applied vault maintenance results.
type Report struct {
	Project string `json:"project,omitempty"`
	DryRun  bool   `json:"dry_run"`

	// --seal-legacy-unhashed
	LegacySessionsSealed int                        `json:"legacy_sessions_sealed,omitempty"`
	LegacyRowsSealed     int                        `json:"legacy_rows_sealed,omitempty"`
	LegacySealPreviews   []sqlite.LegacySealPreview `json:"legacy_seal_previews,omitempty"`

	// --backfill-scopes
	ScopesEvaluated int                   `json:"scopes_evaluated,omitempty"`
	ScopesUpdated   int                   `json:"scopes_updated,omitempty"`
	ScopePreviews   []ScopeBackfillEntry  `json:"scope_previews,omitempty"`
	AmbiguousCount  int                   `json:"ambiguous_count,omitempty"`
	AmbiguousScopes []AmbiguousScopeEntry `json:"ambiguous_scopes,omitempty"`

	// --prune-inbox
	InboxEvaluated        int `json:"inbox_evaluated,omitempty"`
	InboxPruned           int `json:"inbox_pruned,omitempty"`
	InboxPrunedByAge      int `json:"inbox_pruned_by_age,omitempty"`
	InboxPrunedByPreAudit int `json:"inbox_pruned_by_pre_audit,omitempty"`

	// --consolidate-commits
	CommitsEvaluated      int                          `json:"commits_evaluated,omitempty"`
	CommitsConsolidated   int                          `json:"commits_consolidated,omitempty"`
	ConsolidationClusters []ConsolidationClusterReport `json:"consolidation_clusters,omitempty"`
	SupersessionsRecorded int                          `json:"supersessions_recorded,omitempty"`

	// --unquarantine-signed
	QuarantinedEvaluated int                   `json:"quarantined_evaluated,omitempty"`
	UnquarantinedCount   int                   `json:"unquarantined_count,omitempty"`
	UnquarantinedIDs     []string              `json:"unquarantined_ids,omitempty"`
	UnquarantineSkipped  []UnquarantineSkipped `json:"unquarantine_skipped,omitempty"`

	// Merkle post-check
	MerkleSessionsChecked int  `json:"merkle_sessions_checked,omitempty"`
	MerkleIntact          bool `json:"merkle_intact"`
}

func normalizeOptions(opts Options) (Options, error) {
	if opts.InboxOlderThan <= 0 {
		opts.InboxOlderThan = DefaultInboxOlderThan
	}
	if opts.CommitTTL <= 0 {
		opts.CommitTTL = DefaultCommitTTL
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if strings.TrimSpace(opts.OrgScope) != "" {
		normOrg, err := scope.Normalize(opts.OrgScope)
		if err != nil {
			return opts, fmt.Errorf("invalid --org-scope: %w", err)
		}
		if strings.Contains(normOrg, "/") {
			return opts, fmt.Errorf("invalid --org-scope %q: expected single top-level org segment", opts.OrgScope)
		}
		opts.OrgScope = normOrg
	}
	if !opts.SealLegacyUnhashed && !opts.BackfillScopes && !opts.PruneInbox && !opts.ConsolidateCommits && !opts.UnquarantineSigned {
		opts.BackfillScopes = true
		opts.PruneInbox = true
		opts.ConsolidateCommits = true
		opts.UnquarantineSigned = true
	}
	return opts, nil
}

// RunFromDBPath executes safe vault maintenance against a local SQLite database path.
// In DryRun mode, it opens strictly via ?mode=ro&_pragma=query_only(ON) (zero DB writes).
// In mutating mode (!DryRun), it acquires .maintain.lock non-blockingly before opening the store.
func RunFromDBPath(ctx context.Context, dbPath string, embedder brain.Embedder, opts Options) (*Report, error) {
	var err error
	opts, err = normalizeOptions(opts)
	if err != nil {
		return nil, err
	}

	_, _, _, dbExists, sidecarErr := project.VerifySafeSQLiteSidecars(dbPath)
	if sidecarErr != nil {
		return nil, sidecarErr
	}

	if opts.DryRun {
		if !dbExists {
			return &Report{
				Project:      opts.Project,
				DryRun:       true,
				MerkleIntact: true,
			}, nil
		}
		roDB, oErr := sql.Open("sqlite", project.ReadOnlyURI(dbPath, false))
		if oErr != nil {
			return nil, fmt.Errorf("open read-only vault: %w", oErr)
		}
		defer roDB.Close()
		return runMaintenance(ctx, nil, nil, roDB, dbPath, opts)
	}

	dbDir := filepath.Dir(dbPath)
	if strings.TrimSpace(opts.VaultDir) != "" && filepath.Clean(opts.VaultDir) != filepath.Clean(dbDir) {
		return nil, fmt.Errorf("vault directory %q does not match database directory %q", opts.VaultDir, dbDir)
	}
	lock, lErr := AcquireLock(dbDir)
	if lErr != nil {
		return nil, lErr
	}
	defer func() { _ = lock.Release() }()

	store, sErr := sqlite.NewSQLiteStore(dbPath)
	if sErr != nil {
		return nil, fmt.Errorf("open vault store: %w", sErr)
	}
	defer store.Close()

	if embedder == nil {
		embedder = embedding.NewEmbedderFromEnv()
	}
	mgr := brain.NewManager(store, embedder, scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	return runMaintenance(ctx, mgr, store, store.DB(), dbPath, opts)
}

// RunWithStore executes safe vault maintenance against an already-opened SQLiteStore.
// When DryRun is false, acquires .maintain.lock on the store's directory (when file-backed).
func RunWithStore(ctx context.Context, mgr *brain.Manager, store *sqlite.SQLiteStore, opts Options) (*Report, error) {
	if store == nil {
		return nil, fmt.Errorf("sqlite store is required")
	}
	var err error
	opts, err = normalizeOptions(opts)
	if err != nil {
		return nil, err
	}

	if !opts.DryRun {
		vaultDir := strings.TrimSpace(opts.VaultDir)
		dbp := store.DBPath()
		if dbp != "" && dbp != ":memory:" && !strings.HasPrefix(dbp, "file:") {
			dbDir := filepath.Dir(dbp)
			if vaultDir != "" && filepath.Clean(vaultDir) != filepath.Clean(dbDir) {
				return nil, fmt.Errorf("vault directory %q does not match database directory %q", vaultDir, dbDir)
			}
			vaultDir = dbDir
		}
		if vaultDir != "" {
			lock, lErr := AcquireLock(vaultDir)
			if lErr != nil {
				return nil, lErr
			}
			defer func() { _ = lock.Release() }()
		}
	}

	return runMaintenance(ctx, mgr, store, store.DB(), store.DBPath(), opts)
}

func runMaintenance(ctx context.Context, mgr *brain.Manager, store *sqlite.SQLiteStore, db *sql.DB, dbPath string, opts Options) (*Report, error) {
	rep := &Report{
		Project: opts.Project,
		DryRun:  opts.DryRun,
	}

	var repoIdx *repoIndex
	if opts.BackfillScopes || opts.PruneInbox || opts.UnquarantineSigned {
		_, _, indexedRoots, _ := sqlite.QueryScopeInferenceMaps(ctx, db)
		repoIdx = buildRepoIndex(ctx, opts.RepoDir, indexedRoots)
	}

	if opts.SealLegacyUnhashed {
		if err := executeSealLegacyUnhashed(ctx, store, db, dbPath, opts, rep); err != nil {
			return nil, err
		}
	}

	var dryRunBackfilledScopes map[string]string
	if opts.BackfillScopes {
		var err error
		dryRunBackfilledScopes, err = executeBackfillScopes(ctx, store, db, repoIdx, opts, rep)
		if err != nil {
			return nil, err
		}
	}
	if opts.PruneInbox {
		if err := executePruneInbox(ctx, store, db, repoIdx, opts, rep); err != nil {
			return nil, err
		}
	}
	if opts.ConsolidateCommits {
		if err := executeConsolidateCommits(ctx, mgr, store, db, opts, dryRunBackfilledScopes, rep); err != nil {
			return nil, err
		}
	}
	if opts.UnquarantineSigned {
		if err := executeUnquarantineSigned(ctx, store, db, repoIdx, opts, rep); err != nil {
			return nil, err
		}
	}

	if !opts.DryRun && store != nil {
		sessions, sErr := store.ListDistinctSessions(ctx)
		if sErr != nil {
			return nil, fmt.Errorf("list sessions for Merkle verification: %w", sErr)
		}
		for _, sess := range sessions {
			intact, _, badID, vErr := store.VerifySessionChain(ctx, sess)
			rep.MerkleSessionsChecked++
			if vErr != nil || !intact {
				rep.MerkleIntact = false
				return rep, fmt.Errorf("post-maintain Merkle verification failed for session %q (node=%s): %v", sess, badID, vErr)
			}
		}
		rep.MerkleIntact = true
	}

	return rep, nil
}

// --- 0. --seal-legacy-unhashed ---

func executeSealLegacyUnhashed(ctx context.Context, store *sqlite.SQLiteStore, db *sql.DB, dbPath string, opts Options, rep *Report) error {
	if opts.DryRun || store == nil {
		sessions, rows, previews, err := sqlite.PreviewLegacyUnhashed(ctx, db, dbPath)
		if err != nil {
			return err
		}
		rep.LegacySessionsSealed = sessions
		rep.LegacyRowsSealed = rows
		rep.LegacySealPreviews = previews
		return nil
	}
	sessions, rows, previews, err := store.SealLegacyUnhashedTx(ctx)
	if err != nil {
		return err
	}
	rep.LegacySessionsSealed = sessions
	rep.LegacyRowsSealed = rows
	rep.LegacySealPreviews = previews
	return nil
}

// --- 1. --backfill-scopes ---

func isOrgWideDocCategory(category string) bool {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "accepted-rfc", "knowledge-base", "ecosystem-architecture", "rfc", "adr":
		return true
	default:
		return false
	}
}

func sanitizeRepoSegment(repoName string) string {
	seg := strings.ToLower(strings.TrimSpace(repoName))
	seg = nonScopeSegCharRe.ReplaceAllString(seg, "-")
	seg = strings.TrimLeft(seg, "._-")
	seg = strings.TrimRight(seg, ".-_")
	if len(seg) > scope.MaxSegmentLength {
		seg = seg[:scope.MaxSegmentLength]
	}
	if seg == "" || seg == "unknown" || seg == "unscoped" {
		return ""
	}
	return seg
}

func inferOrgPrefix(opts Options, orgCounts map[string]int, repoToScope map[string]string, repoIdx *repoIndex) string {
	if opts.OrgScope != "" {
		return opts.OrgScope
	}
	orgKeys := make([]string, 0, len(orgCounts))
	for org := range orgCounts {
		orgKeys = append(orgKeys, org)
	}
	sort.Strings(orgKeys)

	bestOrg := ""
	bestCount := 0
	tie := false
	for _, org := range orgKeys {
		cnt := orgCounts[org]
		if cnt > bestCount {
			bestOrg = org
			bestCount = cnt
			tie = false
		} else if cnt == bestCount && cnt > 0 {
			tie = true
		}
	}
	if tie {
		return ""
	}
	if bestOrg != "" {
		return bestOrg
	}

	// Deterministic fallback across sorted repoToScope keys, then sorted repoIdx.roots.
	repoKeys := make([]string, 0, len(repoToScope))
	for k := range repoToScope {
		repoKeys = append(repoKeys, k)
	}
	sort.Strings(repoKeys)
	for _, k := range repoKeys {
		sc := repoToScope[k]
		if sc != "" && !strings.HasPrefix(sc, "unscoped/") {
			return strings.SplitN(sc, "/", 2)[0]
		}
	}
	if repoIdx != nil {
		sortedRoots := append([]string(nil), repoIdx.roots...)
		sort.Strings(sortedRoots)
		for _, root := range sortedRoots {
			if sc, err := scope.ResolveFromDir(root, root); err == nil && sc != "" && !strings.HasPrefix(sc, "unscoped/") {
				return strings.SplitN(sc, "/", 2)[0]
			}
		}
	}
	return ""
}

func executeBackfillScopes(ctx context.Context, store *sqlite.SQLiteStore, db *sql.DB, repoIdx *repoIndex, opts Options, rep *Report) (map[string]string, error) {
	orgCounts, repoToScope, _, err := sqlite.QueryScopeInferenceMaps(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("query scope inference maps: %w", err)
	}
	if repoIdx != nil {
		repoNames := make([]string, 0, len(repoIdx.byName))
		for k := range repoIdx.byName {
			repoNames = append(repoNames, k)
		}
		sort.Strings(repoNames)
		for _, repoName := range repoNames {
			if _, exists := repoToScope[repoName]; exists {
				continue
			}
			root := repoIdx.byName[repoName]
			if sc, sErr := scope.ResolveFromDir(root, root); sErr == nil && sc != "" && !strings.HasPrefix(sc, "unscoped/") {
				repoToScope[repoName] = sc
			}
		}
	}
	orgPrefix := inferOrgPrefix(opts, orgCounts, repoToScope, repoIdx)

	candidates, err := sqlite.QueryScopeBackfillCandidates(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("query scope backfill candidates: %w", err)
	}
	rep.ScopesEvaluated = len(candidates)

	parentIDSet := make(map[string]struct{})
	for _, n := range candidates {
		for _, pid := range n.ParentIDs {
			if pid != "" {
				parentIDSet[pid] = struct{}{}
			}
		}
	}
	var parentIDList []string
	for pid := range parentIDSet {
		parentIDList = append(parentIDList, pid)
	}
	parentScopes, err := sqlite.QueryMemoryScopesByID(ctx, db, parentIDList)
	if err != nil {
		return nil, fmt.Errorf("query parent scopes: %w", err)
	}

	inferredByID := make(map[string]string)
	updatesBySession := make(map[string][]sqlite.ScopeUpdate)

	inferForNode := func(n *brain.MemoryNode) (string, string) {
		if n.Scope != "" {
			return "", ""
		}
		if isOrgWideDocCategory(n.Category) {
			if orgPrefix != "" {
				return orgPrefix, ""
			}
			return "", "no_org_prefix_for_org_doc"
		}

		gitRepo := ""
		if n.Metadata != nil {
			gitRepo = strings.TrimSpace(n.Metadata["git_repo"])
		}
		if gitRepo == "" && n.Category == "git_commit" && n.SessionID != "" && n.SessionID != "default" {
			if _, known := repoToScope[strings.ToLower(n.SessionID)]; known {
				gitRepo = n.SessionID
			}
		}
		if gitRepo != "" {
			lowRepo := strings.ToLower(gitRepo)
			if sc, ok := repoToScope[lowRepo]; ok && sc != "" {
				return sc, ""
			}
			if strings.Contains(gitRepo, "/") {
				if norm, nErr := scope.Normalize(gitRepo); nErr == nil && scope.Depth(norm) >= 2 && !strings.HasPrefix(norm, "unscoped/") {
					if orgPrefix != "" && strings.HasPrefix(norm, orgPrefix+"/") {
						return norm, ""
					}
				}
			}
			if seg := sanitizeRepoSegment(gitRepo); seg != "" && orgPrefix != "" {
				if norm, nErr := scope.Normalize(orgPrefix + "/" + seg); nErr == nil {
					return norm, ""
				}
			}
			return "", "ambiguous_repo_without_org_prefix"
		}

		if n.Derived && len(n.ParentIDs) > 0 {
			uniqueScope := ""
			consistent := true
			for _, pid := range n.ParentIDs {
				ps := parentScopes[pid]
				if ps == "" {
					ps = inferredByID[pid]
				}
				if ps == "" {
					consistent = false
					break
				}
				if uniqueScope == "" {
					uniqueScope = ps
				} else if uniqueScope != ps {
					consistent = false
					break
				}
			}
			if consistent && uniqueScope != "" {
				return uniqueScope, ""
			}
		}

		return "", "no_explicit_repo_or_org_marker"
	}

	var secondPass []*brain.MemoryNode
	recordUpdate := func(n *brain.MemoryNode, newScope string) {
		inferredByID[n.ID] = newScope
		updatesBySession[n.SessionID] = append(updatesBySession[n.SessionID], sqlite.ScopeUpdate{
			ID:        n.ID,
			SessionID: n.SessionID,
			NewScope:  newScope,
		})
		if len(rep.ScopePreviews) < maxDryRunPreviewEntries {
			rep.ScopePreviews = append(rep.ScopePreviews, ScopeBackfillEntry{
				ID:        n.ID,
				SessionID: n.SessionID,
				Category:  n.Category,
				NewScope:  newScope,
			})
		}
	}
	recordAmbiguous := func(n *brain.MemoryNode, reason string) {
		rep.AmbiguousCount++
		if len(rep.AmbiguousScopes) < maxDryRunPreviewEntries {
			rep.AmbiguousScopes = append(rep.AmbiguousScopes, AmbiguousScopeEntry{
				ID:        n.ID,
				SessionID: n.SessionID,
				Category:  n.Category,
				Reason:    reason,
			})
		}
	}

	for _, n := range candidates {
		if n.Derived && len(n.ParentIDs) > 0 && (n.Metadata == nil || strings.TrimSpace(n.Metadata["git_repo"]) == "") {
			secondPass = append(secondPass, n)
			continue
		}
		sc, reason := inferForNode(n)
		if sc != "" {
			recordUpdate(n, sc)
		} else {
			recordAmbiguous(n, reason)
		}
	}
	for _, n := range secondPass {
		sc, reason := inferForNode(n)
		if sc != "" {
			recordUpdate(n, sc)
		} else {
			recordAmbiguous(n, reason)
		}
	}

	plannedCount := len(inferredByID)
	if opts.DryRun {
		rep.ScopesUpdated = plannedCount
		return inferredByID, nil
	}
	if plannedCount == 0 {
		return inferredByID, nil
	}
	updated, err := store.ApplyScopeBackfillTx(ctx, updatesBySession)
	if err != nil {
		return nil, err
	}
	rep.ScopesUpdated = updated
	return inferredByID, nil
}

// --- 2. --prune-inbox ---

func executePruneInbox(ctx context.Context, store *sqlite.SQLiteStore, db *sql.DB, repoIdx *repoIndex, opts Options, rep *Report) error {
	tickets, err := sqlite.QueryPendingInboxTickets(ctx, db)
	if err != nil {
		return fmt.Errorf("query pending inbox tickets: %w", err)
	}
	rep.InboxEvaluated = len(tickets)
	if len(tickets) == 0 {
		return nil
	}

	cutoff := opts.Now.Add(-opts.InboxOlderThan)
	var dismissIDs []string

	for _, t := range tickets {
		if t.CreatedAt.Before(cutoff) {
			dismissIDs = append(dismissIDs, t.ID)
			rep.InboxPrunedByAge++
			continue
		}
		sha := strings.TrimSpace(t.CommitSHA)
		if !hexCommitSHARe.MatchString(sha) || repoIdx == nil || strings.TrimSpace(t.RepoName) == "" {
			continue
		}
		_, st := repoIdx.findForRepoAndCommit(ctx, t.RepoName, sha)
		// Strict fail-closed: only dismiss pending tickets when signed Gate 2 lenses passed with exact "=0".
		if st.Signed && st.Gate2ZeroFindings {
			dismissIDs = append(dismissIDs, t.ID)
			rep.InboxPrunedByPreAudit++
		}
	}

	if opts.DryRun {
		rep.InboxPruned = len(dismissIDs)
		return nil
	}
	if len(dismissIDs) == 0 {
		return nil
	}
	pruned, err := store.DismissPendingInboxTickets(ctx, dismissIDs)
	if err != nil {
		return err
	}
	rep.InboxPruned = pruned
	return nil
}

// --- 3. --consolidate-commits ---

func isProtectedAuthorityTier(tier string) bool {
	parsed := authz.ParseAuthorityTier(tier)
	switch parsed {
	case authz.Tier0Sovereign, authz.Tier1Architecture, authz.Tier2Product, authz.Tier2MentorCapsule:
		return true
	default:
		up := strings.ToUpper(strings.TrimSpace(tier))
		return strings.HasPrefix(up, "TIER_0") || strings.HasPrefix(up, "TIER_1") || strings.HasPrefix(up, "TIER_2")
	}
}

type commitClusterKey struct {
	Scope   string
	ISOWeek string
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func buildConsolidationSummaryContent(sc, isoWeek string, nodes []*brain.MemoryNode) string {
	scopeLabel := sc
	if scopeLabel == "" {
		scopeLabel = "vault-global"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "[CONSOLIDATED COMMITS %s | scope=%s | count=%d]\n", isoWeek, scopeLabel, len(nodes))
	for i, n := range nodes {
		repo := ""
		sha := ""
		branch := ""
		if n.Metadata != nil {
			repo = n.Metadata["git_repo"]
			sha = n.Metadata["git_commit"]
			branch = n.Metadata["git_branch"]
		}
		if len(sha) > 10 {
			sha = sha[:10]
		}
		firstLine := strings.TrimSpace(strings.SplitN(n.Content, "\n", 2)[0])
		firstLine = truncateRunes(firstLine, 140)
		line := fmt.Sprintf("- %s (%s/%s): %s\n", sha, repo, branch, firstLine)
		if secRes, sErr := security.SanitizeMemory(line); sErr == nil {
			line = secRes.SanitizedText
		} else {
			line = fmt.Sprintf("- %s (%s/%s): %s\n", sha, repo, branch, security.RedactionLabel(sErr))
		}
		line, _ = security.SanitizeXMLDelimiters(line)
		if sb.Len()+len(line) > maxConsolidateSummaryChars {
			fmt.Fprintf(&sb, "... (+%d more commits in %s)\n", len(nodes)-i, isoWeek)
			break
		}
		sb.WriteString(line)
	}
	out := strings.TrimSpace(sb.String())
	if secRes, sErr := security.SanitizeMemory(out); sErr == nil {
		out = secRes.SanitizedText
	}
	out, _ = security.SanitizeXMLDelimiters(out)
	return out
}

func newMaintainID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func executeConsolidateCommits(
	ctx context.Context,
	mgr *brain.Manager,
	store *sqlite.SQLiteStore,
	db *sql.DB,
	opts Options,
	dryRunBackfilledScopes map[string]string,
	rep *Report,
) error {
	cutoff := opts.Now.Add(-opts.CommitTTL)
	candidates, err := sqlite.QueryConsolidatableCommits(ctx, db, cutoff)
	if err != nil {
		return fmt.Errorf("query consolidatable commits: %w", err)
	}

	clusters := make(map[commitClusterKey][]*brain.MemoryNode)
	for _, n := range candidates {
		// Fail-closed authority, provenance & access invariants: never modify/supersede TIER_0/1/2,
		// untrusted provenance, or accessed nodes.
		if n.Category != "git_commit" || n.Derived || n.AccessCount != 0 ||
			n.Provenance != brain.ProvenanceLocalWorkspace || isProtectedAuthorityTier(n.AuthorityTier) {
			continue
		}
		effScope := n.Scope
		if opts.DryRun && effScope == "" && dryRunBackfilledScopes != nil {
			if sc, ok := dryRunBackfilledScopes[n.ID]; ok {
				effScope = sc
			}
		}
		year, week := n.CreatedAt.UTC().ISOWeek()
		key := commitClusterKey{
			Scope:   effScope,
			ISOWeek: fmt.Sprintf("%04d-W%02d", year, week),
		}
		clusters[key] = append(clusters[key], n)
		rep.CommitsEvaluated++
	}

	if len(clusters) == 0 {
		return nil
	}

	keys := make([]commitClusterKey, 0, len(clusters))
	for k := range clusters {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Scope != keys[j].Scope {
			return keys[i].Scope < keys[j].Scope
		}
		return keys[i].ISOWeek < keys[j].ISOWeek
	})

	det := memguard.NewDetector()
	preflight := memguard.NewPreFlightSanitizer()

	for _, k := range keys {
		group := clusters[k]
		if len(group) == 0 {
			continue
		}
		if opts.DryRun {
			rep.CommitsConsolidated += len(group)
			rep.SupersessionsRecorded += len(group)
			rep.ConsolidationClusters = append(rep.ConsolidationClusters, ConsolidationClusterReport{
				Scope:       k.Scope,
				ISOWeek:     k.ISOWeek,
				CommitCount: len(group),
			})
			continue
		}

		content := buildConsolidationSummaryContent(k.Scope, k.ISOWeek, group)
		normRes := memguard.Normalize(content)
		if normRes.StrippedRunes > 0 || len(normRes.DecodedPayloads) > 0 {
			return fmt.Errorf("consolidation summary for (%s, %s) blocked by memguard cloaking check", k.Scope, k.ISOWeek)
		}
		if dRes := det.ScanNormalized(content, normRes); dRes.IsInjected || len(dRes.MatchedRuleIDs) > 0 {
			return fmt.Errorf("consolidation summary for (%s, %s) blocked by injection detector (%s)", k.Scope, k.ISOWeek, strings.Join(dRes.MatchedRuleIDs, ","))
		}
		if pRes := preflight.Sanitize(normRes.Cleaned); pRes.TotalNeutralized > 0 {
			content = pRes.Cleaned
		}
		if tRes, tErr := security.InspectCognitiveThreats(content); tErr != nil || tRes.IsCritical {
			return fmt.Errorf("consolidation summary for (%s, %s) blocked by cognitive firewall", k.Scope, k.ISOWeek)
		}

		vec, vErr := mgr.Embedder().Embed(ctx, content)
		if vErr != nil {
			return fmt.Errorf("embed consolidated commit summary (%s, %s): %w", k.Scope, k.ISOWeek, vErr)
		}

		targetIDs := make([]string, len(group))
		for i, n := range group {
			targetIDs[i] = n.ID
		}

		scopeLabel := k.Scope
		if scopeLabel == "" {
			scopeLabel = "vault-global"
		}
		rationale := fmt.Sprintf("Consolidated %d untouched (access_count=0) git_commit nodes older than %s for (%s, %s)",
			len(group), opts.CommitTTL.Round(time.Hour), scopeLabel, k.ISOWeek)

		contentSum := sha512.Sum512([]byte(content))
		summaryID := newMaintainID("mem")
		summaryNode := &brain.MemoryNode{
			ID:              summaryID,
			SessionID:       "default",
			Category:        "learning",
			Content:         content,
			Vector:          vec,
			Provenance:      brain.ProvenanceLocalWorkspace,
			CreatedAt:       opts.Now,
			UpdatedAt:       opts.Now,
			Derived:         true,
			SourceLens:      "maintain",
			ParentIDs:       targetIDs,
			Status:          "resolved",
			AuthorityTier:   "TIER_3_DERIVED",
			LifecycleStatus: string(authz.StatusProposed),
			AuthorIdentity:  "coppermind-maintain",
			AuthorRole:      "consolidator",
			SupersedesID:    targetIDs[0],
			Rationale:       rationale,
			AdvisoryRef:     "maintain:consolidate-commits",
			EmbeddingModel:  mgr.EmbedderModelName(),
			EmbeddingDim:    len(vec),
			ContentSHA256:   hex.EncodeToString(contentSum[:]),
			Scope:           k.Scope,
			Metadata: map[string]string{
				"consolidated": "true",
				"iso_week":     k.ISOWeek,
				"commit_count": strconv.Itoa(len(group)),
			},
		}

		if err := mgr.Validator().ValidateNodeForStorage(ctx, summaryNode); err != nil {
			return fmt.Errorf("summary validation failed for (%s, %s): %w", k.Scope, k.ISOWeek, err)
		}

		superseded, err := store.ApplyCommitConsolidationCluster(
			ctx,
			summaryNode,
			targetIDs,
			rationale,
			"maintain:consolidate-commits",
			"coppermind-maintain",
			"consolidator",
		)
		if err != nil {
			return err
		}
		rep.CommitsConsolidated += superseded
		rep.SupersessionsRecorded += superseded
		rep.ConsolidationClusters = append(rep.ConsolidationClusters, ConsolidationClusterReport{
			Scope:       k.Scope,
			ISOWeek:     k.ISOWeek,
			CommitCount: superseded,
			SummaryID:   summaryNode.ID,
		})
	}
	return nil
}

// --- 4. --unquarantine-signed ---

func hasCleanProvenanceForUnquarantine(n *brain.MemoryNode) bool {
	if n == nil {
		return false
	}
	switch n.Provenance {
	case brain.ProvenanceLocalWorkspace, brain.ProvenanceSharedDoc:
	default:
		return false
	}
	if n.Metadata == nil {
		return false
	}
	if strings.EqualFold(n.Metadata["git_third_party"], "true") {
		return false
	}
	if strings.EqualFold(n.Metadata["source"], "external") || strings.EqualFold(n.Metadata["source"], "git_diff") {
		return false
	}
	return true
}

func hasZeroInjectionMarkers(content string) (bool, string) {
	if strings.TrimSpace(content) == "" {
		return false, "empty_content"
	}
	if err := security.CheckPrivateKeyBlock(content); err != nil {
		return false, "private_key_block_detected"
	}
	normRes := memguard.Normalize(content)
	if normRes.StrippedRunes > 0 || len(normRes.DecodedPayloads) > 0 {
		return false, "cloaked_unicode_or_encoded_payload"
	}
	det := memguard.NewDetector().ScanNormalized(content, normRes)
	if det.IsInjected || len(det.MatchedRuleIDs) > 0 {
		return false, "memguard_injection_rules:" + strings.Join(det.MatchedRuleIDs, ",")
	}
	if secRes, secErr := security.SanitizeMemory(normRes.Cleaned); secErr != nil || secRes.RedactedCount > 0 {
		return false, "secret_or_credential_detected"
	}
	for _, target := range []string{content, normRes.Cleaned} {
		threatRes, err := security.InspectCognitiveThreats(target)
		if err != nil || threatRes.IsCritical || len(threatRes.Flags) > 0 {
			return false, "cognitive_threat_markers"
		}
		sanRes := memguard.NewPreFlightSanitizer().Sanitize(target)
		if sanRes.TotalNeutralized > 0 {
			return false, "residual_delimiter_or_pivot_markers"
		}
	}
	return true, ""
}

func metadataHasZeroInjectionMarkers(meta map[string]string) (bool, string) {
	if len(meta) == 0 {
		return true, ""
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		val := strings.TrimSpace(meta[k])
		if val == "" {
			continue
		}
		if k == "integrity_digest" || k == "memguard_taint" || k == "memguard_decision" || k == "memguard_rules" {
			continue
		}
		if clean, reason := hasZeroInjectionMarkers(val); !clean {
			return false, "metadata_" + k + ":" + reason
		}
	}
	return true, ""
}

func contentMatchesVerifiedCommit(content, commitSHA string, st hook.CommitTrailerStatus) bool {
	if !strings.HasPrefix(content, "Git commit "+commitSHA+" on branch '") {
		return false
	}
	firstLine := strings.SplitN(content, "\n", 2)[0]
	if st.Author != "" && !strings.Contains(firstLine, " by "+st.Author+":") {
		return false
	}
	if st.Subject != "" {
		subj := st.Subject
		if secRes, err := security.SanitizeMemory(subj); err == nil {
			subj = secRes.SanitizedText
		}
		if !strings.Contains(firstLine, subj) {
			return false
		}
	}
	return true
}

func executeUnquarantineSigned(ctx context.Context, store *sqlite.SQLiteStore, db *sql.DB, repoIdx *repoIndex, opts Options, rep *Report) error {
	candidates, err := sqlite.QueryQuarantinedObservations(ctx, db)
	if err != nil {
		return fmt.Errorf("query quarantined observations: %w", err)
	}
	rep.QuarantinedEvaluated = len(candidates)
	if len(candidates) == 0 {
		return nil
	}

	updatesBySession := make(map[string][]*brain.MemoryNode)
	var eligibleIDs []string

	for _, n := range candidates {
		if !hasCleanProvenanceForUnquarantine(n) {
			rep.UnquarantineSkipped = append(rep.UnquarantineSkipped, UnquarantineSkipped{ID: n.ID, Reason: "untrusted_provenance"})
			continue
		}
		commitSHA := strings.TrimSpace(n.Metadata["git_commit"])
		repoName := strings.TrimSpace(n.Metadata["git_repo"])
		if !hexCommitSHARe.MatchString(commitSHA) || repoName == "" {
			rep.UnquarantineSkipped = append(rep.UnquarantineSkipped, UnquarantineSkipped{ID: n.ID, Reason: "missing_git_commit_metadata"})
			continue
		}
		if repoIdx == nil {
			rep.UnquarantineSkipped = append(rep.UnquarantineSkipped, UnquarantineSkipped{ID: n.ID, Reason: "local_repo_not_found"})
			continue
		}
		repoRoot, st := repoIdx.findForRepoAndCommit(ctx, repoName, commitSHA)
		if repoRoot == "" || !st.CommitExists {
			rep.UnquarantineSkipped = append(rep.UnquarantineSkipped, UnquarantineSkipped{ID: n.ID, Reason: "local_repo_or_commit_not_found"})
			continue
		}
		if !st.Signed {
			rep.UnquarantineSkipped = append(rep.UnquarantineSkipped, UnquarantineSkipped{ID: n.ID, Reason: fmt.Sprintf("commit_signature_unverified(%q)", st.SigStatus)})
			continue
		}
		if !contentMatchesVerifiedCommit(n.Content, commitSHA, st) {
			rep.UnquarantineSkipped = append(rep.UnquarantineSkipped, UnquarantineSkipped{ID: n.ID, Reason: "content_mismatch_against_verified_commit"})
			continue
		}
		if clean, reason := hasZeroInjectionMarkers(n.Content); !clean {
			rep.UnquarantineSkipped = append(rep.UnquarantineSkipped, UnquarantineSkipped{ID: n.ID, Reason: reason})
			continue
		}
		if cleanMeta, metaReason := metadataHasZeroInjectionMarkers(n.Metadata); !cleanMeta {
			rep.UnquarantineSkipped = append(rep.UnquarantineSkipped, UnquarantineSkipped{ID: n.ID, Reason: metaReason})
			continue
		}

		eligibleIDs = append(eligibleIDs, n.ID)
		if opts.DryRun {
			continue
		}

		// Strictly restore as TIER_3_EPISODIC git_commit (never trusting metadata category overrides)
		// while preserving all original quarantine audit metadata.
		restored := *n
		restored.Category = "git_commit"
		restored.LifecycleStatus = string(authz.StatusActive)
		restored.AuthorityTier = authz.TierName3Episodic
		restored.Derived = false
		restored.Provenance = brain.ProvenanceLocalWorkspace

		newMeta := make(map[string]string, len(n.Metadata)+6)
		for k, v := range n.Metadata {
			newMeta[k] = v
		}
		newMeta["quarantined"] = "false"
		newMeta["unquarantined_at"] = opts.Now.UTC().Format(time.RFC3339)
		newMeta["unquarantined_reason"] = "verified_signed_commit_clean"
		newMeta["unquarantined_sig"] = st.SigStatus
		newMeta["memguard_taint"] = string(brain.ProvenanceLocalWorkspace)
		newMeta["integrity_digest"] = brain.ComputeIntegrityDigest(string(brain.ProvenanceLocalWorkspace), n.Content)
		restored.Metadata = newMeta

		updatesBySession[n.SessionID] = append(updatesBySession[n.SessionID], &restored)
	}

	if opts.DryRun {
		rep.UnquarantinedCount = len(eligibleIDs)
		rep.UnquarantinedIDs = eligibleIDs
		return nil
	}
	if len(eligibleIDs) == 0 {
		return nil
	}

	restoredCount, err := store.ApplyUnquarantineBySession(ctx, updatesBySession)
	if err != nil {
		return err
	}
	rep.UnquarantinedCount = restoredCount
	rep.UnquarantinedIDs = eligibleIDs
	return nil
}

// --- Local Git Repo Discovery Helper ---

type repoIndex struct {
	roots  []string
	byName map[string]string
	cache  map[string]hook.CommitTrailerStatus
}

func buildRepoIndex(ctx context.Context, explicitRepo string, indexedRoots []string) *repoIndex {
	idx := &repoIndex{
		byName: make(map[string]string),
		cache:  make(map[string]hook.CommitTrailerStatus),
	}
	seenRoot := make(map[string]bool)
	addRoot := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			return
		}
		fi, err := os.Lstat(abs)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return
		}
		if seenRoot[abs] {
			return
		}
		seenRoot[abs] = true
		idx.roots = append(idx.roots, abs)
		base := strings.ToLower(filepath.Base(abs))
		if _, exists := idx.byName[base]; !exists {
			idx.byName[base] = abs
		}
	}

	if explicitRepo != "" {
		if root := hook.DetectGitRootSafe(ctx, explicitRepo); root != "" {
			addRoot(root)
		} else {
			addRoot(explicitRepo)
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		if root := hook.DetectGitRootSafe(ctx, cwd); root != "" {
			addRoot(root)
		}
	}
	for _, r := range indexedRoots {
		addRoot(r)
	}
	return idx
}

func isSafeSingleRepoName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsAny(name, `/\`)
}

func (idx *repoIndex) inspectCached(ctx context.Context, root, commitSHA string) hook.CommitTrailerStatus {
	key := root + "\x00" + commitSHA
	if st, ok := idx.cache[key]; ok {
		return st
	}
	st := hook.InspectSignedCommitTrailer(ctx, root, commitSHA)
	idx.cache[key] = st
	return st
}

// findForRepoAndCommit strictly resolves repoName to a local repository directory matching
// repoName (never falling back across unrelated repositories) and returns its cached commit status.
func (idx *repoIndex) findForRepoAndCommit(ctx context.Context, repoName, commitSHA string) (string, hook.CommitTrailerStatus) {
	if idx == nil || !hexCommitSHARe.MatchString(commitSHA) {
		return "", hook.CommitTrailerStatus{}
	}
	lowName := strings.ToLower(strings.TrimSpace(repoName))
	if lowName == "" {
		return "", hook.CommitTrailerStatus{}
	}

	if root, ok := idx.byName[lowName]; ok {
		st := idx.inspectCached(ctx, root, commitSHA)
		if st.CommitExists {
			return root, st
		}
	}
	if isSafeSingleRepoName(repoName) {
		for _, knownRoot := range idx.roots {
			candidate := filepath.Join(filepath.Dir(knownRoot), repoName)
			fi, err := os.Lstat(candidate)
			if err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir() {
				st := idx.inspectCached(ctx, candidate, commitSHA)
				if st.CommitExists {
					idx.byName[lowName] = candidate
					return candidate, st
				}
			}
		}
	}
	return "", hook.CommitTrailerStatus{}
}
