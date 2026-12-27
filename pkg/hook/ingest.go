package hook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

var nonScopeSegCharRe = regexp.MustCompile(`[^a-z0-9._-]+`)

// IsEphemeralTempRepo reports whether repoRoot resides inside an OS temporary directory
// (e.g., os.TempDir(), /tmp, /private/tmp, /var/folders, /private/var/folders) so live
// git post-commit hooks never pollute persistent user vaults with go test t.TempDir() fixtures.
func IsEphemeralTempRepo(repoRoot string) bool {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		return false
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return false
	}
	candidates := []string{filepath.Clean(abs)}
	if resolved, rErr := filepath.EvalSymlinks(abs); rErr == nil {
		candidates = append(candidates, filepath.Clean(resolved))
	}

	tempRoots := []string{
		filepath.Clean(os.TempDir()),
		"/tmp",
		"/private/tmp",
		"/var/folders",
		"/private/var/folders",
	}
	if resolvedTmp, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
		tempRoots = append(tempRoots, filepath.Clean(resolvedTmp))
	}

	for _, c := range candidates {
		cSlash := filepath.ToSlash(c)
		for _, root := range tempRoots {
			if root == "" || root == "." || root == "/" {
				continue
			}
			rSlash := strings.TrimSuffix(filepath.ToSlash(root), "/")
			if cSlash == rSlash || strings.HasPrefix(cSlash, rSlash+"/") {
				return true
			}
		}
	}
	return false
}

// resolveHookScope strictly binds git hook ingestion to the repository's own .coppermind.yaml
// (never allowing ambient COPPERMIND_SCOPE env vars to escalate commit diffs into org/ancestor scopes).
// Repositories without a .coppermind.yaml isolate under "unscoped/<repo>" instead of vault-global "".
func resolveHookScope(repoRoot, repoName string) (string, error) {
	resolvedScope, err := scope.ResolveFromDir(repoRoot, repoRoot)
	if err != nil {
		return "", err
	}
	if resolvedScope != "" {
		return resolvedScope, nil
	}

	seg := strings.ToLower(strings.TrimSpace(repoName))
	seg = nonScopeSegCharRe.ReplaceAllString(seg, "-")
	seg = strings.TrimLeft(seg, "._-")
	if len(seg) > scope.MaxSegmentLength {
		seg = seg[:scope.MaxSegmentLength]
	}
	if seg == "" {
		seg = "unknown"
	}
	candidate := "unscoped/" + seg
	norm, nErr := scope.Normalize(candidate)
	if nErr != nil {
		return "unscoped/unknown", nil
	}
	return norm, nil
}

const maxCommitDiffBytes = 12288

// IngestCommitResult summarizes a compiled, shell-free git commit ingestion run.
type IngestCommitResult struct {
	CommitSHA       string   `json:"commit_sha"`
	RepoName        string   `json:"repo_name"`
	BranchName      string   `json:"branch_name"`
	Scope           string   `json:"scope,omitempty"`
	MemoryID        string   `json:"memory_id"`
	Provenance      string   `json:"provenance"`
	TicketsQueued   int      `json:"tickets_queued"`
	MatchedLenses   []string `json:"matched_lenses,omitempty"`
	DiffQuarantine  bool     `json:"diff_quarantine,omitempty"`
	ResolvedWorking int64    `json:"resolved_working,omitempty"`
}

// IngestCommit captures HEAD commit metadata and bounded diff hunks via direct exec.Command
// (zero shell variable interpolation, immune to commit-message shell injection), verifies diff
// integrity via pkg/memguard, persists the episodic commit memory + graph edges, and enqueues
// zero-key pending lens review tickets when configured sink pre-filters match.
func IngestCommit(ctx context.Context, mgr *brain.Manager, repoRoot string, lensCfg *lenses.LensesConfig) (*IngestCommitResult, error) {
	if mgr == nil {
		return nil, fmt.Errorf("brain manager is required")
	}
	if strings.TrimSpace(repoRoot) == "" {
		top, err := runGit(ctx, "", "rev-parse", "--show-toplevel")
		if err != nil {
			return nil, fmt.Errorf("not inside a git repository: %w", err)
		}
		repoRoot = strings.TrimSpace(top)
	} else {
		// Always canonicalize subdirectory paths to the git toplevel so repo_root_sha256
		// matches ReadRepoGitDiff regardless of where IngestCommit is invoked.
		if top, err := runGit(ctx, repoRoot, "rev-parse", "--show-toplevel"); err == nil && strings.TrimSpace(top) != "" {
			repoRoot = strings.TrimSpace(top)
		}
	}

	commitSHA, err := runGit(ctx, repoRoot, "rev-parse", "HEAD")
	if err != nil || strings.TrimSpace(commitSHA) == "" {
		return nil, fmt.Errorf("failed reading HEAD commit: %w", err)
	}
	commitSHA = strings.TrimSpace(commitSHA)

	commitMsg, _ := runGit(ctx, repoRoot, "log", "-1", "--pretty=%s", commitSHA)
	commitTrailers, _ := runGit(ctx, repoRoot, "log", "-1", "--pretty=%(trailers:key=Coppermind-Lenses,valueonly)", commitSHA)
	commitAuthor, _ := runGit(ctx, repoRoot, "log", "-1", "--pretty=%an", commitSHA)
	sigValid := VerifyCommitSignatureSafe(ctx, repoRoot, commitSHA)
	branchName, _ := runGit(ctx, repoRoot, "rev-parse", "--abbrev-ref", "HEAD")
	diffFiles, err := runGit(ctx, repoRoot, "diff-tree", "--no-commit-id", "--name-status", "-r", commitSHA)
	if err != nil {
		return nil, fmt.Errorf("failed reading commit file list fail-closed: %w", err)
	}
	diffPatch, err := runGit(ctx, repoRoot, "show", "--no-ext-diff", "--no-textconv", "--no-color", "--unified=1", "--format=", commitSHA)
	if err != nil {
		return nil, fmt.Errorf("failed reading commit diff fail-closed: %w", err)
	}

	commitMsg = strings.TrimSpace(commitMsg)
	commitAuthor = strings.TrimSpace(commitAuthor)
	branchName = strings.TrimSpace(branchName)
	repoName := filepath.Base(repoRoot)

	if len(diffPatch) > maxCommitDiffBytes {
		diffPatch = diffPatch[:maxCommitDiffBytes]
	}

	authorRole := "developer"
	prov := brain.ProvenanceSharedDoc
	isSigned := false
	if sig := strings.TrimSpace(sigValid); sig == "G" || sig == "U" {
		authorRole = "architect"
		prov = brain.ProvenanceLocalWorkspace
		isSigned = true
	}
	var preAuditedLenses map[string]bool
	var zeroFindingLenses map[string]bool
	if isSigned {
		preAuditedLenses = parsePreAuditedLenses(commitTrailers)
		zeroFindingLenses = parseZeroFindingLenses(commitTrailers)
	}

	// 1. Embedded memguard episodic diff integrity gate (v0.6.0 RFC-2026-11-24-54 invariant)
	sanitizedDiff := ""
	if diffPatch != "" {
		verdict, valErr := mgr.Validator().VerifyGitDiff(ctx, repoName, diffPatch, commitAuthor, isSigned, repoName, commitSHA)
		if valErr != nil {
			return &IngestCommitResult{
				CommitSHA:      commitSHA,
				RepoName:       repoName,
				BranchName:     branchName,
				Provenance:     string(prov),
				DiffQuarantine: true,
			}, valErr
		}
		// Persist the validated, fixture-summarized diff content so signed security test fixtures
		// do not re-trigger quarantine inside mgr.Remember().
		if verdict != nil {
			sanitizedDiff = verdict.CleanedContent
		}
	}

	// Limit file list to 20 entries
	fileLines := strings.Split(strings.TrimSpace(diffFiles), "\n")
	if len(fileLines) > 20 {
		fileLines = fileLines[:20]
	}
	diffSummary := strings.Join(fileLines, "\n")

	content := fmt.Sprintf("Git commit %s on branch '%s' by %s: %s\nChanged files:\n%s",
		commitSHA, branchName, commitAuthor, commitMsg, diffSummary)
	if sanitizedDiff != "" {
		content += "\nDiff excerpt:\n" + sanitizedDiff
	}

	// Strictly resolve hierarchical scope from repo-confined .coppermind.yaml (ignores ambient
	// COPPERMIND_SCOPE env vars to prevent scope escalation; unscoped repos isolate to unscoped/<repo>).
	resolvedScope, scErr := resolveHookScope(repoRoot, repoName)
	if scErr != nil {
		return nil, fmt.Errorf("failed resolving commit scope for %s: %w", repoRoot, scErr)
	}

	node, err := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:      repoName,
		Scope:          resolvedScope,
		Category:       "git_commit",
		Content:        content,
		Provenance:     prov,
		AuthorIdentity: commitAuthor,
		AuthorRole:     authorRole,
		Metadata: map[string]string{
			"git_repo":   repoName,
			"git_branch": branchName,
			"git_commit": commitSHA,
		},
	})
	if err != nil {
		return nil, err
	}

	res := &IngestCommitResult{
		CommitSHA:  commitSHA,
		RepoName:   repoName,
		BranchName: branchName,
		Scope:      node.Scope,
		MemoryID:   node.ID,
		Provenance: string(prov),
	}

	// 2. Zero-cost lens pre-filter -> Pending Lens Review Inbox (zero API keys / zero Ollama needed!)
	if lensCfg == nil {
		lensCfg = lenses.DefaultConfig()
	}
	if inboxStore, ok := mgr.Store().(storage.InboxStore); ok && lensCfg != nil {
		gate2Passed := isSigned && allGate2LensesPassed(zeroFindingLenses)
		for i := range lensCfg.Lenses {
			lc := &lensCfg.Lenses[i]
			if lc.Name == "" {
				continue
			}
			_ = lc.Compile()
			if lc.PrefilterRegex != "" && !lc.MatchesPrefilter(content) {
				continue
			}
			// Only queue security/architecture/drift/red-team lenses with concrete prefilter hits
			if lc.PrefilterRegex == "" {
				continue
			}
			lowerLens := strings.ToLower(lc.Name)
			// Skip enqueuing duplicate post-commit ticket if this lens already passed pre-commit (non-degraded).
			if preAuditedLenses[lowerLens] {
				continue
			}
			// Suppress redundant post-commit devils-advocate/synthesizer tickets on cryptographically
			// signed commits where all 4 required Gate 2 lenses passed strictly with "=0".
			if gate2Passed && (lowerLens == "devils-advocate" || lowerLens == "synthesizer") {
				continue
			}
			summary := fmt.Sprintf("Commit %.8s (%s): %s", commitSHA, branchName, commitMsg)
			if len(summary) > 180 {
				summary = summary[:177] + "..."
			}
			if qErr := inboxStore.EnqueuePendingTicket(ctx, storage.PendingLensTicket{
				LensName:     lc.Name,
				CommitSHA:    commitSHA,
				MemoryID:     node.ID,
				RepoName:     repoName,
				BranchName:   branchName,
				Summary:      summary,
				Scope:        node.Scope,
				MatchedSinks: []string{lc.Name + "_prefilter"},
				Status:       "pending",
				CreatedAt:    time.Now(),
			}); qErr == nil {
				res.TicketsQueued++
				res.MatchedLenses = append(res.MatchedLenses, lc.Name)
			}
		}
	}

	// 3. On cryptographically signed commits with strict "=0" Coppermind-Lenses trailers, resolve
	// superseded pre-commit observations strictly for this committed worktree (repo_root_sha256).
	// If unstaged/untracked changes remain (or git status fails), restrict cleanup to pre_commit_staged.
	if isSigned && len(zeroFindingLenses) > 0 {
		res.ResolvedWorking = resolveSignedCommitWorkingObservations(ctx, mgr, repoRoot, node.Scope, zeroFindingLenses)
	}

	return res, nil
}

func resolveSignedCommitWorkingObservations(ctx context.Context, mgr *brain.Manager, repoRoot, targetScope string, zeroFindingLenses map[string]bool) int64 {
	if mgr == nil || mgr.Store() == nil || len(zeroFindingLenses) == 0 {
		return 0
	}
	resolver, ok := mgr.Store().(storage.WorkingObservationResolver)
	if !ok {
		return 0
	}
	repoRootSHA := lenses.ComputeRepoRootSHA256(repoRoot)
	if repoRootSHA == "" {
		return 0
	}
	lensList := make([]string, 0, len(zeroFindingLenses))
	for l := range zeroFindingLenses {
		lensList = append(lensList, l)
	}

	statusOut, sErr := runGit(ctx, repoRoot, "-c", "status.showUntrackedFiles=all", "status", "--porcelain", "-z", "--untracked-files=all")
	if sErr == nil && statusOut == "" {
		// Completely clean worktree: resolve both pre_commit_working and pre_commit_staged.
		resolved, rErr := resolver.ResolveWorkingObservations(ctx, storage.WorkingResolveFilter{
			Scope:          targetScope,
			RepoRootSHA256: repoRootSHA,
			Lenses:         lensList,
			AuditStages:    []string{lenses.AuditStagePreCommitWorking, lenses.AuditStagePreCommitStaged},
		})
		if rErr != nil {
			return 0
		}
		return resolved
	}

	// Always resolve pre_commit_staged on signed zero-finding commits.
	stagedResolved, _ := resolver.ResolveWorkingObservations(ctx, storage.WorkingResolveFilter{
		Scope:          targetScope,
		RepoRootSHA256: repoRootSHA,
		Lenses:         lensList,
		AuditStages:    []string{lenses.AuditStagePreCommitStaged},
	})
	if sErr != nil {
		// Git status failed -> fail closed (never touch pre_commit_working).
		return stagedResolved
	}

	// When unrelated untracked/dirty files exist, resolve pre_commit_working observations ONLY
	// if every normalized EntryPoint / linked file: edge is strictly inside HEAD files and NOT dirty.
	headOut, hErr := runGit(ctx, repoRoot, "diff-tree", "--root", "--no-commit-id", "--name-only", "-z", "-r", "HEAD")
	if hErr != nil {
		return stagedResolved
	}
	headSet := parseNameOnlyZPaths(headOut)
	if len(headSet) == 0 {
		return stagedResolved
	}
	dirtySet, dirtyDirs := parsePorcelainZPaths(statusOut)
	workingFilter := storage.WorkingResolveFilter{
		Scope:          targetScope,
		RepoRootSHA256: repoRootSHA,
		Lenses:         lensList,
		AuditStages:    []string{lenses.AuditStagePreCommitWorking},
	}
	candidates, lErr := resolver.ListWorkingObservations(ctx, workingFilter)
	if lErr != nil || len(candidates) == 0 {
		return stagedResolved
	}
	graphStore, _ := mgr.Store().(storage.GraphStore)
	var eligibleIDs []string
	for _, n := range candidates {
		if observationRefsSubsetOfCleanHead(ctx, graphStore, n, headSet, dirtySet, dirtyDirs) {
			eligibleIDs = append(eligibleIDs, n.ID)
		}
	}
	if len(eligibleIDs) == 0 {
		return stagedResolved
	}
	workingFilter.RestrictToIDs = true
	workingFilter.AllowedIDs = eligibleIDs
	workingResolved, _ := resolver.ResolveWorkingObservations(ctx, workingFilter)
	return stagedResolved + workingResolved
}

var requiredGate2Lenses = []string{
	"security-architect",
	"systems-architect",
	"drift-auditor",
	"red-team",
}

func allGate2LensesPassed(zeroFindingLenses map[string]bool) bool {
	for _, lens := range requiredGate2Lenses {
		if !zeroFindingLenses[lens] {
			return false
		}
	}
	return true
}

func parseNameOnlyZPaths(out string) map[string]bool {
	res := make(map[string]bool)
	for _, entry := range strings.Split(out, "\x00") {
		if norm := normalizeRepoRelPath(entry); norm != "" {
			res[norm] = true
		}
	}
	return res
}

func parsePorcelainZPaths(out string) (map[string]bool, []string) {
	dirty := make(map[string]bool)
	var dirs []string
	parts := strings.Split(out, "\x00")
	for i := 0; i < len(parts); i++ {
		entry := parts[i]
		if len(entry) < 4 {
			continue
		}
		x, y := entry[0], entry[1]
		p := entry[3:]
		addDirty := func(raw string) {
			if strings.HasSuffix(raw, "/") {
				if norm := normalizeRepoRelPath(strings.TrimSuffix(raw, "/")); norm != "" {
					dirs = append(dirs, norm+"/")
				}
				return
			}
			if norm := normalizeRepoRelPath(raw); norm != "" {
				dirty[norm] = true
			}
		}
		addDirty(p)
		if (x == 'R' || x == 'C' || y == 'R' || y == 'C') && i+1 < len(parts) {
			i++
			addDirty(parts[i])
		}
	}
	return dirty, dirs
}

func normalizeRepoRelPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	slash := strings.ReplaceAll(filepath.ToSlash(trimmed), "\\", "/")
	cleaned := path.Clean(slash)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return ""
	}
	return cleaned
}

var (
	reTrailingLineNote  = regexp.MustCompile(`\s+\(lines?\s+\d+(?:\s*[-,]\s*\d+)*\)$`)
	reLineFragmentSuf   = regexp.MustCompile(`^L\d+(?:-L?\d+)?$`)
	reLineColonSuf      = regexp.MustCompile(`^L?\d+(?:-L?\d+)?$`)
	reSymbolOrLineSuf   = regexp.MustCompile(`^(?:\(\*[A-Za-z_][A-Za-z0-9_]*\)\.)?[A-Za-z_][A-Za-z0-9_.]*(?::L?\d+(?:-L?\d+)?)?$`)
)

func extractEntryPointRefs(raw string) ([]string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, true
	}
	var segments []string
	var cur strings.Builder
	parenDepth := 0
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segments = append(segments, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		switch ch {
		case '(':
			parenDepth++
			cur.WriteByte(ch)
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			cur.WriteByte(ch)
		case '&':
			if parenDepth == 0 {
				flush()
				continue
			}
			cur.WriteByte(ch)
		case ',', ';':
			if parenDepth == 0 {
				flush()
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	flush()

	if len(segments) == 0 {
		return nil, false
	}
	refs := make([]string, 0, len(segments))
	for _, seg := range segments {
		// Strip ONLY strictly allowlisted trailing line notes like "(lines 10, 12)" or "(line 42)".
		// Any other parenthetical text fails closed so secondary file paths can never be hidden.
		if loc := reTrailingLineNote.FindStringIndex(seg); loc != nil {
			seg = strings.TrimSpace(seg[:loc[0]])
		}
		if strings.Contains(seg, " (") {
			return nil, false
		}
		filePart := seg
		if idx := strings.IndexAny(seg, ":#"); idx > 0 {
			sep := seg[idx]
			filePart = seg[:idx]
			suffix := seg[idx+1:]
			if suffix == "" {
				return nil, false
			}
			if sep == '#' {
				if !reLineFragmentSuf.MatchString(suffix) {
					return nil, false
				}
			} else if !reLineColonSuf.MatchString(suffix) && !reSymbolOrLineSuf.MatchString(suffix) {
				return nil, false
			}
		}
		if strings.ContainsAny(filePart, ":+#()") {
			return nil, false
		}
		norm := normalizeRepoRelPath(filePart)
		if norm == "" {
			return nil, false
		}
		refs = append(refs, norm)
	}
	return refs, true
}

func extractEntryPointFromContent(content string) string {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "entry point:") {
			return strings.TrimSpace(trimmed[len("entry point:"):])
		}
	}
	return ""
}

func observationRefsSubsetOfCleanHead(
	ctx context.Context,
	graphStore storage.GraphStore,
	n *brain.MemoryNode,
	headSet map[string]bool,
	dirtySet map[string]bool,
	dirtyDirs []string,
) bool {
	if n == nil || !n.Derived || n.Status != "open" {
		return false
	}
	var refs []string
	epRaw := ""
	if n.Metadata != nil {
		epRaw = strings.TrimSpace(n.Metadata["entry_point"])
	}
	if epRaw == "" {
		epRaw = extractEntryPointFromContent(n.Content)
	}
	if epRaw != "" {
		epRefs, ok := extractEntryPointRefs(epRaw)
		if !ok {
			return false
		}
		refs = append(refs, epRefs...)
	}
	if graphStore != nil {
		edges, err := graphStore.GetEdgesForNode(ctx, n.ID)
		if err != nil {
			// Fail closed if linked file: edges cannot be inspected.
			return false
		}
		for _, e := range edges {
			if strings.HasPrefix(e.TargetEntity, "file:") {
				norm := normalizeRepoRelPath(strings.TrimPrefix(e.TargetEntity, "file:"))
				if norm == "" {
					return false
				}
				refs = append(refs, norm)
			}
		}
	}
	if len(refs) == 0 {
		return false
	}
	for _, ref := range refs {
		if !headSet[ref] || dirtySet[ref] {
			return false
		}
		for dirtyPath := range dirtySet {
			if strings.HasPrefix(ref, dirtyPath+"/") {
				return false
			}
		}
		for _, dir := range dirtyDirs {
			if strings.HasPrefix(ref, dir) {
				return false
			}
		}
	}
	return true
}

var (
	rePreAuditedLens  = regexp.MustCompile(`(?i)\b(security-architect|systems-architect|drift-auditor|red-team|devils-advocate|synthesizer)\s*=\s*\d+\b`)
	reLensValueAssign = regexp.MustCompile(`(?i)\b(security-architect|systems-architect|drift-auditor|red-team|devils-advocate|synthesizer)\s*=\s*([^,\s;)]+)`)
)

// parsePreAuditedLenses extracts lens names that already passed pre-commit auditing from
// `Coppermind-Lenses:` Git commit trailers. Degraded-manual trailers are NOT treated as
// pre-audited so post-commit inbox follow-up still queues catch-up tickets.
func parsePreAuditedLenses(trailerText string) map[string]bool {
	out := make(map[string]bool)
	lower := strings.ToLower(trailerText)
	if strings.TrimSpace(lower) == "" || strings.Contains(lower, "degraded-manual") {
		return out
	}
	for _, m := range rePreAuditedLens.FindAllStringSubmatch(lower, -1) {
		if len(m) >= 2 {
			out[m[1]] = true
		}
	}
	return out
}

// parseZeroFindingLenses strictly parses all `lens=<value>` assignments in a signed
// `Coppermind-Lenses:` trailer and returns ONLY lenses whose every occurrence equals exact "0".
// Rejects degraded-manual, compound/malformed suffixes (e.g. "0+2h", "0:1h", "0c/1h/0m/0l"),
// and multi-trailer conflicts (e.g. "security-architect=5\nsecurity-architect=0") fail-closed.
func parseZeroFindingLenses(trailerText string) map[string]bool {
	out := make(map[string]bool)
	lower := strings.ToLower(trailerText)
	if strings.TrimSpace(lower) == "" || strings.Contains(lower, "degraded-manual") {
		return out
	}
	tainted := make(map[string]bool)
	for _, m := range reLensValueAssign.FindAllStringSubmatch(lower, -1) {
		if len(m) < 3 {
			continue
		}
		lensName := m[1]
		val := strings.TrimSpace(m[2])
		if val == "0" {
			if !tainted[lensName] {
				out[lensName] = true
			}
		} else {
			tainted[lensName] = true
			delete(out, lensName)
		}
	}
	return out
}

// VerifyCommitSignatureSafe verifies commitSHA signature status (%G?) ONLY after confirming
// no untrusted repo-local or worktree git config overrides gpg.*.program or allowedSignersFile.
// Fails closed ("") on any repo-local/worktree override or config scan error so malicious
// .git/config files can neither execute arbitrary gpg.program binaries nor forge GOODSIG status.
func VerifyCommitSignatureSafe(ctx context.Context, repoRoot, commitSHA string) string {
	if !hexCommitSHARe.MatchString(strings.TrimSpace(commitSHA)) {
		return ""
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	scanDir := repoRoot
	if scanDir == "" {
		scanDir = "."
	}
	scanCmd := exec.CommandContext(tctx, "git",
		"--no-pager",
		"-C", scanDir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath="+os.DevNull,
		"config", "--show-scope", "--includes", "--name-only", "--get-regexp",
		`^gpg(\..+)?\.`,
	)
	out, err := scanCmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			// Unexpected git config error -> fail closed as unsigned.
			return ""
		}
	} else {
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) == 0 {
				continue
			}
			scopeName := strings.ToLower(fields[0])
			// Allow ONLY host-owned global/system GPG configuration; reject local/worktree/command overrides.
			if scopeName != "global" && scopeName != "system" {
				return ""
			}
		}
	}

	verifyCmd := exec.CommandContext(tctx, "git",
		"--no-pager",
		"--no-replace-objects",
		"-C", scanDir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath="+os.DevNull,
		"-c", "core.quotepath=false",
		"-c", "protocol.ext.allow=never",
		"log", "-1", "--pretty=%G?", commitSHA, "--",
	)
	sigOut, sErr := verifyCmd.Output()
	if sErr != nil {
		return ""
	}
	return strings.TrimSpace(string(sigOut))
}

var hexCommitSHARe = regexp.MustCompile(`^[0-9a-fA-F]{40,64}$`)

// CommitTrailerStatus summarizes safe local commit existence, cryptographic signature
// verification, commit author/subject metadata, and non-degraded Gate 2 Coppermind-Lenses
// trailer coverage.
type CommitTrailerStatus struct {
	CommitExists      bool
	Signed            bool
	SigStatus         string
	Author            string
	Subject           string
	PreAudited4Lenses bool
	Gate2ZeroFindings bool
	PreAuditedLenses  map[string]bool
}

// DetectGitRootSafe resolves the git repository top-level directory for dir using hardened
// git invocation flags (disabling fsmonitor, hooks, and replace-objects).
func DetectGitRootSafe(ctx context.Context, dir string) string {
	out, err := runGit(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// InspectSignedCommitTrailer verifies commitSHA exists inside repoRoot, checks its
// cryptographic signature via VerifyCommitSignatureSafe, reads its author/subject, and
// strictly parses any non-degraded Coppermind-Lenses trailers. Fails closed on missing
// commits, bad SHAs, repo-local GPG overrides, or unsigned commits.
func InspectSignedCommitTrailer(ctx context.Context, repoRoot, commitSHA string) CommitTrailerStatus {
	sha := strings.TrimSpace(commitSHA)
	if !hexCommitSHARe.MatchString(sha) || strings.TrimSpace(repoRoot) == "" {
		return CommitTrailerStatus{}
	}
	if _, err := runGit(ctx, repoRoot, "cat-file", "-e", sha+"^{commit}"); err != nil {
		return CommitTrailerStatus{}
	}
	st := CommitTrailerStatus{CommitExists: true}
	sig := strings.TrimSpace(VerifyCommitSignatureSafe(ctx, repoRoot, sha))
	st.SigStatus = sig
	if sig != "G" && sig != "U" {
		return st
	}
	st.Signed = true

	rawMeta, err := runGit(ctx, repoRoot, "log", "-1", "--pretty=%an%x00%s%x00%(trailers:key=Coppermind-Lenses,valueonly)", sha, "--")
	if err != nil {
		return st
	}
	parts := strings.SplitN(rawMeta, "\x00", 3)
	if len(parts) >= 2 {
		st.Author = strings.TrimSpace(parts[0])
		st.Subject = strings.TrimSpace(parts[1])
	}
	trailers := ""
	if len(parts) == 3 {
		trailers = parts[2]
	}
	preAudited := parsePreAuditedLenses(trailers)
	zeroFindings := parseZeroFindingLenses(trailers)
	st.PreAuditedLenses = preAudited
	st.PreAudited4Lenses = allGate2LensesPassed(preAudited)
	st.Gate2ZeroFindings = allGate2LensesPassed(zeroFindings)
	return st
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hardened := []string{
		"--no-pager",
		"--no-replace-objects",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.quotepath=false",
		"-c", "diff.external=",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
		"-c", "log.showSignature=false",
		"-c", "gpg.program=",
		"-c", "gpg.openpgp.program=",
		"-c", "gpg.ssh.program=",
		"-c", "gpg.x509.program=",
		"-c", "protocol.ext.allow=never",
	}
	var hardenedEnv []string
	if lenses.GitSubcommandNeedsFilterNeutralization(args) {
		scanDir := dir
		if scanDir == "" {
			scanDir = "."
		}
		env, fkErr := lenses.DiscoverGitFilterNeutralizeEnv(tctx, scanDir)
		if fkErr != nil {
			return "", fmt.Errorf("failed scanning git filter config fail-closed: %w", fkErr)
		}
		hardenedEnv = env
	}
	fullArgs := append(hardened, args...)
	cmd := exec.CommandContext(tctx, "git", fullArgs...)
	if dir != "" {
		cmd.Dir = dir
	}
	if len(hardenedEnv) > 0 {
		cmd.Env = hardenedEnv
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}
