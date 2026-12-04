package hook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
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
	sigValid := verifyCommitSignatureSafe(ctx, repoRoot, commitSHA)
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
	if diffPatch != "" {
		if _, valErr := mgr.Validator().VerifyGitDiff(ctx, repoName, diffPatch, commitAuthor, isSigned, repoName, commitSHA); valErr != nil {
			return &IngestCommitResult{
				CommitSHA:      commitSHA,
				RepoName:       repoName,
				BranchName:     branchName,
				Provenance:     string(prov),
				DiffQuarantine: true,
			}, valErr
		}
	}

	// Sanitize bounded diff excerpt before persistence/pre-filtering
	sanitizedDiff := ""
	if diffPatch != "" {
		if secRes, sErr := security.SanitizeMemory(diffPatch); sErr == nil {
			sanitizedDiff = secRes.SanitizedText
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
			// Skip enqueuing duplicate post-commit ticket if this lens already passed pre-commit (non-degraded).
			if preAuditedLenses[strings.ToLower(lc.Name)] {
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
	stages := []string{lenses.AuditStagePreCommitStaged}
	if statusOut, sErr := runGit(ctx, repoRoot, "-c", "status.showUntrackedFiles=all", "status", "--porcelain", "--untracked-files=all"); sErr == nil && strings.TrimSpace(statusOut) == "" {
		stages = []string{lenses.AuditStagePreCommitWorking, lenses.AuditStagePreCommitStaged}
	}
	lensList := make([]string, 0, len(zeroFindingLenses))
	for l := range zeroFindingLenses {
		lensList = append(lensList, l)
	}
	resolved, rErr := resolver.ResolveWorkingObservations(ctx, storage.WorkingResolveFilter{
		Scope:          targetScope,
		RepoRootSHA256: repoRootSHA,
		Lenses:         lensList,
		AuditStages:    stages,
	})
	if rErr != nil {
		return 0
	}
	return resolved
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

// verifyCommitSignatureSafe verifies HEAD commit signature status (%G?) ONLY after confirming
// no untrusted repo-local or worktree git config overrides gpg.*.program or allowedSignersFile.
// Fails closed ("") on any repo-local/worktree override or config scan error so malicious
// .git/config files can neither execute arbitrary gpg.program binaries nor forge GOODSIG status.
func verifyCommitSignatureSafe(ctx context.Context, repoRoot, commitSHA string) string {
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
		"-C", scanDir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath="+os.DevNull,
		"-c", "core.quotepath=false",
		"-c", "protocol.ext.allow=never",
		"log", "-1", "--pretty=%G?", commitSHA,
	)
	sigOut, sErr := verifyCmd.Output()
	if sErr != nil {
		return ""
	}
	return strings.TrimSpace(string(sigOut))
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hardened := []string{
		"--no-pager",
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
