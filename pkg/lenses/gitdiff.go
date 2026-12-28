package lenses

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
)

const (
	// MaxRawGitDiffBytes caps raw git diff stdout read into memory (2 MiB fail-closed).
	MaxRawGitDiffBytes = 2 * 1024 * 1024
	// MaxUntrackedFileBytes caps each untracked source file excerpt included in working-tree diff mode.
	MaxUntrackedFileBytes = 4096
	// MaxLocalSiblingBytes caps each same-directory peer file excerpt for differential security checks.
	MaxLocalSiblingBytes = 1000
	// MaxLocalSiblings caps how many peer files are read from disk per audit.
	MaxLocalSiblings = 2
	// GitDiffTimeout bounds direct git execution.
	GitDiffTimeout = 10 * time.Second
)

var (
	// ErrInvalidDiffMode indicates an unsupported diff_mode parameter.
	ErrInvalidDiffMode = errors.New("invalid diff_mode (expected working, staged, or head)")
	// ErrUnsafeFilePath indicates a path traversal or flag-injection attempt in file_paths.
	ErrUnsafeFilePath = errors.New("unsafe file path rejected fail-closed")
)

// GitDiffResult captures prioritized real diff content read directly from a local git repository.
type GitDiffResult struct {
	RepoRoot       string   `json:"repo_root"`
	DiffMode       string   `json:"diff_mode"`
	DiffText       string   `json:"diff_text"`
	TotalDiffBytes int      `json:"total_diff_bytes"`
	ChangedFiles   []string `json:"changed_files,omitempty"`
	TruncatedFiles []string `json:"truncated_files,omitempty"`
	SkippedFiles   []string `json:"skipped_files,omitempty"`
}

// ReadRepoGitDiff reads a real unified git diff directly from repoPath with hardened git config flags
// (disabling fsmonitor, hooks, diff.external, textconv, pager, and ext protocol), filters noisy
// lockfiles/generated artifacts, prioritizes security/concurrency source hunks within
// MaxCandidateArtifactChars, and records all truncated/omitted files in TruncatedFiles.
func ReadRepoGitDiff(ctx context.Context, repoPath, diffMode string, filePaths []string) (*GitDiffResult, error) {
	trimmedRepo := strings.TrimSpace(repoPath)
	if trimmedRepo == "" {
		return nil, fmt.Errorf("repo_path is required")
	}
	absRepo, err := filepath.Abs(trimmedRepo)
	if err != nil {
		return nil, fmt.Errorf("invalid repo_path: %w", err)
	}
	resolvedRepo, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		return nil, fmt.Errorf("failed resolving repo_path: %w", err)
	}
	info, err := os.Stat(resolvedRepo)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("repo_path must be an existing directory")
	}

	mode := strings.ToLower(strings.TrimSpace(diffMode))
	if mode == "" {
		mode = "working"
	}
	if mode != "working" && mode != "staged" && mode != "head" {
		return nil, fmt.Errorf("%w: %q", ErrInvalidDiffMode, diffMode)
	}

	cleanPaths, err := validateRelativeGitPaths(filePaths)
	if err != nil {
		return nil, err
	}

	gitCtx, cancel := context.WithTimeout(ctx, GitDiffTimeout)
	defer cancel()

	topOut, _, err := runHardenedGit(gitCtx, resolvedRepo, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("repo_path is not a git repository: %w", err)
	}
	repoRoot := strings.TrimSpace(topOut)
	if evalTop, eErr := filepath.EvalSymlinks(repoRoot); eErr == nil {
		repoRoot = evalTop
	}

	var rawDiff string
	var rawTruncated bool
	var untrackedTruncated []string

	switch mode {
	case "staged":
		args := append([]string{"diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=3", "--"}, cleanPaths...)
		rawDiff, rawTruncated, err = runHardenedGit(gitCtx, repoRoot, args...)
		if err != nil {
			return nil, fmt.Errorf("git diff --cached failed: %w", err)
		}
	case "head":
		args := append([]string{"show", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=3", "--format=", "HEAD", "--"}, cleanPaths...)
		rawDiff, rawTruncated, err = runHardenedGit(gitCtx, repoRoot, args...)
		if err != nil {
			return nil, fmt.Errorf("git show HEAD failed: %w", err)
		}
	case "working":
		// Diff staged + unstaged against HEAD (fallback to index diff on unborn HEAD).
		hasHead := true
		if _, _, hErr := runHardenedGit(gitCtx, repoRoot, "rev-parse", "--verify", "HEAD"); hErr != nil {
			hasHead = false
		}
		if hasHead {
			args := append([]string{"diff", "HEAD", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=3", "--"}, cleanPaths...)
			rawDiff, rawTruncated, err = runHardenedGit(gitCtx, repoRoot, args...)
			if err != nil {
				return nil, fmt.Errorf("git diff HEAD failed: %w", err)
			}
		} else {
			stagedArgs := append([]string{"diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=3", "--"}, cleanPaths...)
			stagedOut, stTrunc, _ := runHardenedGit(gitCtx, repoRoot, stagedArgs...)
			unstagedArgs := append([]string{"diff", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=3", "--"}, cleanPaths...)
			unstagedOut, usTrunc, _ := runHardenedGit(gitCtx, repoRoot, unstagedArgs...)
			rawDiff = stagedOut + "\n" + unstagedOut
			rawTruncated = stTrunc || usTrunc
		}

		// Also include untracked non-ignored files prioritized by risk so newly added source files
		// are audited and any omitted/capped untracked files are explicitly reported in TruncatedFiles.
		untrackedArgs := append([]string{"ls-files", "--others", "--exclude-standard", "--"}, cleanPaths...)
		if untrackedOut, _, uErr := runHardenedGit(gitCtx, repoRoot, untrackedArgs...); uErr == nil {
			untrackedDiff, uTrunc := synthesizeUntrackedDiffs(repoRoot, strings.Split(strings.TrimSpace(untrackedOut), "\n"))
			untrackedTruncated = uTrunc
			if untrackedDiff != "" {
				if rawDiff != "" && !strings.HasSuffix(rawDiff, "\n") {
					rawDiff += "\n"
				}
				rawDiff += untrackedDiff
			}
		}
	}

	res := prioritizeGitDiff(repoRoot, mode, rawDiff, MaxCandidateArtifactChars)
	if rawTruncated {
		res.TruncatedFiles = appendUnique(res.TruncatedFiles, "<raw_git_diff_exceeded_2MiB>")
	}
	for _, tf := range untrackedTruncated {
		res.TruncatedFiles = appendUnique(res.TruncatedFiles, tf)
	}
	return res, nil
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

// ValidateRelativeGitPaths validates and cleans relative repository file paths fail-closed,
// rejecting flags, control characters, absolute paths, and parent-directory traversals.
func ValidateRelativeGitPaths(paths []string) ([]string, error) {
	return validateRelativeGitPaths(paths)
}

func validateRelativeGitPaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "-") || strings.ContainsAny(p, "\x00\r\n") {
			return nil, fmt.Errorf("%w: %q", ErrUnsafeFilePath, p)
		}
		if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
			return nil, fmt.Errorf("%w: absolute path %q", ErrUnsafeFilePath, p)
		}
		slash := filepath.ToSlash(p)
		cleaned := path.Clean(slash)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			return nil, fmt.Errorf("%w: traversal %q", ErrUnsafeFilePath, p)
		}
		out = append(out, cleaned)
	}
	return out, nil
}

// RunHardenedGit executes git directly (zero shell) with hardened config overrides blocking
// external diff/textconv/fsmonitor/hooks/filter/pager execution from untrusted .git/config files.
func RunHardenedGit(ctx context.Context, dir string, args ...string) (string, bool, error) {
	return runHardenedGit(ctx, dir, args...)
}

// runHardenedGit executes git directly (zero shell) with hardened config overrides blocking
// external diff/textconv/fsmonitor/hooks/filter/pager execution from untrusted .git/config files.
func runHardenedGit(ctx context.Context, dir string, args ...string) (string, bool, error) {
	baseArgs := []string{
		"--no-pager",
		"-C", dir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.quotepath=false",
		"-c", "core.sshCommand=false",
		"-c", "core.askPass=false",
		"-c", "credential.helper=",
		"-c", "diff.external=",
		"-c", "diff.submodule=short",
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
	// Neutralize every configured filter.<driver>.(clean|smudge|process) key across local,
	// worktree, global, and system configs via GIT_CONFIG_COUNT/KEY/VALUE env vars (which safely
	// handle subsection names containing '=' such as filter.a=b.clean without -c splitting).
	var hardenedEnv []string
	if gitSubcommandNeedsFilterNeutralization(args) {
		env, fkErr := DiscoverGitFilterNeutralizeEnv(ctx, dir)
		if fkErr != nil {
			return "", false, fmt.Errorf("failed scanning git filter config fail-closed: %w", fkErr)
		}
		hardenedEnv = env
	}
	if len(hardenedEnv) == 0 {
		hardenedEnv = os.Environ()
	}
	hardenedEnv = append(append([]string(nil), hardenedEnv...),
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=none",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=false",
	)
	fullArgs := append(baseArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = hardenedEnv
	var stdout, stderr bytes.Buffer
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", false, err
	}
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", false, err
	}
	// Read up to MaxRawGitDiffBytes + 1 to detect exact truncation.
	n, readErr := io.Copy(&stdout, io.LimitReader(pipe, MaxRawGitDiffBytes+1))
	truncated := n > MaxRawGitDiffBytes
	if truncated {
		stdout.Truncate(MaxRawGitDiffBytes)
		// Terminate git process early rather than draining unbounded multi-GB output.
		_ = pipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return stdout.String(), true, nil
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return "", false, readErr
	}
	if waitErr != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return "", false, fmt.Errorf("%w: %s", waitErr, errMsg)
		}
		return "", false, waitErr
	}
	return stdout.String(), false, nil
}

// DiscoverGitFilterNeutralizeEnv returns a sanitized copy of os.Environ() with
// GIT_CONFIG_COUNT/KEY/VALUE overrides neutralizing every configured
// filter.<driver>.(clean|smudge|process) key in dir (including subsection names containing '=').
// Returns (nil, nil) when no filter keys are configured, or an error fail-closed if scanning fails.
func DiscoverGitFilterNeutralizeEnv(ctx context.Context, dir string) ([]string, error) {
	filterKeys, err := discoverGitFilterKeys(ctx, dir)
	if err != nil {
		return nil, err
	}
	if len(filterKeys) == 0 {
		return nil, nil
	}
	extraEnv := make([]string, 0, 1+len(filterKeys)*2)
	extraEnv = append(extraEnv, fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(filterKeys)))
	for i, k := range filterKeys {
		extraEnv = append(extraEnv,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, k),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=", i),
		)
	}
	return append(stripGitConfigEnv(os.Environ()), extraEnv...), nil
}

// GitSubcommandNeedsFilterNeutralization reports fail-closed whether git args should run with
// filter.<driver>.(clean|smudge|process) neutralization. Returns false ONLY for strictly known
// metadata-only subcommands ("rev-parse", "ls-files") preceded solely by known-safe flags
// (--no-pager, -c <kv>, -C <dir>); every other subcommand or unrecognized global flag returns true.
func GitSubcommandNeedsFilterNeutralization(args []string) bool {
	return gitSubcommandNeedsFilterNeutralization(args)
}

func gitSubcommandNeedsFilterNeutralization(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--no-pager":
			continue
		case "-c", "-C":
			if i+1 >= len(args) {
				return true
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			// Unrecognized global flag (e.g. --namespace, --config-env) -> fail closed.
			return true
		}
		switch a {
		case "rev-parse", "ls-files":
			return false
		default:
			return true
		}
	}
	return true
}

// discoverGitFilterKeys performs a pure read-only git config scan across local, worktree,
// global, and system configs for any filter.<driver>.(clean|smudge|process) definitions so
// runHardenedGit can explicitly neutralize every driver via GIT_CONFIG_COUNT/KEY/VALUE before
// invoking git diff/show on an untrusted repository. Fails closed on non-1 git config errors.
func discoverGitFilterKeys(ctx context.Context, dir string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git",
		"--no-pager",
		"-C", dir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath="+os.DevNull,
		"config", "--includes", "--name-only", "--get-regexp", `^filter\..*\.(clean|smudge|process)$`,
	)
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			// Git exit code 1 means zero matching config keys (normal clean repo).
			return nil, nil
		}
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool)
	var keys []string
	for _, line := range strings.Split(string(out), "\n") {
		k := strings.TrimSpace(line)
		if k == "" || seen[k] {
			continue
		}
		if strings.ContainsAny(k, "\x00\r\n") {
			return nil, fmt.Errorf("unsafe control byte in git filter key")
		}
		seen[k] = true
		keys = append(keys, k)
	}
	return keys, nil
}

func stripGitConfigEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, "GIT_CONFIG_COUNT=") ||
			strings.HasPrefix(upper, "GIT_CONFIG_KEY_") ||
			strings.HasPrefix(upper, "GIT_CONFIG_VALUE_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func synthesizeUntrackedDiffs(repoRoot string, relFiles []string) (string, []string) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return "", nil
	}
	defer root.Close()

	// Filter and prioritize untracked files by risk score before applying the 12-file budget.
	type rankedFile struct {
		rel      string
		priority int
	}
	var candidates []rankedFile
	for _, raw := range relFiles {
		rel := strings.TrimSpace(raw)
		if rel == "" || isNoisyGeneratedFile(rel) {
			continue
		}
		relSlash := path.Clean(filepath.ToSlash(rel))
		if strings.HasPrefix(relSlash, "../") || relSlash == ".." || strings.HasPrefix(relSlash, "/") {
			continue
		}
		candidates = append(candidates, rankedFile{
			rel:      relSlash,
			priority: scoreDiffFilePriority(relSlash),
		})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].priority != candidates[j].priority {
			return candidates[i].priority > candidates[j].priority
		}
		return candidates[i].rel < candidates[j].rel
	})

	var sb strings.Builder
	var truncated []string
	count := 0
	for _, cand := range candidates {
		if count >= 12 {
			truncated = append(truncated, cand.rel)
			continue
		}
		st, err := root.Lstat(cand.rel)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		f, err := root.Open(cand.rel)
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(f, MaxUntrackedFileBytes+1))
		_ = f.Close()
		if len(data) == 0 || bytes.IndexByte(data, 0) >= 0 {
			continue // skip empty or binary files
		}
		fileTruncated := len(data) > MaxUntrackedFileBytes
		if fileTruncated {
			data = data[:MaxUntrackedFileBytes]
			truncated = append(truncated, cand.rel)
		}
		sb.WriteString(fmt.Sprintf("diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n",
			cand.rel, cand.rel, cand.rel, strings.Count(string(data), "\n")+1))
		for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			sb.WriteString("+" + line + "\n")
		}
		if fileTruncated {
			sb.WriteString("[... untracked file truncated at 4096 bytes; inspect full file on disk ...]\n")
		}
		count++
	}
	return sb.String(), truncated
}

type diffFileSection struct {
	Path     string
	Priority int
	Content  string
}

func prioritizeGitDiff(repoRoot, mode, rawDiff string, maxChars int) *GitDiffResult {
	res := &GitDiffResult{
		RepoRoot:       repoRoot,
		DiffMode:       mode,
		TotalDiffBytes: len(rawDiff),
	}
	trimmed := strings.TrimSpace(rawDiff)
	if trimmed == "" {
		return res
	}

	sections := splitUnifiedDiffSections(rawDiff)
	if len(sections) == 0 {
		if len(rawDiff) > maxChars {
			res.DiffText = rawDiff[:maxChars] + TruncationNotice
		} else {
			res.DiffText = rawDiff
		}
		return res
	}

	var kept []diffFileSection
	for _, sec := range sections {
		if isNoisyGeneratedFile(sec.Path) {
			res.SkippedFiles = append(res.SkippedFiles, sec.Path)
			continue
		}
		sec.Priority = scoreDiffFilePriority(sec.Path)
		kept = append(kept, sec)
	}

	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].Priority != kept[j].Priority {
			return kept[i].Priority > kept[j].Priority
		}
		return kept[i].Path < kept[j].Path
	})

	var sb strings.Builder
	for _, sec := range kept {
		res.ChangedFiles = append(res.ChangedFiles, sec.Path)
		if sb.Len() >= maxChars {
			res.TruncatedFiles = append(res.TruncatedFiles, sec.Path)
			continue
		}
		remaining := maxChars - sb.Len()
		if len(sec.Content) <= remaining {
			sb.WriteString(sec.Content)
			if !strings.HasSuffix(sec.Content, "\n") {
				sb.WriteByte('\n')
			}
		} else if remaining >= 512 {
			sb.WriteString(sec.Content[:remaining-64])
			sb.WriteString("\n[... file hunk truncated; inspect full file on disk ...]\n")
			res.TruncatedFiles = append(res.TruncatedFiles, sec.Path)
		} else {
			res.TruncatedFiles = append(res.TruncatedFiles, sec.Path)
		}
	}

	res.DiffText = sb.String()
	return res
}

func splitUnifiedDiffSections(raw string) []diffFileSection {
	lines := strings.Split(raw, "\n")
	var sections []diffFileSection
	var curPath string
	var curBuf strings.Builder
	inHunk := false

	flush := func() {
		if curBuf.Len() > 0 {
			content := curBuf.String()
			p := curPath
			if p == "" || p == "unknown" {
				p = parseDiffPlusPath(content)
			}
			sections = append(sections, diffFileSection{
				Path:    p,
				Content: content,
			})
			curBuf.Reset()
		}
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			curPath = parseDiffGitPath(line)
			inHunk = false
		} else if strings.HasPrefix(line, "@@ ") {
			inHunk = true
		} else if !inHunk && strings.HasPrefix(line, "+++ b/") {
			// Only read +++ b/<path> in the file header before @@ hunk bodies so an added
			// source line containing "++ b/go.sum" cannot spoof curPath and drop the file.
			if candidate := strings.TrimSpace(strings.TrimPrefix(line, "+++ b/")); candidate != "" {
				curPath = strings.Trim(candidate, `"`)
			}
		}
		curBuf.WriteString(line)
		curBuf.WriteByte('\n')
	}
	flush()
	return sections
}

func parseDiffPlusPath(section string) string {
	for _, line := range strings.Split(section, "\n") {
		if strings.HasPrefix(line, "@@ ") {
			break
		}
		if strings.HasPrefix(line, "+++ b/") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "+++ b/")), `"`)
		}
	}
	return "unknown"
}

func parseDiffGitPath(header string) string {
	// Format: diff --git a/<path with possible spaces> b/<path with possible spaces>
	rest := strings.TrimPrefix(header, "diff --git ")
	if idx := strings.LastIndex(rest, " b/"); idx != -1 {
		return strings.Trim(strings.TrimSpace(rest[idx+3:]), `"`)
	}
	if idx := strings.LastIndex(rest, ` "b/`); idx != -1 {
		return strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest[idx+2:], `"b/`)), `"`)
	}
	fields := strings.Fields(header)
	if len(fields) >= 4 {
		bPath := strings.TrimPrefix(fields[3], "b/")
		bPath = strings.Trim(bPath, `"`)
		return bPath
	}
	return "unknown"
}

func isNoisyGeneratedFile(filePath string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(filePath)))
	switch base {
	case "go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock", "uv.lock", "podfile.lock", "gemfile.lock":
		return true
	}
	lower := strings.ToLower(filePath)
	return strings.HasSuffix(lower, ".min.js") ||
		strings.HasSuffix(lower, ".min.css") ||
		strings.HasSuffix(lower, ".pb.go") ||
		strings.HasSuffix(lower, ".svg") ||
		strings.HasSuffix(lower, ".png") ||
		strings.HasSuffix(lower, ".jpg")
}

func scoreDiffFilePriority(filePath string) int {
	lower := strings.ToLower(filepath.ToSlash(filePath))
	base := path.Base(lower)
	if strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".txt") {
		return 10
	}
	if strings.HasSuffix(lower, "_test.go") || strings.Contains(lower, "/test/") || strings.HasSuffix(lower, "test.kt") || strings.HasSuffix(lower, "tests.swift") {
		return 30
	}
	score := 50
	if strings.Contains(lower, ".github/workflows/") || base == "dockerfile" || base == "makefile" || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
		score = 75
	}
	highRiskKeywords := []string{"auth", "security", "crypto", "sandbox", "seatbelt", "landlock", "seccomp", "policy", "hook", "mcp", "server", "storage", "sqlite", "postgres", "vault", "token", "proxy", "dispatch", "quarry", "lenses", "sanitizer"}
	for _, kw := range highRiskKeywords {
		if strings.Contains(lower, kw) {
			score += 25
			break
		}
	}
	return score
}

// ReadLocalSiblingFiles safely reads up to MaxLocalSiblings peer source files in the same directory
// as the primary changed file strictly inside os.OpenRoot (including directory enumeration via
// root.Open -> ReadDir, never raw os.ReadDir) so symlink or .. traversal fails closed.
func ReadLocalSiblingFiles(repoRoot string, changedFiles []string) []*brain.MemoryNode {
	if strings.TrimSpace(repoRoot) == "" || len(changedFiles) == 0 {
		return nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer root.Close()

	changedSet := make(map[string]bool, len(changedFiles))
	var targetFile string
	for _, raw := range changedFiles {
		p := strings.TrimSpace(raw)
		if p == "" || filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
			continue
		}
		clean := path.Clean(filepath.ToSlash(p))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			continue
		}
		changedSet[clean] = true
		if targetFile == "" && scoreDiffFilePriority(clean) >= 50 {
			targetFile = clean
		}
	}
	if targetFile == "" {
		return nil
	}
	targetDir := path.Dir(targetFile)
	targetExt := strings.ToLower(path.Ext(targetFile))
	if targetDir == "" || targetDir == "." {
		targetDir = "."
	}

	dirFile, err := root.Open(targetDir)
	if err != nil {
		return nil
	}
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	var siblings []*brain.MemoryNode
	for _, entry := range entries {
		if len(siblings) >= MaxLocalSiblings {
			break
		}
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		lowerName := strings.ToLower(name)
		if targetExt != "" && strings.ToLower(path.Ext(name)) != targetExt {
			continue
		}
		if strings.HasSuffix(lowerName, "_test.go") || strings.HasSuffix(lowerName, "test.kt") || strings.HasSuffix(lowerName, "tests.swift") {
			continue
		}
		rel := name
		if targetDir != "." {
			rel = path.Join(targetDir, name)
		}
		if changedSet[rel] {
			continue
		}
		st, sErr := root.Lstat(rel)
		if sErr != nil || !st.Mode().IsRegular() {
			continue
		}
		f, oErr := root.Open(rel)
		if oErr != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(f, MaxLocalSiblingBytes))
		_ = f.Close()
		if len(data) == 0 || bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		redacted := redactCandidateSecrets(string(data))
		siblings = append(siblings, &brain.MemoryNode{
			ID:       "local_sib_" + name,
			Category: "sibling_endpoint",
			Content:  redacted,
			Metadata: map[string]string{
				"file_path":  rel,
				"name":       name,
				"is_sibling": "true",
			},
		})
	}
	return siblings
}
