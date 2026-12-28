package coverage

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bonjoski/coppermind/pkg/lenses"
)

// ValidateBaseRef validates a git revision reference fail-closed against flag,
// range, reflog, and shell-metacharacter injections.
func ValidateBaseRef(ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return fmt.Errorf("%w: empty ref", ErrInvalidBaseRef)
	}
	if len(trimmed) > 256 {
		return fmt.Errorf("%w: ref exceeds 256 chars", ErrInvalidBaseRef)
	}
	if strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("%w: leading dash not allowed (%q)", ErrInvalidBaseRef, trimmed)
	}
	if strings.Contains(trimmed, "..") || strings.Contains(trimmed, "@{") {
		return fmt.Errorf("%w: range or reflog syntax not allowed (%q)", ErrInvalidBaseRef, trimmed)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		valid := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '/' || c == '~' || c == '^' || c == '-'
		if !valid {
			return fmt.Errorf("%w: disallowed character %q in %q", ErrInvalidBaseRef, c, trimmed)
		}
	}
	return nil
}

// GitRepoInfo captures hardened git root and HEAD commit resolution.
type GitRepoInfo struct {
	IsGit    bool
	RepoRoot string
	Commit   string
}

// DetectGitRepo resolves the repository root and HEAD commit SHA using hardened git
// flags and bounded execution timeout.
func DetectGitRepo(ctx context.Context, dir string) GitRepoInfo {
	target := strings.TrimSpace(dir)
	if target == "" {
		target = "."
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return GitRepoInfo{}
	}
	gitCtx, cancel := context.WithTimeout(ctx, lenses.GitDiffTimeout)
	defer cancel()

	topOut, _, err := lenses.RunHardenedGit(gitCtx, abs, "rev-parse", "--show-toplevel")
	if err != nil {
		return GitRepoInfo{}
	}
	root := strings.TrimSpace(topOut)
	if root == "" {
		return GitRepoInfo{}
	}
	if eval, eErr := filepath.EvalSymlinks(root); eErr == nil && strings.TrimSpace(eval) != "" {
		root = eval
	}
	info := GitRepoInfo{
		IsGit:    true,
		RepoRoot: root,
	}
	if headOut, _, hErr := lenses.RunHardenedGit(gitCtx, root, "rev-parse", "HEAD"); hErr == nil {
		info.Commit = strings.TrimSpace(headOut)
	}
	return info
}

// CollectGitDiffAddedLines runs hardened git diff --unified=0 --no-color <base_ref>
// inside repoRoot and returns added 1-based line numbers keyed by canonical repo-relative path.
func CollectGitDiffAddedLines(ctx context.Context, repoRoot, baseRef string) (map[string][]int, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return nil, fmt.Errorf("repo_root is required for diff-line coverage")
	}
	ref := strings.TrimSpace(baseRef)
	if ref == "" {
		ref = "HEAD"
	}
	if err := ValidateBaseRef(ref); err != nil {
		return nil, err
	}

	gitCtx, cancel := context.WithTimeout(ctx, lenses.GitDiffTimeout)
	defer cancel()

	if _, _, err := lenses.RunHardenedGit(gitCtx, repoRoot, "rev-parse", "--verify", ref+"^{commit}"); err != nil {
		return nil, fmt.Errorf("%w: %s (%v)", ErrInvalidBaseRef, ref, err)
	}

	diffText, truncated, err := lenses.RunHardenedGit(gitCtx, repoRoot, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", ref, "--")
	if err != nil {
		return nil, fmt.Errorf("hardened git diff failed: %w", err)
	}
	if truncated {
		return nil, ErrDiffTruncated
	}
	return ParseUnifiedDiffAddedLines(diffText), nil
}

// ParseUnifiedDiffAddedLines extracts added 1-based line numbers per canonical POSIX file path
// from unified git diff output.
func ParseUnifiedDiffAddedLines(diffText string) map[string][]int {
	added := make(map[string][]int)
	if strings.TrimSpace(diffText) == "" {
		return added
	}

	var curFile string
	var curLine int
	remainingNew := 0

	for _, rawLine := range strings.Split(diffText, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if remainingNew > 0 && curFile != "" {
			if strings.HasPrefix(line, "+") {
				added[curFile] = append(added[curFile], curLine)
				curLine++
				remainingNew--
				continue
			}
			if strings.HasPrefix(line, " ") {
				curLine++
				remainingNew--
				continue
			}
			if strings.HasPrefix(line, "-") || strings.HasPrefix(line, `\`) {
				continue
			}
			// Unexpected header before remainingNew exhausted -> reset cleanly.
			remainingNew = 0
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			curFile = ""
			curLine = 0
			remainingNew = 0
		case strings.HasPrefix(line, "+++ "):
			remainingNew = 0
			target := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			if target == "/dev/null" {
				curFile = ""
				continue
			}
			target = strings.TrimPrefix(target, "b/")
			if err := hasTraversalOrControl(target); err != nil {
				curFile = ""
				continue
			}
			clean := path.Clean(filepath.ToSlash(target))
			if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
				curFile = ""
				continue
			}
			curFile = clean
		case strings.HasPrefix(line, "--- "):
			remainingNew = 0
		case strings.HasPrefix(line, "@@ "):
			remainingNew = 0
			if curFile == "" {
				continue
			}
			start, count, ok := parseUnifiedHunkNewSpan(line)
			if !ok || count == 0 {
				continue
			}
			curLine = start
			remainingNew = count
		}
	}
	return added
}

func parseUnifiedHunkNewSpan(header string) (start, count int, ok bool) {
	plusIdx := strings.Index(header, " +")
	if plusIdx < 0 {
		return 0, 0, false
	}
	rest := header[plusIdx+2:]
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return 0, 0, false
	}
	span := strings.TrimSpace(rest[:endIdx])
	if commaIdx := strings.IndexByte(span, ','); commaIdx >= 0 {
		s, err1 := strconv.Atoi(span[:commaIdx])
		c, err2 := strconv.Atoi(span[commaIdx+1:])
		if err1 != nil || err2 != nil || s < 0 || c < 0 {
			return 0, 0, false
		}
		return s, c, true
	}
	s, err := strconv.Atoi(span)
	if err != nil || s < 0 {
		return 0, 0, false
	}
	return s, 1, true
}

// ComputeDiffLineCoverage intersects added lines from git diff with executable instrumented lines
// from profile. Returns (0, 0, nil) when zero executable lines were added (e.g., doc/comment diffs).
func ComputeDiffLineCoverage(profile *ParsedProfile, addedByFile map[string][]int) (total int, covered int, pct *float64) {
	if profile == nil || len(addedByFile) == 0 {
		return 0, 0, nil
	}
	for relPath, lines := range addedByFile {
		pf, ok := profile.FileMap[relPath]
		if !ok || len(pf.LineHits) == 0 {
			continue
		}
		seen := make(map[int]bool, len(lines))
		for _, ln := range lines {
			if seen[ln] {
				continue
			}
			seen[ln] = true
			hits, instrumented := pf.LineHits[ln]
			if !instrumented {
				continue
			}
			total++
			if hits > 0 {
				covered++
			}
		}
	}
	if total == 0 {
		return 0, 0, nil
	}
	p := roundPct(float64(covered) * 100.0 / float64(total))
	return total, covered, &p
}

// ParseUnifiedDiffAddedTextByTestFile extracts added (+) line contents keyed by canonical
// repo-relative test file path from unified git diff output.
func ParseUnifiedDiffAddedTextByTestFile(diffText string) map[string]string {
	out := make(map[string]string)
	if strings.TrimSpace(diffText) == "" {
		return out
	}

	builders := make(map[string]*strings.Builder)
	var curFile string
	remainingNew := 0

	for _, rawLine := range strings.Split(diffText, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if remainingNew > 0 && curFile != "" {
			if strings.HasPrefix(line, "+") {
				b := builders[curFile]
				if b == nil {
					b = &strings.Builder{}
					builders[curFile] = b
				}
				b.WriteString(line[1:])
				b.WriteByte('\n')
				remainingNew--
				continue
			}
			if strings.HasPrefix(line, " ") {
				remainingNew--
				continue
			}
			if strings.HasPrefix(line, "-") || strings.HasPrefix(line, `\`) {
				continue
			}
			remainingNew = 0
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			curFile = ""
			remainingNew = 0
		case strings.HasPrefix(line, "+++ "):
			remainingNew = 0
			target := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			if target == "/dev/null" {
				curFile = ""
				continue
			}
			target = strings.TrimPrefix(target, "b/")
			if err := hasTraversalOrControl(target); err != nil {
				curFile = ""
				continue
			}
			clean := path.Clean(filepath.ToSlash(target))
			if !lenses.IsAllowlistedTestFile(clean) {
				curFile = ""
				continue
			}
			curFile = clean
		case strings.HasPrefix(line, "--- "):
			remainingNew = 0
		case strings.HasPrefix(line, "@@ "):
			remainingNew = 0
			if curFile == "" {
				continue
			}
			_, count, ok := parseUnifiedHunkNewSpan(line)
			if !ok || count == 0 {
				continue
			}
			remainingNew = count
		}
	}

	for f, b := range builders {
		if b.Len() > 0 {
			out[f] = b.String()
		}
	}
	return out
}
