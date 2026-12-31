package gitscope

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	defaultDetectTimeout = 5 * time.Second
	gitCmdWaitDelay      = 2 * time.Second
)

// GitContext encapsulates detected git repository context.
type GitContext struct {
	RepoName string
	RepoPath string
	Branch   string
	Commit   string
	IsGit    bool
}

func hasGitMarker(dir string) bool {
	if strings.TrimSpace(os.Getenv("GIT_DIR")) != "" || strings.TrimSpace(os.Getenv("GIT_WORK_TREE")) != "" {
		return true
	}
	cur := dir
	if cur == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return true
		}
		cur = cwd
	}
	abs, err := filepath.Abs(cur)
	if err != nil {
		return true
	}
	cur = abs
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

// Detect inspects dir (or current directory if empty) for git repository metadata.
func Detect(dir string) GitContext {
	ctx, cancel := context.WithTimeout(context.Background(), defaultDetectTimeout)
	defer cancel()
	return DetectContext(ctx, dir)
}

// DetectContext inspects dir (or current directory if empty) for git repository metadata
// using the provided context for cancellation and timeout bounds. When ctx has no deadline
// (or exceeds defaultDetectTimeout), defaultDetectTimeout is applied fail-safely.
func DetectContext(ctx context.Context, dir string) GitContext {
	res := GitContext{IsGit: false}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return res
	}
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > defaultDetectTimeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultDetectTimeout)
		defer cancel()
	}
	if !hasGitMarker(dir) {
		return res
	}

	// 1. Get repository top-level directory
	repoPath, err := runGit(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil || repoPath == "" {
		return res
	}

	res.IsGit = true
	res.RepoPath = repoPath
	res.RepoName = filepath.Base(repoPath)

	// 2. Get active branch or detached HEAD
	if branch, err := runGit(ctx, repoPath, "branch", "--show-current"); err == nil && branch != "" {
		res.Branch = branch
	} else if ctx.Err() == nil {
		// Fallback for detached HEAD
		if branch, err := runGit(ctx, repoPath, "rev-parse", "--abbrev-ref", "HEAD"); err == nil {
			res.Branch = branch
		}
	}

	// 3. Get latest commit SHA
	if ctx.Err() == nil {
		if commit, err := runGit(ctx, repoPath, "rev-parse", "HEAD"); err == nil {
			res.Commit = commit
		}
	}

	return res
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	// #nosec G204 -- fixed "git" executable with internal literal subcommands
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if runtime.GOOS == "windows" {
			return cmd.Process.Kill()
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = gitCmdWaitDelay
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
