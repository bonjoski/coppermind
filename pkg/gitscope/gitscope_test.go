package gitscope_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/gitscope"
)

func TestDetect_InGitRepo(t *testing.T) {
	ctx := gitscope.Detect(".")
	if !ctx.IsGit {
		t.Fatalf("expected current directory to be detected as a git repository")
	}
	if ctx.RepoName != "coppermind" {
		t.Errorf("expected RepoName 'coppermind', got %q", ctx.RepoName)
	}
	if ctx.Branch == "" {
		t.Errorf("expected non-empty branch")
	}
	if len(ctx.Commit) < 7 {
		t.Errorf("expected valid commit SHA, got %q", ctx.Commit)
	}
}

func TestDetect_NonGitDirectory(t *testing.T) {
	tmp := t.TempDir()
	ctx := gitscope.Detect(tmp)
	if ctx.IsGit {
		t.Errorf("expected temp directory to not be a git repository")
	}
}

func TestDetectContext_Canceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res := gitscope.DetectContext(ctx, ".")
	if res.IsGit {
		t.Errorf("expected IsGit=false when context is already canceled")
	}
}

func TestDetectContext_AppliesDefaultTimeoutWhenUnbounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}

	repoDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}

	binDir := t.TempDir()
	fakeGit := filepath.Join(binDir, "git")
	script := "#!/bin/sh\nexec /bin/sleep 10\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake git: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	start := time.Now()
	res := gitscope.DetectContext(context.Background(), repoDir)
	elapsed := time.Since(start)
	if res.IsGit {
		t.Fatalf("expected IsGit=false when fake git times out under defaultDetectTimeout")
	}
	if elapsed >= 8*time.Second {
		t.Fatalf("expected DetectContext to enforce 5s defaultDetectTimeout, took %v", elapsed)
	}
}

func TestDetectContext_TimeoutReapsProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}

	repoDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}

	binDir := t.TempDir()
	fakeGit := filepath.Join(binDir, "git")
	script := "#!/bin/sh\nexec /bin/sleep 10\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake git: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	res := gitscope.DetectContext(ctx, repoDir)
	elapsed := time.Since(start)

	if res.IsGit {
		t.Errorf("expected IsGit=false on timed-out git probe")
	}
	if elapsed > 2*time.Second {
		t.Errorf("expected timed-out git probe to be reaped by SIGTERM before WaitDelay, took %v", elapsed)
	}
}
