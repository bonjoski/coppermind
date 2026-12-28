//go:build unix

package coverage

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

func TestParseProfile_FIFORefused(t *testing.T) {
	repoDir := t.TempDir()
	fifoPath := filepath.Join(repoDir, "fifo.out")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := ParseProfileFile(fifoPath, ParseOptions{RepoRoot: repoDir}); !errors.Is(err, ErrNonRegularFile) {
		t.Fatalf("expected ErrNonRegularFile on FIFO, got %v", err)
	}
}
