//go:build unix

package lenses

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDeltaAdversarial_FIFOPipeAndSymlinkDoNotHang(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.go"), []byte("package main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(dir, "evil.fifo")
	if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(dir, "zero.link")); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}

	done := make(chan struct{})
	var hashes map[string]string
	var hasUnsafe bool
	var hErr error
	go func() {
		defer close(done)
		hashes, _, hasUnsafe, hErr = HashWorkingTreeFiles(dir, []string{"ok.go", "evil.fifo", "zero.link"})
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HashWorkingTreeFiles hung on FIFO pipe or /dev/zero symlink")
	}
	if hErr != nil {
		t.Fatalf("HashWorkingTreeFiles unexpected error: %v", hErr)
	}
	if !hasUnsafe {
		t.Fatalf("expected hasUnsafe=true for FIFO and symlink")
	}
	if hashes["evil.fifo"] != sentinelUnsafeOrOversized {
		t.Errorf("expected FIFO sentinel, got %q", hashes["evil.fifo"])
	}
	if hashes["zero.link"] != sentinelUnsafeOrOversized {
		t.Errorf("expected symlink sentinel, got %q", hashes["zero.link"])
	}
	if hashes["ok.go"] == "" || hashes["ok.go"] == sentinelUnsafeOrOversized {
		t.Errorf("expected regular file hash for ok.go, got %q", hashes["ok.go"])
	}
}
