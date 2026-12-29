package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteAtomicReceipt_WrapsPolicyDenyOnKitErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.json")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symTarget := filepath.Join(dir, "receipt.json")
	if err := os.Symlink(victim, symTarget); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	err := writeAtomicReceipt(dir, "receipt.json", []byte(`{"ok":true}`))
	if !errors.Is(err, ErrReceiptDirSymlink) && !errors.Is(err, ErrReceiptPolicyDeny) {
		t.Fatalf("expected ErrReceiptDirSymlink or ErrReceiptPolicyDeny on symlink target, got %v", err)
	}

	subDir := filepath.Join(dir, "sub.json")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := writeAtomicReceipt(dir, "sub.json", []byte(`{"ok":true}`)); !errors.Is(err, ErrReceiptPolicyDeny) {
		t.Fatalf("expected ErrReceiptPolicyDeny when destination is directory, got %v", err)
	}
}
