//go:build unix

package radar

import (
	"archive/tar"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAdversarial_IngestCapsuleRejectsSymlinkAndFIFO(t *testing.T) {
	t.Run("symlink capsule path rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.capsule")
		writeCapsuleFile(t, target, func(tw *tar.Writer) {
			manifest := []byte(`{"version":"1.0","total_records":0,"db_checksum":"deadbeef"}`)
			_ = tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(manifest)), Typeflag: tar.TypeReg})
			_, _ = tw.Write(manifest)
		})
		linkPath := filepath.Join(dir, "link.capsule")
		if err := os.Symlink(target, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		_, err := IngestCapsule(context.Background(), linkPath, nil)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("expected non-regular symlink rejection, got %v", err)
		}
	})

	t.Run("fifo capsule path rejected without blocking", func(t *testing.T) {
		dir := t.TempDir()
		fifoPath := filepath.Join(dir, "pipe.capsule")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, err := IngestCapsule(context.Background(), fifoPath, nil)
			errCh <- err
		}()

		select {
		case err := <-errCh:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("expected non-regular FIFO rejection, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("IngestCapsule blocked on FIFO instead of failing fast")
		}
	})

	t.Run("openRootRegularNoBlock does not block on FIFO", func(t *testing.T) {
		dir := t.TempDir()
		fifoPath := filepath.Join(dir, "pipe.capsule")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatalf("OpenRoot: %v", err)
		}
		defer func() { _ = root.Close() }()

		type openResult struct {
			f   *os.File
			err error
		}
		resCh := make(chan openResult, 1)
		go func() {
			f, err := openRootRegularNoBlock(root, "pipe.capsule")
			resCh <- openResult{f: f, err: err}
		}()

		select {
		case res := <-resCh:
			if res.f != nil {
				fi, statErr := res.f.Stat()
				_ = res.f.Close()
				if statErr == nil && fi.Mode().IsRegular() {
					t.Fatal("expected FIFO not to be reported as regular file")
				}
			}
		case <-time.After(2 * time.Second):
			t.Fatal("openRootRegularNoBlock blocked on FIFO instead of returning immediately")
		}
	})
}
