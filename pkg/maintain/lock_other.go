//go:build !unix

package maintain

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// Lock represents an exclusive non-blocking lock file on .maintain.lock.
type Lock struct {
	file *os.File
	path string
}

func checkLockFileSecurity(fi os.FileInfo, lockPath string) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrUnsafeLockFile, lockPath)
	}
	return nil
}

// AcquireLock creates <vaultDir>/.maintain.lock exclusively on non-Unix platforms.
func AcquireLock(vaultDir string) (*Lock, error) {
	lockPath, err := resolveLockPath(vaultDir)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%w (%s)", ErrLockContention, lockPath)
		}
		return nil, fmt.Errorf("create %s: %w", lockPath, err)
	}
	_, _ = fmt.Fprintf(f, "pid=%d started=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	return &Lock{file: f, path: lockPath}, nil
}

// Path returns the locked .maintain.lock file path.
func (l *Lock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Release closes and removes the exclusive lock file.
func (l *Lock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	cErr := l.file.Close()
	rErr := os.Remove(l.path)
	l.file = nil
	if cErr != nil {
		return cErr
	}
	return rErr
}
