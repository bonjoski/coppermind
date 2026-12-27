package maintain

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const LockFileName = ".maintain.lock"

var (
	// ErrLockContention is returned when another maintenance process holds .maintain.lock.
	ErrLockContention = errors.New("maintain: concurrent maintenance already holds .maintain.lock")
	// ErrUnsafeLockFile is returned fail-closed when .maintain.lock is a symlink, non-regular file, or unsafe permissions/owner.
	ErrUnsafeLockFile = errors.New("maintain: unsafe .maintain.lock file (symlink, non-regular file, or unsafe permissions/owner refused fail-closed)")
)

func resolveLockPath(vaultDir string) (string, error) {
	dir := strings.TrimSpace(vaultDir)
	if dir == "" {
		return "", fmt.Errorf("vault directory is required for %s", LockFileName)
	}
	if dfi, dErr := os.Lstat(dir); dErr == nil {
		if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
			return "", fmt.Errorf("%w: directory %s is symlink or non-directory", ErrUnsafeLockFile, dir)
		}
	} else if os.IsNotExist(dErr) {
		if mkErr := os.MkdirAll(dir, 0700); mkErr != nil {
			return "", fmt.Errorf("create vault directory %s: %w", dir, mkErr)
		}
	} else {
		return "", fmt.Errorf("lstat vault directory %s: %w", dir, dErr)
	}

	lockPath := filepath.Join(dir, LockFileName)
	if fi, err := os.Lstat(lockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %s", ErrUnsafeLockFile, lockPath)
		}
		if secErr := checkLockFileSecurity(fi, lockPath); secErr != nil {
			return "", secErr
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("lstat %s: %w", lockPath, err)
	}
	return lockPath, nil
}
