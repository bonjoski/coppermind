//go:build unix

package maintain

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

// Lock represents an exclusive non-blocking advisory flock on .maintain.lock.
type Lock struct {
	file *os.File
	path string
}

func checkLockFileSecurity(fi os.FileInfo, lockPath string) error {
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s has unsafe group/world writable mode %04o", ErrUnsafeLockFile, lockPath, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return fmt.Errorf("%w: %s owned by uid %d (expected %d)", ErrUnsafeLockFile, lockPath, st.Uid, os.Getuid())
		}
	}
	return nil
}

// AcquireLock acquires a non-blocking exclusive advisory flock on <vaultDir>/.maintain.lock,
// refusing symlinks, non-regular files, and unsafe permissions/ownership fail-closed.
func AcquireLock(vaultDir string) (*Lock, error) {
	lockPath, err := resolveLockPath(vaultDir)
	if err != nil {
		return nil, err
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", lockPath, err)
	}

	fi, statErr := f.Stat()
	if statErr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s", ErrUnsafeLockFile, lockPath)
	}
	if secErr := checkLockFileSecurity(fi, lockPath); secErr != nil {
		_ = f.Close()
		return nil, secErr
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w (%s)", ErrLockContention, lockPath)
	}

	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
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

// Release unlocks and closes the advisory lock file.
func (l *Lock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	uErr := syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	cErr := l.file.Close()
	l.file = nil
	if uErr != nil {
		return uErr
	}
	return cErr
}
