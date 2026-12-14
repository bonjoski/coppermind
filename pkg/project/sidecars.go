package project

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
)

// ReadOnlyURI constructs a strict `file:` URI for modernc.org/sqlite so mode=ro and
// immutable=1 are honored (without a file: scheme, modernc strips URI query params).
func ReadOnlyURI(dbPath string, immutable bool) string {
	abs := dbPath
	if a, err := filepath.Abs(dbPath); err == nil {
		abs = a
	}
	rawQuery := "mode=ro&_pragma=busy_timeout(2000)&_pragma=query_only(ON)"
	if immutable {
		rawQuery = "mode=ro&immutable=1&_pragma=busy_timeout(2000)&_pragma=query_only(ON)"
	}
	u := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(abs),
		RawQuery: rawQuery,
	}
	return u.String()
}

// VerifySafeSQLiteSidecars verifies via Lstat that vault dir (if present), dbPath, and any
// existing SQLite WAL/SHM sidecars are non-symlink regular files owned by the current UID (on Unix)
// without group/world write bits (0o022). Always checks sidecars even if dbPath does not exist yet
// so pre-planted -wal/-shm symlinks fail closed before SQLite initialization.
func VerifySafeSQLiteSidecars(dbPath string) (dbBytes, walBytes, shmBytes int64, exists bool, err error) {
	vaultDir := filepath.Dir(dbPath)
	if dfi, dErr := os.Lstat(vaultDir); dErr == nil {
		if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
			return 0, 0, 0, false, fmt.Errorf("refusing symlink or non-directory vault path: %s", vaultDir)
		}
		if uidErr := checkFileOwnerUID(dfi, vaultDir); uidErr != nil {
			return 0, 0, 0, false, uidErr
		}
	} else if !os.IsNotExist(dErr) {
		return 0, 0, 0, false, fmt.Errorf("cannot lstat vault dir %s: %w", vaultDir, dErr)
	}

	paths := []string{dbPath, dbPath + "-wal", dbPath + "-shm"}
	sizes := make([]int64, len(paths))

	for i, p := range paths {
		fi, lErr := os.Lstat(p)
		if lErr != nil {
			if os.IsNotExist(lErr) {
				continue
			}
			return 0, 0, 0, false, fmt.Errorf("cannot lstat %s: %w", p, lErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return 0, 0, 0, false, fmt.Errorf("refusing symlink or non-regular SQLite file: %s", p)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
			return 0, 0, 0, false, fmt.Errorf("unsafe permissions %04o on SQLite file %s (group/world writable)", fi.Mode().Perm(), p)
		}
		if uidErr := checkFileOwnerUID(fi, p); uidErr != nil {
			return 0, 0, 0, false, uidErr
		}
		sizes[i] = fi.Size()
		if i == 0 {
			exists = true
		}
	}
	return sizes[0], sizes[1], sizes[2], exists, nil
}
