//go:build unix

package digest

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openRootFileNoFollow(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s", ErrSymlinkRefused, name)
		}
		return nil, err
	}
	return f, nil
}

func verifySafeFileMode(fi os.FileInfo, path string) error {
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s has mode %04o", ErrUnsafePermissions, path, fi.Mode().Perm())
	}
	return nil
}
