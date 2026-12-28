//go:build unix

package coverage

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
