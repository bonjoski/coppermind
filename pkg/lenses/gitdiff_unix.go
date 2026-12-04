//go:build unix

package lenses

import (
	"os"
	"syscall"
)

// openRootRegularNoBlock opens rel inside root with O_NONBLOCK|O_NOFOLLOW so a hostile FIFO pipe
// or symlink swapped in after root.Lstat can never hang openat(2) or follow a symlink.
func openRootRegularNoBlock(root *os.Root, rel string) (*os.File, error) {
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}
