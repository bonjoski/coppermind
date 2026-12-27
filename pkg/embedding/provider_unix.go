//go:build unix

package embedding

import (
	"os"
	"syscall"
)

func openRootRegularNoBlock(root *os.Root, rel string) (*os.File, error) {
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}
