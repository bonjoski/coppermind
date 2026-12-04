//go:build !unix

package lenses

import "os"

// openRootRegularNoBlock opens rel inside root on non-Unix platforms after root.Lstat confirms a regular file.
func openRootRegularNoBlock(root *os.Root, rel string) (*os.File, error) {
	return root.Open(rel)
}
