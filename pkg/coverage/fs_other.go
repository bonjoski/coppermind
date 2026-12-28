//go:build !unix

package coverage

import "os"

func openRootFileNoFollow(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
