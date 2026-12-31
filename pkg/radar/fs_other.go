//go:build !unix

package radar

import "os"

func openRootRegularNoBlock(root *os.Root, rel string) (*os.File, error) {
	return root.Open(rel)
}
