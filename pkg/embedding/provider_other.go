//go:build !unix

package embedding

import (
	"fmt"
	"os"
)

func openRootRegularNoBlock(root *os.Root, rel string) (*os.File, error) {
	fi, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("non-regular model pack path rejected: %s", rel)
	}
	return root.Open(rel)
}
