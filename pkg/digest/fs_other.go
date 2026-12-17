//go:build !unix

package digest

import "os"

func openRootFileNoFollow(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}

func verifySafeFileMode(_ os.FileInfo, _ string) error {
	return nil
}
