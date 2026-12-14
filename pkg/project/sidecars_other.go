//go:build !unix

package project

import "os"

func checkFileOwnerUID(os.FileInfo, string) error {
	return nil
}
