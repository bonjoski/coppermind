//go:build !unix

package mcp

import "os"

func verifyReceiptDirOwner(_ os.FileInfo) error {
	return nil
}
