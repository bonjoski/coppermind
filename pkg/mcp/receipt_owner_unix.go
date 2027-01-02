//go:build unix

package mcp

import (
	"fmt"
	"os"
	"syscall"
)

func verifyReceiptDirOwner(fi os.FileInfo) error {
	if statT, ok := fi.Sys().(*syscall.Stat_t); ok {
		if int(statT.Uid) != os.Geteuid() {
			return fmt.Errorf("%w: FABRIAL_RECEIPT_DIR owner UID mismatch", ErrReceiptPolicyDeny)
		}
	}
	return nil
}
