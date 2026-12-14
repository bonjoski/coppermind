//go:build unix

package project

import (
	"fmt"
	"os"
	"syscall"
)

func checkFileOwnerUID(fi os.FileInfo, path string) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("SQLite file %s owned by uid %d (expected %d)", path, st.Uid, os.Getuid())
	}
	return nil
}
