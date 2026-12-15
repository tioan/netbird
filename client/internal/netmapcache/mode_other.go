//go:build windows || js

package netmapcache

import (
	"fmt"
	"os"
)

// checkFileMode only checks the file type here: on Windows the ACL that
// util.WriteBytesWithRestrictedPermission sets is the protection.
func checkFileMode(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}
