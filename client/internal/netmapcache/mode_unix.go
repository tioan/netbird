//go:build !windows && !js

package netmapcache

import (
	"fmt"
	"os"
	"syscall"
)

// checkFileMode refuses a cache file that others can read or write, or that
// belongs to another user: such a file may have been planted or leaked.
func checkFileMode(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s has mode %#o, want 0600", path, perm)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not %d", path, st.Uid, os.Geteuid())
	}
	return nil
}
