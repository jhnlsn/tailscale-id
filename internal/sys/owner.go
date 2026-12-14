package sys

import (
	"os"
	"syscall"
)

// keepOwner gives tmp the owner of the file it is about to replace, so that
// `sudo tsid` editing a user's file doesn't leave it owned by root.
func keepOwner(tmp, existing string) error {
	fi, err := os.Stat(existing)
	if err != nil {
		return nil // new file
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid()) {
		return nil
	}
	if os.Geteuid() != 0 {
		return nil // only root can give a file away
	}
	return os.Chown(tmp, int(st.Uid), int(st.Gid))
}
