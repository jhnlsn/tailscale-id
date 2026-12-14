package main

import (
	"errors"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"syscall"

	"github.com/jhnlsn/tailscale-id/internal/sshd"
)

// dropRoot switches to tsid's own account when authorized-keys is started as
// root, which happens when userdbctl chains to it. Reading the agent's state
// needs no privilege.
func dropRoot() error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	u, err := user.Lookup(sshd.CommandUser(runtime.GOOS))
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return nil // not installed, so there is no account to switch to
	}
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}
