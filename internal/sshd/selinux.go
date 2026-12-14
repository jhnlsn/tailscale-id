package sshd

import (
	"context"
	"strings"

	"github.com/jhnlsn/tailscale-id/internal/config"
	"github.com/jhnlsn/tailscale-id/internal/sys"
)

// On SELinux systems sshd runs AuthorizedKeysCommand in its own domain,
// which may not read var_lib_t. tsid's state is configuration sshd consumes,
// so a policy module labels the state directory etc_t. A module, unlike
// chcon, survives a relabel; it holds file contexts only and grants no new
// permissions to any domain.
const (
	selinuxModule = "tsid"
	// SELinuxModulePath is where the module source is kept.
	SELinuxModulePath = "/etc/tsid/tsid.cil"
)

// selinuxCIL is the module source. It is built at run time because the state
// directory differs by platform.
func selinuxCIL() string {
	return `(filecon "` + config.SystemStateDir + `(/.*)?" any (system_u object_r etc_t ((s0) (s0))))` + "\n"
}

// SELinuxEnabled reports whether the kernel has SELinux turned on.
func SELinuxEnabled(e *sys.Env) bool {
	return e.OS() == "linux" && e.Exists("/sys/fs/selinux/enforce")
}

// EnableSELinux labels the state directory so sshd can read it.
func EnableSELinux(ctx context.Context, e *sys.Env) error {
	if !SELinuxEnabled(e) {
		return nil
	}
	if err := e.WriteFile(SELinuxModulePath, []byte(selinuxCIL()), 0o644); err != nil {
		return err
	}
	_, err := e.Exec(ctx, "semodule", "-i", e.P(SELinuxModulePath))
	if err == nil {
		_, err = e.Exec(ctx, "restorecon", "-R", e.P(config.SystemStateDir))
	}
	if err != nil {
		e.Logf("warning: selinux: %v", err)
		e.Logf("warning: selinux: sshd may be unable to read %s, so tsid would authorize no keys; `tsid doctor` checks this", config.SystemStateDir)
		return nil
	}
	e.Logf("selinux: labelled %s so sshd can read it", config.SystemStateDir)
	return nil
}

// DisableSELinux removes the policy module if tsid installed it.
func DisableSELinux(ctx context.Context, e *sys.Env) error {
	if !e.Exists(SELinuxModulePath) {
		return nil
	}
	if SELinuxEnabled(e) {
		if _, err := e.Exec(ctx, "semodule", "-r", selinuxModule); err != nil {
			return err
		}
	}
	return e.Remove(SELinuxModulePath)
}

// SELinuxLabelOK reports whether sshd can read a file with this context.
func SELinuxLabelOK(context string) bool {
	f := strings.Split(strings.TrimSpace(context), ":")
	return len(f) >= 3 && f[2] != "var_lib_t"
}
