// Package service installs tsid's agent under the platform's service
// manager: systemd, OpenRC, FreeBSD rc.d or launchd.
package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jhnlsn/tailscale-id/internal/sys"
)

// Label is the launchd label and the systemd unit base name.
const (
	Label       = "dev.tsid.agent"
	SystemdUnit = "tsid.service"
)

// Paths.
const (
	SystemdSystemPath = "/etc/systemd/system/" + SystemdUnit
	OpenRCPath        = "/etc/init.d/tsid"
	LaunchDaemonPath  = "/Library/LaunchDaemons/" + Label + ".plist"
	RCPath            = "/usr/local/etc/rc.d/tsid" // FreeBSD
)

// Kind is a service manager.
type Kind string

const (
	Systemd Kind = "systemd"
	OpenRC  Kind = "openrc"
	Launchd Kind = "launchd"
	RCd     Kind = "rc.d"
	None    Kind = "none"
)

// Detect picks the service manager for system services.
func Detect(e *sys.Env) Kind {
	switch e.OS() {
	case "darwin":
		return Launchd
	case "freebsd":
		return RCd
	}
	if e.Exists("/run/systemd/system") && e.Have("systemctl") {
		return Systemd
	}
	if e.Have("openrc-run") || e.Have("rc-service") || e.Exists("/sbin/openrc-run") {
		return OpenRC
	}
	if e.Have("systemctl") {
		return Systemd
	}
	return None
}

// SystemdSystemUnit starts the peer under the login account.
func SystemdSystemUnit(bin, configPath, login, home string) string {
	return fmt.Sprintf(`# Managed by tsid. Removed by "tsid uninstall".
[Unit]
Description=tsid SSH key distribution agent
Documentation=https://github.com/jhnlsn/tailscale-id
After=tailscaled.service network-online.target
Wants=tailscaled.service network-online.target

[Service]
User=%s
ExecStart=%s agent --config %s
Restart=always
RestartSec=5
ReadWritePaths=/var/lib/tsid %q
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`, login, bin, configPath, strings.ReplaceAll(filepath.Join(home, ".ssh", "tsid"), "%", "%%"))
}

// OpenRCScript is the peer init script for Alpine and other OpenRC systems.
func OpenRCScript(bin, configPath, login string) string {
	return fmt.Sprintf(`#!/sbin/openrc-run
# Managed by tsid. Removed by "tsid uninstall".
name="tsid"
description="tsid SSH key distribution agent"
command="%s"
command_args="agent --config %s"
command_user="%s"
supervisor="supervise-daemon"
respawn_delay=5
output_log="/var/log/tsid.log"
error_log="/var/log/tsid.log"

depend() {
	need net
	after tailscale tailscaled
}

start_pre() {
	checkpath --file --mode 0640 --owner %s /var/log/tsid.log
}
`, bin, configPath, login, login)
}

// RCScript is the peer rc.d script for FreeBSD. daemon(8) supervises the
// agent and restarts it if it exits.
func RCScript(bin, configPath, login string) string {
	return fmt.Sprintf(`#!/bin/sh
# Managed by tsid. Removed by "tsid uninstall".
# PROVIDE: tsid
# REQUIRE: NETWORKING tailscaled
# KEYWORD: shutdown

. /etc/rc.subr

name="tsid"
rcvar="tsid_enable"
: ${tsid_enable:="NO"}

pidfile="/var/run/tsid.pid"
command="/usr/sbin/daemon"
command_args="-r -R 5 -P ${pidfile} -u %s -o /var/log/tsid.log %s agent --config %s"

start_precmd="tsid_prestart"
tsid_prestart()
{
	touch /var/log/tsid.log && chown %s /var/log/tsid.log
}

load_rc_config $name
run_rc_command "$1"
`, login, bin, configPath, login)
}

// LaunchdPlist renders a launchd job.
func LaunchdPlist(bin, configPath, logPath, login string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Managed by tsid. Removed by "tsid uninstall". -->
<plist version="1.0">
<dict>
	<key>UserName</key>
	<string>%s</string>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>agent</string>
		<string>--config</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, xmlEscape(login), Label, xmlEscape(bin), xmlEscape(configPath), xmlEscape(logPath), xmlEscape(logPath))
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// ErrNoManager means there is no service manager to run the agent, as in
// most containers.
var ErrNoManager = errors.New("no supported service manager found (systemd, OpenRC, rc.d or launchd)")

// ErrNotRunning means the service is enabled but the service manager is not
// running, so it will start at the next boot.
var ErrNotRunning = errors.New("systemd is not running")

// InstallSystem installs and (re)starts the system service.
func InstallSystem(ctx context.Context, e *sys.Env, bin, configPath, login, home string) (Kind, error) {
	k := Detect(e)
	switch k {
	case Systemd:
		if err := e.WriteFile(SystemdSystemPath, []byte(SystemdSystemUnit(bin, configPath, login, home)), 0o644); err != nil {
			return k, err
		}
		// Image builds, chroots and containers have systemctl but no running
		// systemd. Enabling works offline; starting doesn't.
		if !e.Exists("/run/systemd/system") {
			_, err := e.Exec(ctx, "systemctl", "enable", SystemdUnit)
			if err != nil {
				return k, err
			}
			return k, ErrNotRunning
		}
		if _, err := e.Exec(ctx, "systemctl", "daemon-reload"); err != nil {
			return k, err
		}
		if _, err := e.Exec(ctx, "systemctl", "enable", SystemdUnit); err != nil {
			return k, err
		}
		_, err := e.Exec(ctx, "systemctl", "restart", SystemdUnit)
		return k, err
	case OpenRC:
		if err := e.WriteFile(OpenRCPath, []byte(OpenRCScript(bin, configPath, login)), 0o755); err != nil {
			return k, err
		}
		if _, err := e.Exec(ctx, "rc-update", "add", "tsid", "default"); err != nil {
			return k, err
		}
		_, err := e.Exec(ctx, "rc-service", "tsid", "restart")
		return k, err
	case RCd:
		if err := e.WriteFile(RCPath, []byte(RCScript(bin, configPath, login)), 0o755); err != nil {
			return k, err
		}
		if _, err := e.Exec(ctx, "sysrc", "tsid_enable=YES"); err != nil {
			return k, err
		}
		_, err := e.Exec(ctx, "service", "tsid", "restart")
		return k, err
	case Launchd:
		if err := e.WriteFile(LaunchDaemonPath, []byte(LaunchdPlist(bin, configPath, "/var/log/tsid.log", login)), 0o644); err != nil {
			return k, err
		}
		_, _ = e.Exec(ctx, "launchctl", "bootout", "system/"+Label) // ignore: may not be loaded
		_, err := e.Exec(ctx, "launchctl", "bootstrap", "system", LaunchDaemonPath)
		return k, err
	}
	return k, ErrNoManager
}

// RemoveSystem stops and removes the system service if present.
func RemoveSystem(ctx context.Context, e *sys.Env) error {
	if e.Exists(SystemdSystemPath) {
		_, _ = e.Exec(ctx, "systemctl", "disable", "--now", SystemdUnit)
		if err := e.Remove(SystemdSystemPath); err != nil {
			return err
		}
		_, _ = e.Exec(ctx, "systemctl", "daemon-reload")
		e.Logf("service: removed %s", SystemdSystemPath)
	}
	if e.Exists(OpenRCPath) {
		_, _ = e.Exec(ctx, "rc-service", "tsid", "stop")
		_, _ = e.Exec(ctx, "rc-update", "del", "tsid", "default")
		if err := e.Remove(OpenRCPath); err != nil {
			return err
		}
		e.Logf("service: removed %s", OpenRCPath)
	}
	if e.Exists(RCPath) {
		_, _ = e.Exec(ctx, "service", "tsid", "onestop")
		_, _ = e.Exec(ctx, "sysrc", "-x", "tsid_enable")
		if err := e.Remove(RCPath); err != nil {
			return err
		}
		e.Logf("service: removed %s", RCPath)
	}
	if e.Exists(LaunchDaemonPath) {
		_, _ = e.Exec(ctx, "launchctl", "bootout", "system/"+Label)
		if err := e.Remove(LaunchDaemonPath); err != nil {
			return err
		}
		e.Logf("service: removed %s", LaunchDaemonPath)
	}
	return nil
}

// UserPaths returns the per-user service file for the platform.
func UserPath(goos, home string) string {
	if goos == "darwin" {
		return filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
	}
	return filepath.Join(home, ".config", "systemd", "user", SystemdUnit)
}

// RemoveUser stops and removes the per-user client service.
func RemoveUser(ctx context.Context, e *sys.Env, home string) error {
	p := UserPath(e.OS(), home)
	if !e.Exists(p) {
		return nil
	}
	// Under sudo, address the invoking user's service manager, not root's.
	uid, args := strconv.Itoa(os.Getuid()), []string{"--user"}
	if su := os.Getenv("SUDO_USER"); os.Geteuid() == 0 && su != "" && su != "root" {
		if id := os.Getenv("SUDO_UID"); id != "" {
			uid = id
		}
		args = append(args, "--machine="+su+"@")
	}
	if e.OS() == "darwin" {
		_, _ = e.Exec(ctx, "launchctl", "bootout", "gui/"+uid+"/"+Label)
	} else {
		_, _ = e.Exec(ctx, "systemctl", append(args, "disable", "--now", SystemdUnit)...)
	}
	if err := e.Remove(p); err != nil {
		return err
	}
	e.Logf("service: removed %s", p)
	return nil
}
