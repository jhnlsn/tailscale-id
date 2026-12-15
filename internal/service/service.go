// Package service installs tsid's agent under the platform's service
// manager: user systemd or launchd.
package service

import (
	"context"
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

// LaunchdPlist renders a launchd job.
func LaunchdPlist(bin, configPath, logPath string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Managed by tsid. Removed by "tsid uninstall". -->
<plist version="1.0">
<dict>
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
`, Label, xmlEscape(bin), xmlEscape(configPath), xmlEscape(logPath), xmlEscape(logPath))
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// UserPath returns the per-user service file for the platform.
func UserPath(goos, home string) string {
	if goos == "darwin" {
		return filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
	}
	return filepath.Join(home, ".config", "systemd", "user", SystemdUnit)
}

// SystemInstalled is a read-only migration check. A system agent would
// compete for the exchange listener and authorize keys independently.
func SystemInstalled(e *sys.Env) bool {
	for _, p := range []string{"/etc/systemd/system/tsid.service", "/etc/init.d/tsid", "/usr/local/etc/rc.d/tsid", "/Library/LaunchDaemons/" + Label + ".plist", "/etc/ssh/sshd_config.d/10-tsid.conf"} {
		if e.Exists(p) {
			return true
		}
	}
	return false
}

func InstallUser(ctx context.Context, e *sys.Env, bin, cfgPath, home, log string) (bool, error) {
	p := UserPath(e.OS(), home)
	if e.OS() == "darwin" {
		if err := e.WriteFile(p, []byte(LaunchdPlist(bin, cfgPath, log)), 0600); err != nil {
			return false, err
		}
		domain := "gui/" + strconv.Itoa(os.Getuid())
		if _, err := e.Query(ctx, "launchctl", "print", domain); err != nil {
			return false, nil
		}
		_, err := e.Exec(ctx, "launchctl", "bootstrap", domain, p)
		return err == nil, err
	}
	if !e.Have("systemctl") {
		return false, nil
	}
	// Use %h for the executable, quote paths and escape systemd specifiers.
	cfg := strings.ReplaceAll(strings.ReplaceAll(cfgPath, "%", "%%"), "$", "$$")
	unit := fmt.Sprintf(`[Unit]
Description=tsid SSH peer
After=network.target

[Service]
ExecStart="%%h/.local/bin/tsid" agent --config %q
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=default.target
`, cfg)
	if err := e.WriteFile(p, []byte(unit), 0600); err != nil {
		return false, err
	}
	if _, err := e.Query(ctx, "systemctl", "--user", "show-environment"); err != nil {
		return false, nil
	}
	if _, err := e.Exec(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
		return false, err
	}
	_, err := e.Exec(ctx, "systemctl", "--user", "enable", "--now", SystemdUnit)
	return err == nil, err
}

func RemoveUser(ctx context.Context, e *sys.Env, home string) error {
	p := UserPath(e.OS(), home)
	if !e.Exists(p) {
		return nil
	}
	if e.OS() == "darwin" {
		target := "gui/" + strconv.Itoa(os.Getuid()) + "/" + Label
		if _, err := e.Query(ctx, "launchctl", "print", target); err == nil {
			if _, err = e.Exec(ctx, "launchctl", "bootout", target); err != nil {
				return err
			}
		}
	} else if e.Have("systemctl") {
		if _, err := e.Query(ctx, "systemctl", "--user", "show-environment"); err == nil {
			if _, err = e.Exec(ctx, "systemctl", "--user", "disable", "--now", SystemdUnit); err != nil {
				return err
			}
		}
	}
	return e.Remove(p)
}
