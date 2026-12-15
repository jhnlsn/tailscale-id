package sshd

import (
	"regexp"
	"strconv"
)

// ParseVersion extracts the OpenSSH major and minor version from `ssh -V`
// output such as "OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13".
func ParseVersion(s string) (major, minor int, ok bool) {
	m := regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)`).FindStringSubmatch(s)
	if m == nil {
		return 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return major, minor, true
}
