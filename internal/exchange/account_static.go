//go:build (!cgo && !darwin) || osusergo

package exchange

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// Pure Go os/user can fall back to $USER for an unmapped process UID.
// Require a real local account in static Linux and FreeBSD builds.
func accountForUID(uid string) (string, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return "", err
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := scan.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ":", 7)
		if len(fields) == 7 && fields[2] == uid {
			return fields[0], nil
		}
	}
	if err := scan.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("no local account for UID %s", uid)
}
