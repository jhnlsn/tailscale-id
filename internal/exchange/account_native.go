//go:build (cgo || darwin) && !osusergo

package exchange

import "os/user"

func accountForUID(uid string) (string, error) {
	u, err := user.LookupId(uid)
	if err != nil {
		return "", err
	}
	return u.Username, nil
}
