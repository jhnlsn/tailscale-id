package main

import (
	"os/user"
	"testing"
)

func TestInstallLogin(t *testing.T) {
	for _, name := range []string{"", "root", "tsid", "-bad"} {
		t.Setenv("SUDO_USER", name)
		if _, err := installLogin(""); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if u.Uid == "0" {
		return
	}
	t.Setenv("SUDO_USER", u.Username)
	if got, err := installLogin(""); err != nil || got.Uid != u.Uid {
		t.Fatalf("invoking login: %+v %v", got, err)
	}
	if _, err := installLogin("root"); err == nil {
		t.Fatal("explicit root override")
	}
}
