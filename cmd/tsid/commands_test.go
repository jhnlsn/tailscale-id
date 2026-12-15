package main

import (
	"os/user"
	"testing"
)

func TestLoginAccount(t *testing.T) {
	t.Setenv("SUDO_USER", "other")
	t.Setenv("HOME", t.TempDir())
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	got, err := loginAccount()
	if u.Uid == "0" {
		if err == nil {
			t.Fatal("accepted root")
		}
		return
	}
	if err != nil || got.Uid != u.Uid || got.HomeDir != u.HomeDir {
		t.Fatalf("%+v %v", got, err)
	}
}
