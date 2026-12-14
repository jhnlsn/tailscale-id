package sshd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jhnlsn/tailscale-id/internal/sys"
)

func TestSELinuxModule(t *testing.T) {
	root := t.TempDir()
	var ran []string
	e := &sys.Env{Root: root, GOOS: "linux", Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+args[0])
		return nil, nil
	}}
	ctx := context.Background()

	if err := EnableSELinux(ctx, e); err != nil || len(ran) != 0 {
		t.Fatalf("without SELinux: %v, ran %v", err, ran)
	}

	enforce := filepath.Join(root, "sys/fs/selinux/enforce")
	if err := os.MkdirAll(filepath.Dir(enforce), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(enforce, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnableSELinux(ctx, e); err != nil {
		t.Fatal(err)
	}
	b, err := e.ReadFile(SELinuxModulePath)
	if err != nil || !strings.HasPrefix(string(b), `(filecon "/var/lib/tsid(/.*)?"`) {
		t.Fatalf("module = %q, %v", b, err)
	}
	if err := DisableSELinux(ctx, e); err != nil || e.Exists(SELinuxModulePath) {
		t.Fatalf("disable: %v", err)
	}
	if got, want := strings.Join(ran, ","), "semodule -i,restorecon -R,semodule -r"; got != want {
		t.Fatalf("ran %q, want %q", got, want)
	}
}

func TestSELinuxLabelOK(t *testing.T) {
	for label, want := range map[string]bool{
		"system_u:object_r:etc_t:s0\n":     true,
		"system_u:object_r:var_lib_t:s0\n": false,
		"?":                                false,
	} {
		if got := SELinuxLabelOK(label); got != want {
			t.Errorf("SELinuxLabelOK(%q) = %v", label, got)
		}
	}
}
