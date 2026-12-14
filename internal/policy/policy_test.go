package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func raws(vs ...string) []json.RawMessage {
	var out []json.RawMessage
	for _, v := range vs {
		out = append(out, json.RawMessage(v))
	}
	return out
}

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name     string
		in       []string
		want     Grant
		problems int
	}{
		{"none", nil, Grant{}, 0},
		{"single", []string{`{"users":["ops","deploy"]}`}, Grant{"ops": {}, "deploy": {}}, 0},
		{"options", []string{`{"users":["deploy"],"options":["no-pty","no-agent-forwarding"]}`},
			Grant{"deploy": {"no-agent-forwarding", "no-pty"}}, 0},
		{"union of users", []string{`{"users":["a"]}`, `{"users":["b"]}`}, Grant{"a": {}, "b": {}}, 0},
		{"unrestricted wins", []string{`{"users":["a"],"options":["no-pty"]}`, `{"users":["a"]}`}, Grant{"a": {}}, 0},
		{"options intersect", []string{
			`{"users":["a"],"options":["no-pty","no-port-forwarding"]}`,
			`{"users":["a"],"options":["no-pty","no-agent-forwarding"]}`,
		}, Grant{"a": {"no-pty"}}, 0},
		{"disjoint options means none", []string{
			`{"users":["a"],"options":["no-pty"]}`,
			`{"users":["a"],"options":["no-port-forwarding"]}`,
		}, Grant{"a": {}}, 0},
		{"root only when listed", []string{`{"users":["root"]}`}, Grant{"root": {}}, 0},
		{"unknown option drops entry", []string{`{"users":["a"],"options":["permitopen=\"x:1\""]}`, `{"users":["b"]}`},
			Grant{"b": {}}, 1},
		{"unknown field drops entry", []string{`{"users":["a"],"from":"1.2.3.4"}`}, Grant{}, 1},
		{"malformed", []string{`{"users":"a"}`, `[1,2]`, `nope`}, Grant{}, 3},
		{"wildcard user", []string{`{"users":["*","ok"]}`}, Grant{"ok": {}}, 1},
		{"bad user name", []string{`{"users":["a b","-x","x,y","good"]}`}, Grant{"good": {}}, 3},
		{"empty users", []string{`{"users":[]}`}, Grant{}, 1},
		{"case normalisation", []string{`{"users":["a"],"options":["NO-PTY","no-x11-forwarding"]}`},
			Grant{"a": {"no-X11-forwarding", "no-pty"}}, 0},
		{"command ok", []string{`{"users":["a"],"options":["command=\"/usr/bin/rsync --server\""]}`},
			Grant{"a": {`command="/usr/bin/rsync --server"`}}, 0},
		{"command with quote rejected", []string{`{"users":["a"],"options":["command=\"x\" ,no-pty\""]}`}, Grant{}, 1},
		{"command with newline rejected", []string{`{"users":["a"],"options":["command=\"x\ny\""]}`}, Grant{}, 1},
		{"empty command rejected", []string{`{"users":["a"],"options":["command=\"\""]}`}, Grant{}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, probs := Evaluate(raws(tt.in...))
			if !g.Equal(tt.want) {
				t.Errorf("grant = %v, want %v", g, tt.want)
			}
			if len(probs) != tt.problems {
				t.Errorf("problems = %v, want %d", probs, tt.problems)
			}
		})
	}
}

func TestNormalizeOptionRejectsInjection(t *testing.T) {
	for _, o := range []string{
		`no-pty,command="sh"`, `from="*"`, `environment="A=B"`, `permitlisten="1"`,
		`cert-authority`, `restrict`, ``, `command=`, `command="a`,
	} {
		if _, err := NormalizeOption(o); err == nil {
			t.Errorf("NormalizeOption(%q) accepted", o)
		}
	}
}

func FuzzEvaluate(f *testing.F) {
	f.Add(`{"users":["ops"],"options":["no-pty"]}`)
	f.Add(`{"users":["a"],"options":["command=\"x\""]}`)
	f.Add(`{}`)
	f.Fuzz(func(t *testing.T, s string) {
		g, _ := Evaluate(raws(s))
		for u, opts := range g {
			if !ValidUser(u) {
				t.Fatalf("invalid user %q accepted", u)
			}
			for _, o := range opts {
				if strings.ContainsAny(o, "\n\r\x00,") && !strings.HasPrefix(o, `command="`) {
					t.Fatalf("unsafe option %q", o)
				}
				if n, err := NormalizeOption(o); err != nil || n != o {
					t.Fatalf("option %q not canonical", o)
				}
			}
		}
	})
}
