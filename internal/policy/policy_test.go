package policy

import (
	"encoding/json"
	"slices"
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
		{"least restricted entry wins", []string{
			`{"users":["a"],"options":["no-pty","no-port-forwarding"]}`,
			`{"users":["a"],"options":["no-pty"]}`,
		}, Grant{"a": {"no-pty"}}, 0},
		{"overlapping options all apply", []string{
			`{"users":["a"],"options":["no-pty","no-port-forwarding"]}`,
			`{"users":["a"],"options":["no-pty","no-agent-forwarding"]}`,
		}, Grant{"a": {"no-agent-forwarding", "no-port-forwarding", "no-pty"}}, 0},
		{"disjoint options all apply", []string{
			`{"users":["a"],"options":["no-pty"]}`,
			`{"users":["a"],"options":["no-port-forwarding"]}`,
		}, Grant{"a": {"no-port-forwarding", "no-pty"}}, 0},
		{"command survives an unrelated option", []string{
			`{"users":["a"],"options":["command=\"backup\""]}`,
			`{"users":["a"],"options":["no-pty"]}`,
		}, Grant{"a": {`command="backup"`, "no-pty"}}, 0},
		{"different commands grant nothing", []string{
			`{"users":["a","b"],"options":["command=\"rrsync /a\""]}`,
			`{"users":["a"],"options":["command=\"rrsync /b\""]}`,
		}, Grant{"b": {`command="rrsync /a"`}}, 1},
		{"same command twice", []string{
			`{"users":["a"],"options":["command=\"backup\"","no-pty"]}`,
			`{"users":["a"],"options":["command=\"backup\""]}`,
		}, Grant{"a": {`command="backup"`}}, 0},
		{"an entry within another doesn't conflict", []string{
			`{"users":["a"],"options":["no-pty"]}`,
			`{"users":["a"],"options":["command=\"x\"","no-pty"]}`,
			`{"users":["a"],"options":["command=\"y\"","no-pty"]}`,
		}, Grant{"a": {"no-pty"}}, 0},
		{"unrestricted wins over commands", []string{
			`{"users":["a"],"options":["command=\"x\""]}`,
			`{"users":["a"],"options":["command=\"y\""]}`,
			`{"users":["a"]}`,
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

// Merging must never give more access than some single entry gives: the
// result keeps every restriction of at least one entry for that user.
func TestMergeNeverWidensAccess(t *testing.T) {
	sets := [][]string{
		{}, {"no-pty"}, {"no-port-forwarding"}, {"no-pty", "no-port-forwarding"},
		{`command="x"`}, {`command="y"`}, {`command="x"`, "no-pty"}, {`command="y"`, "no-port-forwarding"},
	}
	for _, a := range sets {
		for _, b := range sets {
			for _, c := range sets {
				entries := [][]string{a, b, c}
				var in []string
				for _, opts := range entries {
					e, err := json.Marshal(Entry{Users: []string{"u"}, Options: opts})
					if err != nil {
						t.Fatal(err)
					}
					in = append(in, string(e))
				}
				g, problems := Evaluate(raws(in...))
				got, ok := g["u"]
				if !ok {
					if len(problems) == 0 {
						t.Fatalf("%q: refused without a reported problem", in)
					}
					continue
				}
				if !slices.ContainsFunc(entries, func(e []string) bool {
					return !slices.ContainsFunc(e, func(o string) bool { return !slices.Contains(got, o) })
				}) {
					t.Fatalf("%q: merged to %q, which is wider than every entry", in, got)
				}
			}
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

// Permuting a policy or duplicating a matching entry cannot change access.
func TestPolicyOrderAndDuplicates(t *testing.T) {
	a := `{"users":["ops","deploy"],"options":["no-pty"]}`
	b := `{"users":["deploy"],"options":["command=\"backup\""]}`
	c := `{"users":["deploy"],"options":["command=\"restore\""]}`
	for _, entries := range [][]string{{a, b}, {b, a, b}, {a, b, c}, {c, b, a, c}} {
		g, problems := Evaluate(raws(entries...))
		want := Grant{"ops": {"no-pty"}}
		if slices.Contains(entries, c) {
			if len(problems) != 1 || !strings.Contains(problems[0].String(), "forced command") {
				t.Fatalf("missing conflict: %v", problems)
			}
		} else {
			want["deploy"] = []string{`command="backup"`, "no-pty"}
			if len(problems) != 0 {
				t.Fatalf("unexpected conflict: %v", problems)
			}
		}
		if !g.Equal(want) || !slices.IsSorted(g.Users()) || len(g.Users()) != len(want) {
			t.Errorf("entries %v: grant %v, want %v", entries, g, want)
		}
	}
}
