// Package policy parses the tsid app capability from the tailnet policy file
// and merges several grants into one effective grant.
//
// A capability value looks like:
//
//	{ "users": ["ops", "deploy"], "options": ["no-pty"] }
//
// When several grants apply to the same source, the most permissive result
// wins: users are combined, and for each user the options are dropped if any
// entry grants that user without options, otherwise the options common to all
// entries granting that user are kept.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// DefaultCapability is the capability name used when the config sets none.
const DefaultCapability = "github.com/jhnlsn/tailscale-id/cap/ssh"

// Entry is one capability value.
type Entry struct {
	Users   []string `json:"users"`
	Options []string `json:"options,omitempty"`
}

// Grant is the effective result: local user -> authorized_keys options.
// A user mapped to an empty slice has no options.
type Grant map[string][]string

// Users returns the granted users, sorted.
func (g Grant) Users() []string {
	out := make([]string, 0, len(g))
	for u := range g {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// Equal reports whether two grants are identical.
func (g Grant) Equal(o Grant) bool {
	if len(g) != len(o) {
		return false
	}
	for u, opts := range g {
		oo, ok := o[u]
		if !ok || !slices.Equal(opts, oo) {
			return false
		}
	}
	return true
}

// Problem describes a capability entry, user or option that was ignored.
type Problem struct {
	Entry  int    `json:"entry"`
	Reason string `json:"reason"`
}

func (p Problem) String() string { return fmt.Sprintf("capability entry %d: %s", p.Entry, p.Reason) }

var userRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

// ValidUser reports whether name is acceptable as a local account name.
func ValidUser(name string) bool {
	return userRE.MatchString(name) && !strings.HasSuffix(name, ".")
}

var flagOptions = map[string]string{
	"no-pty":              "no-pty",
	"no-agent-forwarding": "no-agent-forwarding",
	"no-port-forwarding":  "no-port-forwarding",
	"no-x11-forwarding":   "no-X11-forwarding",
}

// NormalizeOption validates an authorized_keys option against the allowlist
// and returns its canonical spelling.
func NormalizeOption(opt string) (string, error) {
	if canon, ok := flagOptions[strings.ToLower(opt)]; ok {
		return canon, nil
	}
	lower := strings.ToLower(opt)
	if strings.HasPrefix(lower, `command="`) && strings.HasSuffix(opt, `"`) && len(opt) >= len(`command=""`) {
		cmd := opt[len(`command="`) : len(opt)-1]
		if cmd == "" {
			return "", fmt.Errorf("option %q: empty command", opt)
		}
		if strings.ContainsAny(cmd, "\"\\\n\r\x00") {
			return "", fmt.Errorf("option %q: command may not contain quotes, backslashes or control characters", opt)
		}
		return `command="` + cmd + `"`, nil
	}
	return "", fmt.Errorf("option %q is not allowed", opt)
}

// Evaluate parses every capability value and merges them. Entries that are
// malformed or use an option outside the allowlist are dropped entirely, so
// a restriction tsid doesn't understand never turns into unrestricted access.
// Individual invalid user names are dropped from their entry.
func Evaluate(values []json.RawMessage) (Grant, []Problem) {
	type perUser struct {
		unrestricted bool
		sets         [][]string
	}
	acc := map[string]*perUser{}
	var problems []Problem

	for i, raw := range values {
		e, err := parseEntry(raw)
		if err != nil {
			problems = append(problems, Problem{Entry: i, Reason: err.Error()})
			continue
		}
		opts, err := normalizeOptions(e.Options)
		if err != nil {
			problems = append(problems, Problem{Entry: i, Reason: err.Error() + "; entry ignored"})
			continue
		}
		if len(e.Users) == 0 {
			problems = append(problems, Problem{Entry: i, Reason: "no users listed; entry ignored"})
			continue
		}
		for _, u := range e.Users {
			switch {
			case strings.ContainsAny(u, "*?"):
				problems = append(problems, Problem{Entry: i, Reason: fmt.Sprintf("user %q: wildcards are not supported", u)})
				continue
			case !ValidUser(u):
				problems = append(problems, Problem{Entry: i, Reason: fmt.Sprintf("user %q: invalid account name", u)})
				continue
			}
			pu := acc[u]
			if pu == nil {
				pu = &perUser{}
				acc[u] = pu
			}
			if len(opts) == 0 {
				pu.unrestricted = true
			} else {
				pu.sets = append(pu.sets, opts)
			}
		}
	}

	g := Grant{}
	for u, pu := range acc {
		if pu.unrestricted {
			g[u] = []string{}
			continue
		}
		g[u] = intersect(pu.sets)
	}
	return g, problems
}

func parseEntry(raw json.RawMessage) (Entry, error) {
	var e Entry
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return e, fmt.Errorf("malformed value: %v; entry ignored", err)
	}
	if dec.More() {
		return e, fmt.Errorf("malformed value: trailing data; entry ignored")
	}
	return e, nil
}

func normalizeOptions(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, o := range in {
		n, err := NormalizeOption(o)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

func intersect(sets [][]string) []string {
	if len(sets) == 0 {
		return []string{}
	}
	out := append([]string{}, sets[0]...)
	for _, s := range sets[1:] {
		out = slices.DeleteFunc(out, func(o string) bool { return !slices.Contains(s, o) })
	}
	return out
}
