// Package policy parses the tsid app capability from the tailnet policy file
// and merges several grants into one effective grant.
//
// A capability value looks like:
//
//	{ "users": ["ops", "deploy"], "options": ["no-pty"] }
//
// When several grants apply to the same source, users are combined. For each
// user an entry whose options are a subset of another entry's replaces it, so
// an entry without options wins outright. The options of the remaining entries
// all apply, because one authorized_keys line cannot express "either of these"
// and dropping an option would give more access than any entry allows. If they
// force different commands, the user gets no access and a problem is reported.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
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
	acc := map[string][]optionSet{}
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
			acc[u] = append(acc[u], optionSet{entry: i, opts: opts})
		}
	}

	g := Grant{}
	for _, u := range slices.Sorted(maps.Keys(acc)) {
		opts, conflict := merge(acc[u])
		if conflict >= 0 {
			problems = append(problems, Problem{Entry: conflict,
				Reason: fmt.Sprintf("user %q: forced command differs from another entry's; user not granted", u)})
			continue
		}
		g[u] = opts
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

// optionSet is the options one capability entry puts on a user.
type optionSet struct {
	entry int
	opts  []string
}

// merge combines the entries for one user (see the package comment). conflict
// is the entry whose forced command differs from an earlier one, or -1.
func merge(sets []optionSet) (opts []string, conflict int) {
	opts = []string{}
	command := ""
	for _, s := range sets {
		if slices.ContainsFunc(sets, func(o optionSet) bool {
			return len(o.opts) < len(s.opts) && subset(o.opts, s.opts)
		}) {
			continue // A less restricted entry already allows all of this.
		}
		for _, o := range s.opts {
			if strings.HasPrefix(o, `command="`) {
				if command != "" && command != o {
					return nil, s.entry
				}
				command = o
			}
			if !slices.Contains(opts, o) {
				opts = append(opts, o)
			}
		}
	}
	sort.Strings(opts)
	return opts, -1
}

func subset(a, b []string) bool {
	return !slices.ContainsFunc(a, func(o string) bool { return !slices.Contains(b, o) })
}
