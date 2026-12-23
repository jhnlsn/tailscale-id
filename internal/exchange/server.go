package exchange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/jhnlsn/tailscale-id/internal/policy"
	"github.com/jhnlsn/tailscale-id/internal/proof"
	"github.com/jhnlsn/tailscale-id/internal/sshkeys"
	"github.com/jhnlsn/tailscale-id/internal/store"
	"github.com/jhnlsn/tailscale-id/internal/tailnet"
)

// GrantEvent is passed to the change hook when a grant is added, changed or
// dropped.
type GrantEvent struct {
	Event  string // store.EventGrant*
	Node   string
	Name   string
	Users  policy.Grant
	Keys   []string
	Reason string
}

// Server holds the grants this node has accepted and answers exchanges.
type Server struct {
	PolicyAccount string // Limit app grants to the installed login.
	LocalUser     string // Personal mode: the receiving machine chooses this login.
	TN            tailnet.Client
	Capability    string
	GrantTTL      time.Duration
	StatePath     string
	// Publish runs in commit order under the grants lock. It must not call Server methods.
	Publish func(*store.Grants) error
	// RequireProof rejects login keys without a valid proof of possession.
	RequireProof bool
	Shadow       bool
	Audit        *store.Audit
	Log          *slog.Logger
	// HostKeys returns this node's host public keys.
	HostKeys func() []sshkeys.Key
	// LocalPresented supplies this login's own imports, never received keys.
	LocalPresented func(*tailnet.Status) []sshkeys.DeviceKey
	// OnChange, if set, is called (synchronously) after a grant changes.
	OnChange func(GrantEvent)
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Rate limits exchanges per source address.
	Rate  rate.Limit
	Burst int

	mu     sync.Mutex
	grants *store.Grants

	limMu    sync.Mutex
	limiters map[string]*limiterEntry

	Stats Stats
}

type limiterEntry struct {
	lim  *rate.Limiter
	seen time.Time
}

// Stats are counters exported as metrics.
type Stats struct {
	mu         sync.Mutex
	Exchanges  int64
	Rejections map[string]int64
}

func (s *Stats) reject(reason string) {
	// Keep metric label cardinality bounded: drop details after ':' or digits.
	if i := strings.IndexAny(reason, ":0123456789"); i > 0 {
		reason = strings.TrimSpace(reason[:i])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Rejections == nil {
		s.Rejections = map[string]int64{}
	}
	s.Rejections[reason]++
}

func (s *Stats) exchange() {
	s.mu.Lock()
	s.Exchanges++
	s.mu.Unlock()
}

// Snapshot returns a copy of the counters.
func (s *Stats) Snapshot() (int64, map[string]int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]int64{}
	for k, v := range s.Rejections {
		m[k] = v
	}
	return s.Exchanges, m
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Load reads existing grants from disk.
func (s *Server) Load() error {
	g, err := store.LoadGrants(s.StatePath)
	if err != nil {
		return err
	}
	s.mu.Lock()
	// Pre-v2 grants have no trustworthy account scope. Require republication.
	for _, entries := range []map[string]*store.NodeGrant{g.Nodes, g.Pending} {
		for id, ng := range entries {
			if ng == nil || !policy.ValidUser(ng.Account) || id != grantID(ng.StableID, ng.Account) {
				delete(entries, id)
				continue
			}
			// Never carry approvals between personal and policy mode.
			if (s.PolicyAccount != "" && ng.Account != s.PolicyAccount) || (ng.OwnerID != 0) != (s.LocalUser != "") || (s.LocalUser != "" && ng.Account != s.LocalUser) {
				delete(entries, id)
			}
		}
	}
	g.Local = nil // Rebuild from local imports on recheck.
	s.grants = g
	s.mu.Unlock()
	return nil
}

// Grants returns a deep-enough copy of the current grants for read-only use.
func (s *Server) Grants() *store.Grants {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensure()
	data, _ := json.Marshal(s.grants)
	var cp store.Grants
	_ = json.Unmarshal(data, &cp)
	return &cp
}

// audit records a decision. A failure is logged: auditing must not block
// access decisions.
func (s *Server) audit(r store.AuditRecord) {
	if err := s.Audit.Write(r); err != nil {
		s.log().Warn("audit write failed", "err", err)
	}
}

func (s *Server) ensure() {
	if s.grants == nil {
		s.grants = &store.Grants{Schema: store.GrantSchemaVersion, Nodes: map[string]*store.NodeGrant{}}
	}
	if s.grants.Pending == nil {
		s.grants.Pending = map[string]*store.NodeGrant{}
	}
}

// persistLocked writes the grants with a fresh heartbeat. s.mu must be held.
func (s *Server) persistLocked() error {
	s.ensure()
	s.grants.Schema = store.GrantSchemaVersion
	s.grants.Heartbeat = s.now().UTC()
	s.grants.Shadow = s.Shadow
	if err := store.WriteJSON(s.StatePath, s.grants, 0600); err != nil {
		return err
	}
	if s.Publish != nil {
		return s.Publish(s.grants)
	}
	return nil
}

// StopPublishing waits for in-flight writes before the agent releases its lock.
func (s *Server) StopPublishing() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Publish = nil
}

// Heartbeat rewrites the state file with a fresh heartbeat. readers of the
// state (tsid authorized-keys) refuse stale state, so this must run well
// within heartbeat_max_age.
func (s *Server) Heartbeat() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistLocked()
}

// allow applies the per-node rate limit. key is the node's stable ID, or the
// source address before the node is known. With tailscaled in userspace
// networking mode every connection arrives from loopback, so limiting by
// node rather than address keeps nodes from starving each other.
func (s *Server) allow(key string) bool {
	r, b := s.Rate, s.Burst
	if r == 0 {
		r = rate.Every(2 * time.Second)
	}
	if b == 0 {
		b = 10
	}
	if key == "*" {
		r, b = 50, 200
	}
	s.limMu.Lock()
	defer s.limMu.Unlock()
	if s.limiters == nil {
		s.limiters = map[string]*limiterEntry{}
	}
	now := s.now()
	if len(s.limiters) > 4096 {
		for k, v := range s.limiters {
			if now.Sub(v.seen) > 10*time.Minute {
				delete(s.limiters, k)
			}
		}
	}
	e := s.limiters[key]
	if e == nil {
		e = &limiterEntry{lim: rate.NewLimiter(r, b)}
		s.limiters[key] = e
	}
	e.seen = now
	return e.lim.Allow()
}

// Handler returns the HTTP handler for exchange and discovery.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+Path, s.authenticated(s.serveExchange))
	mux.HandleFunc("GET "+infoPath, s.authenticated(s.serveInfo))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) fail(w http.ResponseWriter, code int, reason string, rec store.AuditRecord) {
	s.Stats.reject(reason)
	rec.Event = store.EventRejected
	if rec.Reason == "" {
		rec.Reason = reason
	}
	s.audit(rec)
	s.log().Info("exchange rejected", "reason", rec.Reason, "node", rec.Node, "remote", remoteOf(rec))
	writeJSON(w, code, ErrorResponse{Error: reason, MinProto: MinProto, MaxProto: Proto})
}

func remoteOf(r store.AuditRecord) string {
	if r.Evidence != nil {
		return r.Evidence.RemoteAddr
	}
	return ""
}

func evidence(remote string, who *tailnet.WhoIs) *store.Evidence {
	e := &store.Evidence{RemoteAddr: remote}
	if who != nil {
		e.StableID = who.Node.StableID
		e.NodeKey = who.Node.NodeKey
		e.UserLogin = who.Node.UserLogin
		e.Tags = who.Node.Tags
		e.Expired = who.Node.Expired
		for _, c := range who.Caps {
			e.CapValues = append(e.CapValues, string(c))
		}
	}
	return e
}

// fromWebPage reports whether a request looks like it came from a web page
// rather than an agent. A browser shares its device's tailnet identity, so
// WhoIs can't tell them apart. Agents of every release connect by address and
// send neither header. A name in Host is what DNS rebinding produces.
func fromWebPage(r *http.Request) bool {
	if len(r.Header.Values("Origin")) > 0 || r.Header.Get("Sec-Fetch-Site") != "" {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err != nil
}

func (s *Server) authenticated(next func(http.ResponseWriter, *http.Request, *tailnet.WhoIs)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {

		if _, err := netip.ParseAddrPort(r.RemoteAddr); err != nil {
			s.fail(w, http.StatusForbidden, "unidentifiable source", store.AuditRecord{Evidence: &store.Evidence{RemoteAddr: r.RemoteAddr}})
			return
		}
		// Before the source is known: limit each source address (except
		// loopback, which tailscaled in userspace mode uses for everyone), then
		// apply a global limit that protects the LocalAPI. The per-node limit
		// below is the one well-behaved peers meet.
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && !ap.Addr().Unmap().IsLoopback() && !s.allow("ip:"+ap.Addr().Unmap().String()) {
			s.Stats.reject("rate limited")
			writeJSON(w, http.StatusTooManyRequests, ErrorResponse{Error: "rate limited"})
			return
		}
		if !s.allow("*") {
			s.Stats.reject("rate limited")
			writeJSON(w, http.StatusTooManyRequests, ErrorResponse{Error: "rate limited"})
			return
		}
		if fromWebPage(r) {
			s.fail(w, http.StatusForbidden, "browser requests are not accepted", store.AuditRecord{Evidence: evidence(r.RemoteAddr, nil)})
			return
		}
		who, err := s.TN.WhoIs(r.Context(), r.RemoteAddr, s.Capability)
		if err != nil {
			reason := "source is not a tailnet node"
			if !errors.Is(err, tailnet.ErrNotFound) {
				reason = "cannot identify source"
				s.log().Warn("whois failed", "remote", r.RemoteAddr, "err", err)
			}
			s.fail(w, http.StatusForbidden, reason, store.AuditRecord{Evidence: evidence(r.RemoteAddr, nil)})
			return
		}
		if !s.allow("node:" + who.Node.StableID) {
			s.Stats.reject("rate limited")
			writeJSON(w, http.StatusTooManyRequests, ErrorResponse{Error: "rate limited"})
			return
		}
		next(w, r, who)
	}
}

func (s *Server) serveExchange(w http.ResponseWriter, r *http.Request, who *tailnet.WhoIs) {
	ev := evidence(r.RemoteAddr, who)
	base := store.AuditRecord{Node: who.Node.StableID, Name: who.Node.ShortName, Evidence: ev}

	// A web page can send other types without asking; JSON needs a CORS
	// preflight, which this server never answers.
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		s.fail(w, http.StatusUnsupportedMediaType, "content type must be application/json", base)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	req, err := DecodeRequest(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.fail(w, http.StatusRequestEntityTooLarge, "request too large", base)
			return
		}
		s.fail(w, http.StatusBadRequest, "bad request: "+err.Error(), base)
		return
	}
	if !ProtoSupported(req.Proto) {
		s.fail(w, http.StatusBadRequest, fmt.Sprintf("unsupported protocol version %d", req.Proto), base)
		return
	}
	if req.NodeID != who.Node.StableID {
		base.Reason = fmt.Sprintf("node_id %q does not match WhoIs %q", req.NodeID, who.Node.StableID)
		s.fail(w, http.StatusForbidden, "node_id does not match the connecting node", base)
		return
	}
	if who.Node.Expired {
		s.fail(w, http.StatusForbidden, "node key expired", base)
		return
	}
	st, err := s.TN.Status(r.Context())
	if err != nil || !st.Running() || st.Self.Expired || st.Self.StableID == "" {
		s.fail(w, http.StatusServiceUnavailable, "local identity unavailable", base)
		return
	}
	if s.LocalUser != "" {
		if req.Account != "" || !st.Self.SameOwner(who.Node) {
			s.fail(w, http.StatusForbidden, "personal exchange requires the same Tailscale owner and no destination account", base)
			return
		}
	} else if s.PolicyAccount != "" && req.Account != s.PolicyAccount {
		s.fail(w, http.StatusForbidden, "account is not the configured login", base)
		return
	} else if !policy.ValidUser(req.Account) {
		s.fail(w, http.StatusBadRequest, "missing or invalid publishing account", base)
		return
	}
	s.Stats.exchange()

	resp, err := s.apply(r.Context(), who, req, ev, st)
	if err != nil {
		s.log().Error("persisting grants", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{Error: "could not persist grants"})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// Account names cannot contain a colon. Keep simultaneous users independent.
func grantID(node, account string) string { return node + ":" + account }

func accountGrant(g policy.Grant, account string) policy.Grant {
	if opts, ok := g[account]; ok {
		return policy.Grant{account: opts}
	}
	return policy.Grant{}
}

// Bound pending state even if a peer submits a different account every time.
// The caller holds s.mu and has removed any earlier entry for this account.
func (s *Server) canPend(node string) bool {
	count := 0
	for _, ng := range s.grants.Pending {
		if ng.StableID == node {
			count++
		}
	}
	return count < 32
}

// apply evaluates one exchange and updates the stored grant.
func (s *Server) apply(ctx context.Context, who *tailnet.WhoIs, req *Request, ev *store.Evidence, st *tailnet.Status) (*Response, error) {
	self := st.Self
	now := s.now().UTC()
	rc := Receipt{AcceptedUsers: []string{}, AcceptedKeys: []string{}, Shadow: s.Shadow}

	serverID := self.StableID
	account := req.Account
	var ownerID int64
	grant, problems := policy.Evaluate(who.Caps)
	if s.LocalUser != "" {
		account = s.LocalUser
		ownerID = self.UserID
		grant = policy.Grant{account: nil}
		problems = nil
	} else {
		grant = accountGrant(grant, account)
	}
	for _, p := range problems {
		rc.Rejected = append(rc.Rejected, Rejection{Reason: p.String()})
	}

	var keys []sshkeys.Key
	var signer sshkeys.Key
	seen := map[string]bool{}
	for i, lk := range req.LoginKeys {
		if i >= sshkeys.MaxKeys {
			rc.Rejected = append(rc.Rejected, Rejection{Reason: fmt.Sprintf("more than %d keys; the rest were ignored", sshkeys.MaxKeys)})
			break
		}
		k, err := sshkeys.Parse(lk.Key, lk.Comment)
		if err != nil {
			rc.Rejected = append(rc.Rejected, Rejection{Key: shortKey(lk.Key), Reason: err.Error()})
			continue
		}
		if seen[k.String()] {
			continue
		}
		if s.LocalUser != "" || s.RequireProof || lk.Proof != nil {
			if err := proof.Verify(lk.Proof, req.NodeID, serverID, req.Account, k, now); err != nil {
				reason := err.Error()
				if lk.Proof == nil {
					reason = "server requires proof of possession; set prove_keys = true on the client"
				}
				rc.Rejected = append(rc.Rejected, Rejection{Key: k.Fingerprint(), Reason: reason})
				continue
			}
		}
		if req.Presentation != nil && lk.Proof != nil && req.Presentation.Signer == k.Fingerprint() {
			signer = k
		}
		seen[k.String()] = true
		keys = append(keys, k)
		if lk.UserHint != "" {
			if _, ok := grant[lk.UserHint]; !ok {
				rc.Rejected = append(rc.Rejected, Rejection{Key: k.Fingerprint(), Reason: fmt.Sprintf("user %q not granted", lk.UserHint)})
			}
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })

	var dropReason string
	switch {
	case s.LocalUser == "" && len(who.Caps) == 0:
		dropReason = "no tsid capability for this source"
	case len(grant) == 0:
		dropReason = "publishing account not granted"
	case len(keys) == 0:
		dropReason = "no valid login keys presented"
	}

	var presented []store.PresentedKey
	if p := req.Presentation; p != nil {
		rc.PresentationHandled = true
		switch {
		case dropReason != "":
			// Never pend a presentation or allow it to create its own grant.
		case len(p.Keys) > sshkeys.MaxKeys:
			rc.Rejected = append(rc.Rejected, Rejection{Reason: "too many presented keys"})
		case signer.Type == "" || p.Verify(req.NodeID, serverID, req.Account, signer, now) != nil:
			rc.Rejected = append(rc.Rejected, Rejection{Reason: "presentation requires a signature from a proved login key"})
		default:
			var rejected []Rejection
			presented, rejected = s.resolvePresented(ctx, st, who.Node, account, grant[account], p.Keys)
			rc.Rejected = append(rc.Rejected, rejected...)
		}
	}

	s.mu.Lock()
	s.ensure()
	id := grantID(who.Node.StableID, account)
	prev := s.grants.Nodes[id]
	var event GrantEvent
	delete(s.grants.Pending, id)
	if dropReason != "" {
		rc.Rejected = append(rc.Rejected, Rejection{Reason: dropReason})
		if len(grant) == 0 && len(keys) > 0 && s.canPend(who.Node.StableID) {
			s.grants.Pending[id] = &store.NodeGrant{Account: account, OwnerID: ownerID,
				StableID: who.Node.StableID, Name: who.Node.ShortName, UserLogin: who.Node.UserLogin,
				IPs: append([]netip.Addr(nil), who.Node.IPs...), Users: policy.Grant{}, Keys: keys,
				FirstSeen: now, Refreshed: now, Rechecked: now, Expires: now.Add(s.GrantTTL),
			}
		}
		if prev != nil {
			delete(s.grants.Nodes, id)
			event = GrantEvent{Event: store.EventGrantDropped, Node: prev.StableID, Name: prev.Name, Reason: dropReason}
		}
	} else {
		ng := &store.NodeGrant{Account: account, OwnerID: ownerID,
			StableID:  who.Node.StableID,
			Name:      who.Node.ShortName,
			UserLogin: who.Node.UserLogin,
			IPs:       append([]netip.Addr(nil), who.Node.IPs...),
			Users:     grant,
			Keys:      keys,
			Presented: presented,
			FirstSeen: now,
			Refreshed: now,
			Rechecked: now,
			Expires:   now.Add(s.GrantTTL),
		}
		for _, p := range problems {
			ng.Problems = append(ng.Problems, p.String())
		}
		kind := store.EventGrantAdded
		if prev != nil {
			ng.FirstSeen = prev.FirstSeen
			kind = store.EventGrantRefreshed
			if !prev.Users.Equal(grant) || !slices.Equal(fps(prev.Keys), fps(keys)) || !slices.Equal(prev.IPs, ng.IPs) || !equalPresented(prev.Presented, ng.Presented) {
				kind = store.EventGrantChanged
			}
		}
		s.grants.Nodes[id] = ng
		event = GrantEvent{Event: kind, Node: ng.StableID, Name: ng.Name, Users: grant, Keys: grantFingerprints(ng)}
		rc.AcceptedUsers = grant.Users()
		rc.AcceptedKeys = event.Keys
		rc.ExpiresIn = int64(s.GrantTTL / time.Second)
	}
	err := s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}

	if event.Event != "" {
		s.audit(store.AuditRecord{Event: event.Event, Node: event.Node, Name: event.Name,
			Users: event.Users, Keys: event.Keys, Reason: event.Reason, Evidence: ev})
		if event.Event != store.EventGrantRefreshed {
			s.log().Info("grant "+event.Event, "node", event.Node, "name", event.Name, "users", event.Users.Users(), "reason", event.Reason)
			if s.OnChange != nil {
				s.OnChange(event)
			}
		}
	} else if dropReason != "" {
		s.audit(store.AuditRecord{Event: store.EventRejected, Node: who.Node.StableID, Name: who.Node.ShortName, Reason: dropReason, Evidence: ev})
		s.Stats.reject(dropReason)
	}

	var hk []string
	if s.HostKeys != nil {
		for _, k := range s.HostKeys() {
			hk = append(hk, k.String())
		}
	}
	names := self.Names()
	return &Response{Proto: Proto, NodeID: serverID, HostKeys: hk, Names: names, Receipt: rc}, nil
}

func fps(keys []sshkeys.Key) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.Fingerprint())
	}
	return out
}

func shortKey(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// Recheck re-runs WhoIs for every stored node. Grants whose node left the
// tailnet or expired are dropped, grants that lost the capability are moved
// to Pending, pending nodes that gained it are granted, and anything past
// its TTL is forgotten. It reports whether anything changed.
func (s *Server) Recheck(ctx context.Context) (bool, error) {
	now := s.now().UTC()
	// While tailscaled is stopped or still starting, WhoIs finds nobody.
	// That says nothing about who is on the tailnet, so keep grants instead of
	// dropping every one. Their keys lapse heartbeat_max_age after the last
	// successful check.
	st, statusErr := s.TN.Status(ctx)
	netmapUsable := statusErr == nil && st.Running()

	s.mu.Lock()
	s.ensure()
	var snap []store.NodeGrant
	for _, ng := range s.grants.Nodes {
		snap = append(snap, *ng)
	}
	for _, ng := range s.grants.Pending {
		snap = append(snap, *ng)
	}
	s.mu.Unlock()
	sort.Slice(snap, func(i, j int) bool { return snap[i].StableID < snap[j].StableID })

	var local *store.NodeGrant
	if netmapUsable {
		local = s.localGrant(ctx, st, now)
	}
	results := make([]recheck, 0, len(snap))
	var firstErr error
	for _, ng := range snap {
		r := recheck{before: ng}
		switch {
		case now.After(ng.Expires):
			r.drop = "grant TTL expired without a refresh"
		case !netmapUsable && ng.OwnerID != 0:
			r.drop = "personal identity unavailable"
		case !netmapUsable:
			if len(ng.Presented) == 0 {
				continue
			}
			// Keep direct policy keys, but fail closed for other devices.
			r.unverified = true
		case len(ng.IPs) == 0:
			r.drop = "no tailnet addresses"
		default:
			who, err := s.TN.WhoIs(ctx, ng.IPs[0].String(), s.Capability)
			if err != nil && ng.OwnerID != 0 {
				r.drop = "personal peer identity unavailable"
				break
			}
			if errors.Is(err, tailnet.ErrNotFound) {
				r.drop = "node left the tailnet"
				break
			}
			if err != nil {
				// Can't tell; keep the grant. Its key lapses heartbeat_max_age
				// after the last successful check.
				if firstErr == nil {
					firstErr = err
				}
				if len(ng.Presented) == 0 {
					continue
				}
				r.unverified = true
				break
			}
			r.ev = evidence(ng.IPs[0].String(), who)
			switch {
			case who.Node.StableID != ng.StableID:
				r.drop = "address now belongs to another node"
			case who.Node.Expired:
				r.drop = "node key expired"
			case ng.OwnerID != 0:
				if ng.OwnerID != st.Self.UserID || !st.Self.SameOwner(who.Node) || ng.Account != s.LocalUser {
					r.drop = "personal trust changed"
				} else {
					r.users = policy.Grant{ng.Account: nil}
					r.ips = append([]netip.Addr(nil), who.Node.IPs...)
				}
			default:
				r.users, _ = policy.Evaluate(who.Caps)
				r.users = accountGrant(r.users, ng.Account)
				r.ips = append([]netip.Addr(nil), who.Node.IPs...)
			}
			if len(r.users) > 0 && len(ng.Presented) > 0 {
				r.presented, _ = s.resolvePresented(ctx, st, who.Node, ng.Account, r.users[ng.Account], presentations(ng.Presented))
			}
		}
		results = append(results, r)
	}

	s.mu.Lock()
	localEvent, changed := s.updateLocalLocked(local)
	var events []GrantEvent
	var audits []store.AuditRecord
	if localEvent.Event != "" {
		events = append(events, localEvent)
		audits = append(audits, store.AuditRecord{Event: localEvent.Event, Node: localEvent.Node, Name: localEvent.Name,
			Users: localEvent.Users, Keys: localEvent.Keys, Reason: localEvent.Reason})
	}
	for _, r := range results {
		e, ch := s.applyRecheckLocked(r, now)
		changed = changed || ch
		if e.Event != "" {
			events = append(events, e)
			audits = append(audits, store.AuditRecord{Event: e.Event, Node: e.Node, Name: e.Name,
				Users: e.Users, Keys: e.Keys, Reason: e.Reason, Evidence: r.ev})
		}
	}
	if changed {
		if err := s.persistLocked(); err != nil {
			firstErr = errors.Join(firstErr, err)
		}
	}
	s.mu.Unlock()

	for _, a := range audits {
		s.audit(a)
	}
	for _, e := range events {
		s.log().Info("grant "+e.Event, "node", e.Node, "name", e.Name, "users", e.Users.Users(), "reason", e.Reason)
		if s.OnChange != nil {
			s.OnChange(e)
		}
	}
	return changed, firstErr
}

// recheck is what one WhoIs re-check found.
type recheck struct {
	before     store.NodeGrant
	unverified bool // withdraw presentations without refreshing the direct grant
	presented  []store.PresentedKey
	drop       string // non-empty: forget the node
	users      policy.Grant
	ips        []netip.Addr
	ev         *store.Evidence
}

// applyRecheckLocked applies one result unless an exchange replaced the
// entry while WhoIs was running. s.mu must be held.
func (s *Server) applyRecheckLocked(r recheck, now time.Time) (GrantEvent, bool) {
	id := grantID(r.before.StableID, r.before.Account)
	cur, granted := s.grants.Nodes[id]
	if !granted {
		cur = s.grants.Pending[id]
	}
	if cur == nil || !cur.Refreshed.Equal(r.before.Refreshed) {
		return GrantEvent{}, false
	}
	event := GrantEvent{Node: cur.StableID, Name: cur.Name, Keys: grantFingerprints(cur)}

	if r.drop != "" {
		delete(s.grants.Nodes, id)
		delete(s.grants.Pending, id)
		if !granted {
			return GrantEvent{}, true
		}
		event.Event, event.Reason = store.EventGrantDropped, r.drop
		return event, true
	}

	if r.unverified {
		// Preserve the last successful check so the direct grant still lapses.
		cur.Presented = nil
		event.Event, event.Users, event.Keys = store.EventGrantChanged, cur.Users, fps(cur.Keys)
		event.Reason = "presenter identity unavailable"
		return event, true
	}
	presentedChanged := !equalPresented(cur.Presented, r.presented)
	cur.Presented = r.presented
	ipsChanged := !slices.Equal(cur.IPs, r.ips)
	usersChanged := !cur.Users.Equal(r.users)
	// After a gap (failed lookups, a sleeping machine) the published key may
	// have expired. Publish the new check now instead of at the next heartbeat.
	overdue := now.Sub(cur.Rechecked) > time.Minute
	cur.IPs, cur.Rechecked = r.ips, now
	switch {
	case granted && len(r.users) == 0:
		delete(s.grants.Nodes, id)
		cur.Users = policy.Grant{}
		s.grants.Pending[id] = cur
		event.Event, event.Reason = store.EventGrantDropped, "capability removed"
	case !granted && len(r.users) > 0:
		delete(s.grants.Pending, id)
		cur.Users = r.users
		s.grants.Nodes[id] = cur
		event.Event, event.Users, event.Reason = store.EventGrantAdded, r.users, "policy now grants access"
	case granted && (usersChanged || ipsChanged || presentedChanged):
		event.Keys = grantFingerprints(cur)
		cur.Users = r.users
		event.Event, event.Users, event.Reason = store.EventGrantChanged, r.users, "policy, addresses or presented keys changed"
	default:
		return GrantEvent{}, ipsChanged || overdue
	}
	return event, true
}

// Serve runs an HTTP server for exchange and discovery on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	err := hs.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
