// Package metrics renders tsid's counters in the Prometheus text format.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jhnlsn/tailscale-id/internal/exchange"
)

// Source is what the metrics endpoint reports on.
type Source struct {
	Server *exchange.Server // nil on clients
	Client *exchange.Client
	Now    func() time.Time
}

// Handler serves /metrics.
func (s *Source) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.Write(w)
	})
	return mux
}

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Write renders every metric.
func (s *Source) Write(w io.Writer) {
	now := s.now()
	if s.Server != nil {
		g := s.Server.Grants()
		users := 0
		keys := 0
		nodes := g.SortedNodes()
		for _, n := range nodes {
			users += len(n.Users)
			keys += len(n.Keys) + len(n.Presented)
		}
		gauge(w, "tsid_server_grants", "Client nodes holding a grant on this server.", float64(len(nodes)))
		gauge(w, "tsid_server_granted_users", "Sum over nodes of local users granted.", float64(users))
		gauge(w, "tsid_server_keys", "Login keys currently authorized.", float64(keys))
		gauge(w, "tsid_server_heartbeat_age_seconds", "Seconds since the server state heartbeat.", age(g.Heartbeat, now))
		ex, rej := s.Server.Stats.Snapshot()
		counter(w, "tsid_server_exchanges_total", "Exchanges accepted for evaluation.", float64(ex))
		fmt.Fprintf(w, "# HELP tsid_server_rejections_total Exchanges or grants rejected, by reason.\n# TYPE tsid_server_rejections_total counter\n")
		reasons := make([]string, 0, len(rej))
		for r := range rej {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		for _, r := range reasons {
			fmt.Fprintf(w, "tsid_server_rejections_total{reason=%q} %d\n", label(r), rej[r])
		}
	}
	if s.Client != nil {
		h := s.Client.Hosts()
		gauge(w, "tsid_client_hosts", "Servers whose host keys this client holds.", float64(len(h.Hosts)))
		gauge(w, "tsid_client_heartbeat_age_seconds", "Seconds since the client state heartbeat.", age(h.Heartbeat, now))
		ok, fail := s.Client.Stats.Snapshot()
		counter(w, "tsid_client_exchanges_total", "Successful exchanges started by this node.", float64(ok))
		counter(w, "tsid_client_exchange_failures_total", "Failed exchanges started by this node.", float64(fail))
	}
}

func age(t, now time.Time) float64 {
	if t.IsZero() {
		return -1
	}
	return now.Sub(t).Seconds()
}

func gauge(w io.Writer, name, help string, v float64) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, v)
}

func counter(w io.Writer, name, help string, v float64) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %g\n", name, help, name, name, v)
}

func label(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 100 {
		s = s[:100]
	}
	return s
}
