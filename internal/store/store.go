// Package store keeps recent handshakes and per-workload-pair aggregates in
// memory and serves them over HTTP.
package store

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
)

const (
	recentCap = 2000
	dedupeTTL = 2 * time.Minute
)

type edgeKey struct {
	src, dst model.Peer
	port     uint16
}

// Store is safe for concurrent use.
type Store struct {
	node, version string
	started       time.Time

	mu     sync.Mutex
	recent []*model.Handshake // ring buffer
	head   int
	seen   map[string]time.Time
	edges  map[edgeKey]*model.Edge
	lastGC time.Time
}

// New creates an empty Store.
func New(node, version string) *Store {
	return &Store{
		node: node, version: version, started: time.Now(),
		seen:  map[string]time.Time{},
		edges: map[edgeKey]*model.Edge{},
	}
}

func peerOf(ep model.Endpoint) model.Peer {
	return model.Peer{Kind: ep.Kind, Namespace: ep.Namespace, Workload: ep.Workload}
}

// Add records a handshake. Duplicates (same handshake seen on several
// interfaces) are dropped. It reports whether h was new.
func (s *Store) Add(h *model.Handshake) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h.Time.Sub(s.lastGC) > dedupeTTL {
		for id, t := range s.seen {
			if h.Time.Sub(t) > dedupeTTL {
				delete(s.seen, id)
			}
		}
		s.lastGC = h.Time
	}
	if _, dup := s.seen[h.ID]; dup {
		return false
	}
	s.seen[h.ID] = h.Time

	if len(s.recent) < recentCap {
		s.recent = append(s.recent, h)
	} else {
		s.recent[s.head] = h
		s.head = (s.head + 1) % recentCap
	}

	k := edgeKey{src: peerOf(h.Client), dst: peerOf(h.Server), port: h.Server.Port}
	e, ok := s.edges[k]
	if !ok {
		e = &model.Edge{Source: k.src, Dest: k.dst, Port: k.port}
		s.edges[k] = e
	}
	e.AddHandshake(h)
	return true
}

// Edges returns a copy of all aggregates.
func (s *Store) Edges() []*model.Edge {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*model.Edge, 0, len(s.edges))
	for _, e := range s.edges {
		c := *e
		c.ByTier = cloneMap(e.ByTier)
		c.ByGroup = cloneMap(e.ByGroup)
		c.Findings = cloneMap(e.Findings)
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// Recent returns up to limit handshakes, newest first.
func (s *Store) Recent(limit int) []*model.Handshake {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.recent)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]*model.Handshake, 0, limit)
	for i := 0; i < limit; i++ {
		idx := (s.head - 1 - i + 2*n) % n
		if n < recentCap {
			idx = n - 1 - i
		}
		out = append(out, s.recent[idx])
	}
	return out
}

func cloneMap[K comparable, V any](m map[K]V) map[K]V {
	if m == nil {
		return nil
	}
	c := make(map[K]V, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// Handler serves the agent API:
//
//	GET /v1/connections  aggregated edges (model.ConnectionsResponse)
//	GET /v1/handshakes   recent handshakes (?limit=N)
//	GET /metrics         Prometheus text format
//	GET /healthz
func (s *Store) Handler(ready func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/connections", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, model.ConnectionsResponse{Node: s.node, Version: s.version, StartedAt: s.started, Edges: s.Edges()})
	})
	mux.HandleFunc("GET /v1/handshakes", func(w http.ResponseWriter, r *http.Request) {
		limit := 200
		fmt.Sscanf(r.URL.Query().Get("limit"), "%d", &limit)
		writeJSON(w, model.HandshakesResponse{Node: s.node, Handshakes: s.Recent(limit)})
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.WriteMetrics(w)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if ready != nil && !ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// WriteMetrics writes Prometheus counters derived from the aggregates.
func (s *Store) WriteMetrics(w io.Writer) {
	edges := s.Edges()
	fmt.Fprintln(w, "# HELP shorguard_handshakes_total Connections observed, by workload pair, tier and key exchange group.")
	fmt.Fprintln(w, "# TYPE shorguard_handshakes_total counter")
	for _, e := range edges {
		for g, n := range e.ByGroup {
			fmt.Fprintf(w, "shorguard_handshakes_total{src_namespace=%q,src_workload=%q,dst_namespace=%q,dst_workload=%q,port=\"%d\",group=%q,tier=%q} %d\n",
				e.Source.Namespace, e.Source.Workload, e.Dest.Namespace, e.Dest.Workload, e.Port, g, groupTier(e, g), n)
		}
	}
	fmt.Fprintln(w, "# HELP shorguard_edges Workload pairs currently tracked, by worst tier.")
	fmt.Fprintln(w, "# TYPE shorguard_edges gauge")
	counts := map[tier.Tier]int{}
	for _, e := range edges {
		counts[e.Worst]++
	}
	for _, t := range []tier.Tier{tier.Plaintext, tier.Unknown, tier.Classical, tier.PQ, tier.CNSA2} {
		fmt.Fprintf(w, "shorguard_edges{worst_tier=%q} %d\n", t, counts[t])
	}
}

// groupTier recovers the tier for a group label. Plaintext protocols and
// TLS version labels (TLS 1.2 without an observed curve) map to fixed tiers.
func groupTier(e *model.Edge, g string) tier.Tier {
	switch {
	case g == model.ProtoHTTP || g == model.ProtoH2C || g == model.ProtoPGPlain:
		return tier.Plaintext
	case g == model.ProtoUnknown || g == model.ProtoTLS:
		return tier.Unknown
	case strings.HasPrefix(g, "TLS1."):
		return tier.Classical
	}
	if gr, ok := tier.ByName(g); ok {
		return gr.Tier
	}
	return e.Worst
}
