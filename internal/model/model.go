// Package model holds the data types shared by the agent, its HTTP API and sgctl.
package model

import (
	"strings"
	"time"

	"github.com/shorguard/shorguard/internal/tier"
)

// Protocols detected at the start of a TCP stream.
const (
	ProtoTLS     = "tls"
	ProtoHTTP    = "http"
	ProtoH2C     = "h2c"
	ProtoPGPlain = "postgres"
	ProtoUnknown = "unknown"
)

// Findings attached to a handshake or edge.
const (
	// FindingServerDeclinedPQ: the client offered a PQ group but the server
	// picked a classical one. Usually fixed by upgrading the server side.
	FindingServerDeclinedPQ = "server_declined_pq"
	// FindingClientNoPQ: the client did not offer any PQ group.
	FindingClientNoPQ = "client_no_pq"
	// FindingLegacyTLS: TLS 1.2 or older, which has no standard PQ key exchange.
	FindingLegacyTLS = "legacy_tls"
	// FindingDeprecatedGroup: a pre-standard PQ group (e.g. X25519Kyber768Draft00).
	FindingDeprecatedGroup = "deprecated_group"
	// FindingWeakCurve: classical ECDH on a curve under 384 bits (such as
	// secp256r1 or x25519), in any TLS version. NIST deprecated these in December 2026 and disallows them for
	// key establishment after 2027, ahead of P-384 and P-521. NIST does not
	// list x25519 by name; it is included for its 128-bit strength. Hybrids
	// with ML-KEM are not flagged. A resumed TLS 1.2 session has no key
	// exchange, so it is not flagged either.
	FindingWeakCurve = "weak_curve"
	// FindingHelloRetry: the server forced a HelloRetryRequest (extra round trip).
	FindingHelloRetry = "hello_retry"
	// FindingPlaintext: no TLS at all.
	FindingPlaintext = "plaintext"
	// FindingMixedTiers: one workload pair negotiated different tiers over
	// time. Typical cause: version skew across replicas, or a downgrade.
	FindingMixedTiers = "mixed_tiers"
)

// Endpoint is one side of a connection, resolved to a Kubernetes identity
// where possible.
type Endpoint struct {
	IP        string `json:"ip"`
	Port      uint16 `json:"port"`
	Kind      string `json:"kind"` // pod, node, service, external, unresolved
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Workload  string `json:"workload"`
	Node      string `json:"node,omitempty"`
}

// Handshake is one observed connection setup.
type Handshake struct {
	ID             string    `json:"id"`
	Time           time.Time `json:"time"`
	Interface      string    `json:"interface,omitempty"`
	Client         Endpoint  `json:"client"`
	Server         Endpoint  `json:"server"`
	Protocol       string    `json:"protocol"`
	TLSVersion     string    `json:"tlsVersion,omitempty"`
	SNI            string    `json:"sni,omitempty"`
	ALPN           []string  `json:"alpn,omitempty"`
	OfferedGroups  []string  `json:"offeredGroups,omitempty"`
	KeyShareGroups []string  `json:"keyShareGroups,omitempty"`
	SelectedGroup  string    `json:"selectedGroup,omitempty"`
	HelloRetry     bool      `json:"helloRetry,omitempty"`
	Tier           tier.Tier `json:"tier"`
	Findings       []string  `json:"findings,omitempty"`
}

// Peer identifies a workload for aggregation.
type Peer struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Workload  string `json:"workload"`
}

// Edge aggregates handshakes between two workloads on one server port.
type Edge struct {
	Source  Peer              `json:"source"`
	Dest    Peer              `json:"dest"`
	Port    uint16            `json:"port"`
	Count   int               `json:"count"`
	ByTier  map[tier.Tier]int `json:"byTier"`
	ByGroup map[string]int    `json:"byGroup"`
	// ByVersion counts TLS connections by negotiated version, such as TLS1.3.
	ByVersion map[string]int `json:"byVersion,omitempty"`
	Findings  map[string]int `json:"findings,omitempty"`
	Worst     tier.Tier      `json:"worstTier"`
	Last      tier.Tier      `json:"lastTier"`
	LastSeen  time.Time      `json:"lastSeen"`
	SNI       string         `json:"sni,omitempty"`
}

// Merge folds o into e. Both must describe the same source, dest and port.
func (e *Edge) Merge(o *Edge) {
	e.Count += o.Count
	if e.ByTier == nil {
		e.ByTier = map[tier.Tier]int{}
	}
	if e.ByGroup == nil {
		e.ByGroup = map[string]int{}
	}
	for k, v := range o.ByTier {
		e.ByTier[k] += v
	}
	for k, v := range o.ByGroup {
		e.ByGroup[k] += v
	}
	for k, v := range o.ByVersion {
		if e.ByVersion == nil {
			e.ByVersion = map[string]int{}
		}
		e.ByVersion[k] += v
	}
	for k, v := range o.Findings {
		if e.Findings == nil {
			e.Findings = map[string]int{}
		}
		e.Findings[k] += v
	}
	e.Worst = tier.Worst(e.Worst, o.Worst)
	if o.LastSeen.After(e.LastSeen) {
		e.LastSeen = o.LastSeen
		e.Last = o.Last
		if o.SNI != "" {
			e.SNI = o.SNI
		}
	}
	e.markMixed()
}

func (e *Edge) markMixed() {
	if len(e.ByTier) > 1 {
		if e.Findings == nil {
			e.Findings = map[string]int{}
		}
		e.Findings[FindingMixedTiers] = len(e.ByTier)
	}
}

// AddHandshake folds a single handshake into the edge.
func (e *Edge) AddHandshake(h *Handshake) {
	var byVersion map[string]int
	if h.TLSVersion != "" {
		byVersion = map[string]int{h.TLSVersion: 1}
	}
	e.Merge(&Edge{
		Count:     1,
		ByTier:    map[tier.Tier]int{h.Tier: 1},
		ByGroup:   map[string]int{groupOrProto(h): 1},
		ByVersion: byVersion,
		Findings:  findingsMap(h.Findings),
		Worst:     h.Tier,
		Last:      h.Tier,
		LastSeen:  h.Time,
		SNI:       h.SNI,
	})
}

func groupOrProto(h *Handshake) string {
	if h.SelectedGroup != "" {
		return h.SelectedGroup
	}
	if h.Protocol == ProtoTLS && h.TLSVersion != "" {
		return h.TLSVersion
	}
	return h.Protocol
}

// GroupTier returns the tier of a ByGroup label. Labels that are not a key
// exchange group are a TLS version (no group was observed) or a protocol.
// It reports false for a group it does not know.
func GroupTier(label string) (tier.Tier, bool) {
	switch {
	case label == ProtoHTTP || label == ProtoH2C || label == ProtoPGPlain:
		return tier.Plaintext, true
	case label == ProtoUnknown || label == ProtoTLS:
		return tier.Unknown, true
	case strings.HasPrefix(label, "TLS1."):
		return tier.Classical, true
	}
	g, ok := tier.ByName(label)
	return g.Tier, ok
}

func findingsMap(fs []string) map[string]int {
	if len(fs) == 0 {
		return nil
	}
	m := make(map[string]int, len(fs))
	for _, f := range fs {
		m[f]++
	}
	return m
}

// ConnectionsResponse is returned by the agent's /v1/connections endpoint.
type ConnectionsResponse struct {
	Node      string    `json:"node"`
	Version   string    `json:"version"`
	StartedAt time.Time `json:"startedAt"`
	Edges     []*Edge   `json:"edges"`
}

// HandshakesResponse is returned by the agent's /v1/handshakes endpoint.
type HandshakesResponse struct {
	Node       string       `json:"node"`
	Handshakes []*Handshake `json:"handshakes"`
}
