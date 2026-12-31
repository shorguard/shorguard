package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"

	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
	"github.com/shorguard/shorguard/internal/tlsparse"
)

const (
	maxStreamBuf  = 64 << 10 // stop buffering a direction after 64 KiB
	maxPending    = 64       // out-of-order segments held per direction
	flowIdleLimit = 30 * time.Second
	curveWait     = 5 * time.Second // how long to wait for a TLS 1.2 curve after the ServerHello
)

var pgSSLRequest = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST"), []byte("PUT "), []byte("HEAD"),
	[]byte("DELE"), []byte("PATC"), []byte("OPTI"), []byte("CONN"),
}

var h2cPreface = []byte("PRI * HTTP/2.0")

type flowKey struct {
	ifindex        int
	client, server netip.AddrPort
}

// stream reassembles one direction of a TCP connection, but only the first
// maxStreamBuf bytes: we only ever need the opening handshake.
type stream struct {
	started bool
	next    uint32
	buf     []byte
	pending map[uint32][]byte
	skip    int // bytes at the start of buf that belong to a pre-TLS exchange
}

func (s *stream) data() []byte {
	if s.skip >= len(s.buf) {
		return nil
	}
	return s.buf[s.skip:]
}

func (s *stream) add(seq uint32, data []byte) {
	if !s.started || len(data) == 0 || len(s.buf) >= maxStreamBuf {
		return
	}
	if d := int32(s.next - seq); d > 0 { // retransmission or overlap
		if int(d) >= len(data) {
			return
		}
		data = data[d:]
		seq = s.next
	}
	if seq != s.next {
		if s.pending == nil {
			s.pending = map[uint32][]byte{}
		}
		if len(s.pending) < maxPending {
			s.pending[seq] = append([]byte(nil), data...)
		}
		return
	}
	s.append(data)
	for len(s.pending) > 0 && len(s.buf) < maxStreamBuf {
		progressed := false
		for pseq, pdata := range s.pending {
			d := int32(s.next - pseq)
			if d < 0 {
				continue
			}
			delete(s.pending, pseq)
			if int(d) < len(pdata) {
				s.append(pdata[d:])
			}
			progressed = true
		}
		if !progressed {
			break
		}
	}
}

func (s *stream) append(data []byte) {
	room := maxStreamBuf - len(s.buf)
	if len(data) > room {
		data = data[:room]
	}
	s.buf = append(s.buf, data...)
	s.next += uint32(len(data))
}

type flow struct {
	key       flowKey
	clientISN uint32
	c2s, s2c  stream
	lastSeen  time.Time
	proto     string
	pgSSL     bool
	ch        *tlsparse.ClientHello
	sh        *tlsparse.ServerHello // set while waiting for the TLS 1.2 curve
	shAt      time.Time
	done      bool
}

// Tracker follows new TCP connections just long enough to classify their
// opening handshake, then forgets them.
type Tracker struct {
	flows    map[flowKey]*flow
	emit     func(*model.Handshake)
	ifname   func(int) string
	maxFlows int
	lastGC   time.Time
}

// NewTracker returns a Tracker that calls emit for every classified connection.
// ifname may be nil.
func NewTracker(emit func(*model.Handshake), ifname func(int) string) *Tracker {
	if ifname == nil {
		ifname = func(int) string { return "" }
	}
	return &Tracker{flows: map[flowKey]*flow{}, emit: emit, ifname: ifname, maxFlows: 100_000}
}

// Flows returns the number of connections currently being tracked.
func (t *Tracker) Flows() int { return len(t.flows) }

// Tick expires idle flows. Call it periodically when no packets arrive.
func (t *Tracker) Tick(now time.Time) {
	if now.Sub(t.lastGC) > 5*time.Second {
		t.gc(now)
		t.lastGC = now
	}
}

// Handle processes one decoded TCP segment seen on interface ifindex.
func (t *Tracker) Handle(ifindex int, seg Segment, now time.Time) {
	t.Tick(now)
	fwd := flowKey{ifindex, seg.Src, seg.Dst} // segment sent by the client
	rev := flowKey{ifindex, seg.Dst, seg.Src} // segment sent by the server

	switch {
	case seg.syn() && !seg.ack():
		if f, ok := t.flows[fwd]; ok && f.clientISN == seg.Seq {
			return // duplicate SYN (retransmit or loopback double capture)
		}
		if old, ok := t.flows[fwd]; ok { // port reused
			t.flush(old)
			delete(t.flows, fwd)
		}
		if len(t.flows) >= t.maxFlows {
			return
		}
		f := &flow{key: fwd, clientISN: seg.Seq, lastSeen: now}
		f.c2s.started = true
		f.c2s.next = seg.Seq + 1
		t.flows[fwd] = f
		return
	case seg.syn() && seg.ack():
		if f, ok := t.flows[rev]; ok && !f.s2c.started {
			f.s2c.started = true
			f.s2c.next = seg.Seq + 1
			f.lastSeen = now
		}
		return
	}

	f, fromClient := t.flows[fwd], true
	if f == nil {
		f, fromClient = t.flows[rev], false
	}
	if f == nil {
		return
	}
	f.lastSeen = now
	if len(seg.Payload) > 0 {
		if fromClient {
			f.c2s.add(seg.Seq, seg.Payload)
		} else {
			f.s2c.add(seg.Seq, seg.Payload)
		}
		t.inspect(f, now)
	}
	if f.done || seg.fin() {
		t.flush(f)
		delete(t.flows, f.key)
	}
}

func (t *Tracker) gc(now time.Time) {
	for k, f := range t.flows {
		if f.done || now.Sub(f.lastSeen) > flowIdleLimit || (f.sh != nil && now.Sub(f.shAt) > curveWait) {
			t.flush(f)
			delete(t.flows, k)
		}
	}
}

// flush emits a TLS 1.2 handshake that is still waiting for its curve, so a
// connection is recorded even if the curve never shows up.
func (t *Tracker) flush(f *flow) {
	if !f.done && f.sh != nil {
		t.finish(f, model.ProtoTLS, f.ch, f.sh, f.shAt)
	}
}

func (t *Tracker) inspect(f *flow, now time.Time) {
	if f.done {
		return
	}
	c := f.c2s.data()

	if f.proto == "" {
		if f.pgSSL {
			// Waiting for the server's one-byte answer to SSLRequest.
			if len(f.s2c.buf) == 0 {
				return
			}
			if f.s2c.buf[0] != 'S' {
				t.finish(f, model.ProtoPGPlain, nil, nil, now)
				return
			}
			f.s2c.skip = 1
			if len(c) < 3 {
				return
			}
		} else if len(c) == 0 {
			if len(f.s2c.buf) > 0 { // server spoke first (SMTP, MySQL, ...)
				t.finish(f, model.ProtoUnknown, nil, nil, now)
			}
			return
		}

		switch {
		case tlsparse.LooksLikeTLS(c):
			f.proto = model.ProtoTLS
		case !f.pgSSL && bytes.HasPrefix(c, pgSSLRequest):
			f.pgSSL = true
			f.c2s.skip = len(pgSSLRequest)
			return
		case len(c) < 4:
			return // wait for more bytes before deciding
		case hasAnyPrefix(c, httpMethods):
			t.finish(f, model.ProtoHTTP, nil, nil, now)
			return
		case bytes.HasPrefix(c, h2cPreface):
			t.finish(f, model.ProtoH2C, nil, nil, now)
			return
		default:
			t.finish(f, model.ProtoUnknown, nil, nil, now)
			return
		}
	}

	if f.proto != model.ProtoTLS {
		return
	}
	if f.ch == nil {
		typ, body, err := tlsparse.ReadHandshake(c)
		if err == tlsparse.ErrIncomplete {
			return
		}
		if err != nil || typ != tlsparse.TypeClientHello {
			f.done = true
			return
		}
		ch, err := tlsparse.ParseClientHello(body)
		if err != nil {
			f.done = true
			return
		}
		f.ch = ch
	}
	if f.sh == nil {
		typ, body, err := tlsparse.ReadHandshake(f.s2c.data())
		if err == tlsparse.ErrIncomplete {
			return
		}
		if err != nil || typ != tlsparse.TypeServerHello {
			f.done = true
			return
		}
		sh, err := tlsparse.ParseServerHello(body)
		if err != nil {
			f.done = true
			return
		}
		if sh.Version >= tlsparse.VersionTLS13 || !tlsparse.UsesECDHE(sh.CipherSuite) {
			t.finish(f, model.ProtoTLS, f.ch, sh, now)
			return
		}
		f.sh, f.shAt = sh, now
	}
	// TLS 1.2 and older: the curve follows the certificate, a few segments later.
	group, err := tlsparse.ServerCurve(f.s2c.data())
	if err == tlsparse.ErrIncomplete && len(f.s2c.buf) < maxStreamBuf {
		return
	}
	f.sh.SelectedGroup = group
	t.flush(f)
}

func (t *Tracker) finish(f *flow, proto string, ch *tlsparse.ClientHello, sh *tlsparse.ServerHello, now time.Time) {
	f.done = true
	h := &model.Handshake{
		Time:      now,
		Interface: t.ifname(f.key.ifindex),
		Client:    model.Endpoint{IP: f.key.client.Addr().String(), Port: f.key.client.Port()},
		Server:    model.Endpoint{IP: f.key.server.Addr().String(), Port: f.key.server.Port()},
		Protocol:  proto,
	}
	if ch != nil {
		sum := sha256.Sum256(ch.Random[:])
		h.ID = hex.EncodeToString(sum[:8])
	} else {
		h.ID = fmt.Sprintf("%s-%08x", proto, f.clientISN)
	}
	Classify(h, ch, sh)
	t.emit(h)
}

// Classify fills in the tier, groups and findings of h.
func Classify(h *model.Handshake, ch *tlsparse.ClientHello, sh *tlsparse.ServerHello) {
	switch h.Protocol {
	case model.ProtoHTTP, model.ProtoH2C, model.ProtoPGPlain:
		h.Tier = tier.Plaintext
		h.Findings = append(h.Findings, model.FindingPlaintext)
		return
	case model.ProtoTLS:
	default:
		h.Tier = tier.Unknown
		return
	}
	if ch == nil || sh == nil {
		h.Tier = tier.Unknown
		return
	}

	h.SNI = ch.ServerName
	h.ALPN = ch.ALPN
	offeredPQ := false
	for _, g := range ch.SupportedGroups {
		if tier.IsGREASE(g) {
			continue
		}
		h.OfferedGroups = append(h.OfferedGroups, tier.Lookup(g).Name)
		offeredPQ = offeredPQ || tier.IsPQ(g)
	}
	for _, g := range ch.KeyShareGroups {
		if !tier.IsGREASE(g) {
			h.KeyShareGroups = append(h.KeyShareGroups, tier.Lookup(g).Name)
		}
	}

	h.TLSVersion = versionName(sh.Version)
	h.HelloRetry = sh.HelloRetryRequest
	if h.HelloRetry {
		h.Findings = append(h.Findings, model.FindingHelloRetry)
	}

	if sh.Version < tlsparse.VersionTLS13 {
		h.Tier = tier.Classical
		h.Findings = append(h.Findings, model.FindingLegacyTLS)
		if sh.SelectedGroup != 0 { // 0: no ECDHE, a resumed session, or not observed
			g := tier.Lookup(sh.SelectedGroup)
			h.SelectedGroup = g.Name
			if g.WeakCurve {
				h.Findings = append(h.Findings, model.FindingWeakCurve)
			}
		}
		if offeredPQ && ch.MaxVersion() >= tlsparse.VersionTLS13 {
			h.Findings = append(h.Findings, model.FindingServerDeclinedPQ)
		}
		return
	}

	g := tier.Lookup(sh.SelectedGroup)
	h.SelectedGroup = g.Name
	h.Tier = g.Tier
	if g.Deprecated {
		h.Findings = append(h.Findings, model.FindingDeprecatedGroup)
	}
	if g.WeakCurve {
		h.Findings = append(h.Findings, model.FindingWeakCurve)
	}
	switch {
	case !offeredPQ:
		h.Findings = append(h.Findings, model.FindingClientNoPQ)
	case g.Tier == tier.Classical:
		h.Findings = append(h.Findings, model.FindingServerDeclinedPQ)
	}
}

func versionName(v uint16) string {
	switch v {
	case tlsparse.VersionTLS10:
		return "TLS1.0"
	case tlsparse.VersionTLS11:
		return "TLS1.1"
	case tlsparse.VersionTLS12:
		return "TLS1.2"
	case tlsparse.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func hasAnyPrefix(b []byte, prefixes [][]byte) bool {
	for _, p := range prefixes {
		if bytes.HasPrefix(b, p) {
			return true
		}
	}
	return false
}
