package capture

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
	"github.com/shorguard/shorguard/internal/tlsparse"
)

var (
	clientAP = netip.MustParseAddrPort("10.244.1.7:51234")
	serverAP = netip.MustParseAddrPort("10.244.2.9:8443")
)

// ipv4TCP builds a minimal IPv4+TCP packet.
func ipv4TCP(src, dst netip.AddrPort, seq uint32, flags uint8, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12] = 5 << 4
	tcp[13] = flags
	copy(tcp[20:], payload)
	ip := make([]byte, 20, 20+len(tcp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(tcp)))
	ip[8] = 64
	ip[9] = protoTCP
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	return append(ip, tcp...)
}

type harness struct {
	t      *testing.T
	tr     *Tracker
	got    []*model.Handshake
	cSeq   uint32
	sSeq   uint32
	now    time.Time
	ifindx int
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, cSeq: 1000, sSeq: 900000, now: time.Unix(1_800_000_000, 0), ifindx: 3}
	h.tr = NewTracker(func(hs *model.Handshake) { h.got = append(h.got, hs) }, nil)
	return h
}

func (h *harness) feed(pkt []byte) {
	seg, ok := DecodeTCP(etherTypeIPv4, pkt)
	if !ok {
		h.t.Fatal("DecodeTCP failed on test packet")
	}
	h.now = h.now.Add(time.Millisecond)
	h.tr.Handle(h.ifindx, seg, h.now)
}

func (h *harness) open() {
	h.feed(ipv4TCP(clientAP, serverAP, h.cSeq, flagSYN, nil))
	h.feed(ipv4TCP(serverAP, clientAP, h.sSeq, flagSYN|flagACK, nil))
	h.cSeq++
	h.sSeq++
}

// send splits data into chunks of size n and returns the packets (in order).
func split(src, dst netip.AddrPort, seq *uint32, data []byte, n int) [][]byte {
	var out [][]byte
	for len(data) > 0 {
		k := min(n, len(data))
		out = append(out, ipv4TCP(src, dst, *seq, flagACK, data[:k]))
		*seq += uint32(k)
		data = data[k:]
	}
	return out
}

type recConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *recConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// realTLS returns the bytes each side writes during a real handshake.
func realTLS(t *testing.T, clientCurves, serverCurves []tls.CurveID) (cb, sb []byte) {
	t.Helper()
	return realTLSConfig(t, &tls.Config{CurvePreferences: clientCurves}, &tls.Config{CurvePreferences: serverCurves})
}

func realTLSConfig(t *testing.T, client, server *tls.Config) (cb, sb []byte) {
	t.Helper()
	client.InsecureSkipVerify = true // test only
	client.ServerName = "ledger.payments.svc"
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if server.Certificates == nil {
		server.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvRec := make(chan *recConn, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvRec <- nil
			return
		}
		rc := &recConn{Conn: raw}
		s := tls.Server(rc, server)
		s.SetDeadline(time.Now().Add(5 * time.Second))
		_ = s.Handshake()
		srvRec <- rc
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	crc := &recConn{Conn: raw}
	c := tls.Client(crc, client)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	s := <-srvRec
	raw.Close()
	s.Conn.Close()
	return crc.buf.Bytes(), s.buf.Bytes()
}

func TestTrackerTLSHybridWithReordering(t *testing.T) {
	cb, sb := realTLS(t, nil, nil)
	h := newHarness(t)
	h.open()

	cPkts := split(clientAP, serverAP, &h.cSeq, cb, 300)
	sPkts := split(serverAP, clientAP, &h.sSeq, sb, 500)
	// Deliver client packets in reverse order and one duplicate to exercise reassembly.
	for i := len(cPkts) - 1; i >= 0; i-- {
		h.feed(cPkts[i])
	}
	h.feed(cPkts[0])
	for _, p := range sPkts {
		h.feed(p)
		h.feed(p) // loopback-style double capture
	}

	if len(h.got) != 1 {
		t.Fatalf("got %d handshakes, want 1", len(h.got))
	}
	hs := h.got[0]
	if hs.Tier != tier.PQ || hs.SelectedGroup != "X25519MLKEM768" || hs.TLSVersion != "TLS1.3" {
		t.Errorf("got tier=%s group=%s version=%s", hs.Tier, hs.SelectedGroup, hs.TLSVersion)
	}
	if hs.SNI != "ledger.payments.svc" {
		t.Errorf("SNI = %q", hs.SNI)
	}
	if hs.Client.IP != "10.244.1.7" || hs.Server.Port != 8443 {
		t.Errorf("endpoints = %+v -> %+v", hs.Client, hs.Server)
	}
	if h.tr.Flows() != 0 {
		t.Errorf("flow not released after classification")
	}
}

func TestTrackerServerDeclinedPQ(t *testing.T) {
	cb, sb := realTLS(t, nil, []tls.CurveID{tls.X25519})
	h := newHarness(t)
	h.open()
	for _, p := range split(clientAP, serverAP, &h.cSeq, cb, 1400) {
		h.feed(p)
	}
	for _, p := range split(serverAP, clientAP, &h.sSeq, sb, 1400) {
		h.feed(p)
	}
	if len(h.got) != 1 {
		t.Fatalf("got %d handshakes", len(h.got))
	}
	hs := h.got[0]
	if hs.Tier != tier.Classical || !contains(hs.Findings, model.FindingServerDeclinedPQ) {
		t.Errorf("tier=%s findings=%v", hs.Tier, hs.Findings)
	}
}

func tls12(curves ...tls.CurveID) *tls.Config {
	return &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: curves}
}

func TestTrackerTLS12Curve(t *testing.T) {
	for _, c := range []struct {
		curve tls.CurveID
		group string
		weak  bool
	}{{tls.X25519, "x25519", true}, {tls.CurveP256, "secp256r1", true}, {tls.CurveP384, "secp384r1", false}} {
		// The client offers TLS 1.3 and PQ; the server is stuck on 1.2.
		cb, sb := realTLSConfig(t, &tls.Config{}, tls12(c.curve))
		h := newHarness(t)
		h.open()
		for _, p := range split(clientAP, serverAP, &h.cSeq, cb, 1400) {
			h.feed(p)
		}
		sPkts := split(serverAP, clientAP, &h.sSeq, sb, 100)
		for i := len(sPkts) - 1; i >= 0; i-- { // reordered
			h.feed(sPkts[i])
		}
		if len(h.got) != 1 {
			t.Fatalf("%s: got %d handshakes, want 1", c.group, len(h.got))
		}
		hs := h.got[0]
		if hs.Tier != tier.Classical || hs.TLSVersion != "TLS1.2" || hs.SelectedGroup != c.group ||
			!contains(hs.Findings, model.FindingLegacyTLS) ||
			!contains(hs.Findings, model.FindingServerDeclinedPQ) ||
			contains(hs.Findings, model.FindingWeakCurve) != c.weak {
			t.Errorf("%s: got %+v", c.group, hs)
		}
		if h.tr.Flows() != 0 {
			t.Errorf("%s: flow not released", c.group)
		}
	}
}

// A TLS 1.2 connection whose curve is never seen is still recorded, once.
func TestTrackerTLS12CurveMissing(t *testing.T) {
	cb, sb := realTLSConfig(t, tls12(), tls12())
	helloLen := 5 + int(sb[3])<<8 + int(sb[4])
	for name, end := range map[string]func(h *harness){
		"fin":     func(h *harness) { h.feed(ipv4TCP(serverAP, clientAP, h.sSeq, flagACK|flagFIN, nil)) },
		"rst":     func(h *harness) { h.feed(ipv4TCP(clientAP, serverAP, h.cSeq, flagRST, nil)) },
		"timeout": func(h *harness) { h.tr.Tick(h.now.Add(curveWait + time.Second)) },
		"port reuse": func(h *harness) {
			h.feed(ipv4TCP(clientAP, serverAP, h.cSeq+5000, flagSYN, nil))
			h.feed(ipv4TCP(clientAP, serverAP, h.cSeq+5001, flagRST, nil))
		},
	} {
		h := newHarness(t)
		h.open()
		for _, p := range split(clientAP, serverAP, &h.cSeq, cb, 1400) {
			h.feed(p)
		}
		h.feed(split(serverAP, clientAP, &h.sSeq, sb[:helloLen], 1400)[0])
		if len(h.got) != 0 {
			t.Fatalf("%s: emitted before the curve", name)
		}
		seen := h.now
		end(h)
		if len(h.got) != 1 {
			t.Fatalf("%s: got %d handshakes, want 1", name, len(h.got))
		}
		hs := h.got[0]
		if hs.SelectedGroup != "" || hs.Tier != tier.Classical || !hs.Time.Equal(seen) ||
			!contains(hs.Findings, model.FindingLegacyTLS) || contains(hs.Findings, model.FindingWeakCurve) {
			t.Errorf("%s: got %+v", name, hs)
		}
		if h.tr.Flows() != 0 {
			t.Errorf("%s: flow not released", name)
		}
	}
}

// Resumed sessions skip the key exchange, so there is no curve to report.
func TestTrackerTLS12Resumed(t *testing.T) {
	client, server := tls12(), tls12()
	client.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	realTLSConfig(t, client, server)
	cb, sb := realTLSConfig(t, client, server)
	h := newHarness(t)
	h.open()
	for _, p := range split(clientAP, serverAP, &h.cSeq, cb, 1400) {
		h.feed(p)
	}
	for _, p := range split(serverAP, clientAP, &h.sSeq, sb, 1400) {
		h.feed(p)
	}
	if len(h.got) != 1 || h.got[0].SelectedGroup != "" || contains(h.got[0].Findings, model.FindingWeakCurve) {
		t.Fatalf("got %+v", h.got)
	}
}

func TestTrackerPlaintextHTTP(t *testing.T) {
	h := newHarness(t)
	h.open()
	h.feed(ipv4TCP(clientAP, serverAP, h.cSeq, flagACK, []byte("POST /v1/completions HTTP/1.1\r\nHost: llm\r\n\r\n")))
	if len(h.got) != 1 || h.got[0].Tier != tier.Plaintext || h.got[0].Protocol != model.ProtoHTTP {
		t.Fatalf("got %+v", h.got)
	}
}

func TestTrackerPostgresSSLRequest(t *testing.T) {
	cb, sb := realTLS(t, nil, nil)
	h := newHarness(t)
	h.open()
	h.feed(ipv4TCP(clientAP, serverAP, h.cSeq, flagACK, pgSSLRequest))
	h.cSeq += uint32(len(pgSSLRequest))
	h.feed(ipv4TCP(serverAP, clientAP, h.sSeq, flagACK, []byte("S")))
	h.sSeq++
	for _, p := range split(clientAP, serverAP, &h.cSeq, cb, 1400) {
		h.feed(p)
	}
	for _, p := range split(serverAP, clientAP, &h.sSeq, sb, 1400) {
		h.feed(p)
	}
	if len(h.got) != 1 || h.got[0].Tier != tier.PQ {
		t.Fatalf("got %+v", h.got)
	}
}

func TestTrackerPostgresPlain(t *testing.T) {
	h := newHarness(t)
	h.open()
	h.feed(ipv4TCP(clientAP, serverAP, h.cSeq, flagACK, pgSSLRequest))
	h.feed(ipv4TCP(serverAP, clientAP, h.sSeq, flagACK, []byte("N")))
	if len(h.got) != 1 || h.got[0].Protocol != model.ProtoPGPlain || h.got[0].Tier != tier.Plaintext {
		t.Fatalf("got %+v", h.got)
	}
}

func TestTrackerIgnoresMidStream(t *testing.T) {
	h := newHarness(t)
	// No SYN observed: connection predates the agent and must be ignored.
	h.feed(ipv4TCP(clientAP, serverAP, 5, flagACK, []byte("GET / HTTP/1.1\r\n\r\n")))
	if len(h.got) != 0 {
		t.Fatalf("got %d handshakes for a connection without SYN", len(h.got))
	}
}

func TestDecodeTCPRejectsFragments(t *testing.T) {
	p := ipv4TCP(clientAP, serverAP, 1, flagACK, []byte("x"))
	p[6] = 0x20 // MF flag
	if _, ok := DecodeTCP(etherTypeIPv4, p); ok {
		t.Error("fragment accepted")
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// synthetic builds minimal TLS 1.3 hellos for a group Go cannot negotiate
// yet (e.g. MLKEM1024), with realistically sized key shares.
func syntheticHellos(group uint16, clientShare, serverShare int) (cb, sb []byte) {
	u16 := func(b []byte, v int) []byte { return append(b, byte(v>>8), byte(v)) }
	vec16 := func(b, body []byte) []byte { return append(u16(b, len(body)), body...) }
	ext := func(b []byte, typ int, body []byte) []byte { return vec16(u16(b, typ), body) }
	record := func(msgType byte, body []byte) []byte {
		hs := append([]byte{msgType, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
		var out []byte
		for len(hs) > 0 { // split into <=16 KiB records
			n := min(len(hs), 1<<14)
			out = append(out, 0x16, 0x03, 0x01, byte(n>>8), byte(n))
			out = append(out, hs[:n]...)
			hs = hs[n:]
		}
		return out
	}
	random := make([]byte, 32)
	rand.Read(random)

	// ClientHello
	var exts []byte
	exts = ext(exts, 43, []byte{2, 0x03, 0x04})                         // supported_versions
	exts = ext(exts, 10, vec16(nil, u16(u16(nil, int(group)), 0x001d))) // supported_groups
	share := vec16(u16(nil, int(group)), make([]byte, clientShare))     // key_share entry
	exts = ext(exts, 51, vec16(nil, share))
	body := u16(nil, 0x0303)
	body = append(body, random...)
	body = append(body, 0)              // session id
	body = vec16(body, []byte{0x13, 1}) // cipher suites
	body = append(body, 1, 0)           // compression
	body = vec16(body, exts)
	cb = record(1, body)

	// ServerHello
	exts = nil
	exts = ext(exts, 43, []byte{0x03, 0x04})
	exts = ext(exts, 51, vec16(u16(nil, int(group)), make([]byte, serverShare)))
	body = u16(nil, 0x0303)
	srand := make([]byte, 32)
	rand.Read(srand)
	body = append(body, srand...)
	body = append(body, 0)
	body = u16(body, 0x1301)
	body = append(body, 0)
	body = vec16(body, exts)
	sb = record(2, body)
	return cb, sb
}

func TestTrackerCNSA2MLKEM1024AcrossSegments(t *testing.T) {
	// ML-KEM-1024: encapsulation key 1568 bytes, ciphertext 1568 bytes.
	cb, sb := syntheticHellos(0x0202, 1568, 1568)
	h := newHarness(t)
	h.open()
	for _, p := range split(clientAP, serverAP, &h.cSeq, cb, 1448) {
		h.feed(p)
	}
	for _, p := range split(serverAP, clientAP, &h.sSeq, sb, 1448) {
		h.feed(p)
	}
	if len(h.got) != 1 {
		t.Fatalf("got %d handshakes", len(h.got))
	}
	if hs := h.got[0]; hs.Tier != tier.CNSA2 || hs.SelectedGroup != "MLKEM1024" {
		t.Errorf("tier=%s group=%s", hs.Tier, hs.SelectedGroup)
	}
}

func TestClassifyWeakCurve(t *testing.T) {
	cases := []struct {
		group   uint16
		version uint16
		tier    tier.Tier
		weak    bool
	}{
		{0x0017, tlsparse.VersionTLS13, tier.Classical, true},  // secp256r1
		{0x001d, tlsparse.VersionTLS13, tier.Classical, true},  // x25519
		{0x0018, tlsparse.VersionTLS13, tier.Classical, false}, // secp384r1
		{0x0019, tlsparse.VersionTLS13, tier.Classical, false}, // secp521r1
		{0x001e, tlsparse.VersionTLS13, tier.Classical, false}, // x448
		{0x0100, tlsparse.VersionTLS13, tier.Classical, false}, // ffdhe2048
		{0x11eb, tlsparse.VersionTLS13, tier.PQ, false},        // SecP256r1MLKEM768
		{0x11ec, tlsparse.VersionTLS13, tier.PQ, false},        // X25519MLKEM768
		{0x0017, tlsparse.VersionTLS12, tier.Classical, true},  // secp256r1
		{0x0018, tlsparse.VersionTLS12, tier.Classical, false}, // secp384r1
		{0x001a, tlsparse.VersionTLS12, tier.Classical, true},  // brainpoolP256r1
		{0, tlsparse.VersionTLS12, tier.Classical, false},      // curve not observed
	}
	for _, c := range cases {
		h := &model.Handshake{Protocol: model.ProtoTLS}
		Classify(h, &tlsparse.ClientHello{SupportedGroups: []uint16{c.group}},
			&tlsparse.ServerHello{Version: c.version, SelectedGroup: c.group})
		if h.Tier != c.tier || contains(h.Findings, model.FindingWeakCurve) != c.weak {
			t.Errorf("group 0x%04x version 0x%04x: tier=%s findings=%v, want tier=%s weak=%v",
				c.group, c.version, h.Tier, h.Findings, c.tier, c.weak)
		}
	}
}
