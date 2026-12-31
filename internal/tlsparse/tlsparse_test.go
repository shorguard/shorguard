package tlsparse

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingConn captures everything written through it.
type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *recordingConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.shorguard.local"},
		DNSNames:     []string{"test.shorguard.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs a real crypto/tls handshake over loopback TCP and returns
// the raw bytes each side wrote.
func handshake(t *testing.T, client, server *tls.Config) (clientBytes, serverBytes []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	server.Certificates = []tls.Certificate{testCert(t)}
	client.InsecureSkipVerify = true // test only
	client.ServerName = "test.shorguard.local"

	type result struct {
		rec *recordingConn
		err error
	}
	done := make(chan result, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		rec := &recordingConn{Conn: raw}
		s := tls.Server(rec, server)
		s.SetDeadline(time.Now().Add(5 * time.Second))
		err = s.Handshake()
		done <- result{rec: rec, err: err}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cRec := &recordingConn{Conn: raw}
	c := tls.Client(cRec, client)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	r := <-done
	if r.err != nil {
		t.Fatalf("server handshake: %v", r.err)
	}
	raw.Close()
	r.rec.Conn.Close()
	return cRec.Bytes(), r.rec.Bytes()
}

func parseBoth(t *testing.T, cb, sb []byte) (*ClientHello, *ServerHello) {
	t.Helper()
	typ, body, err := ReadHandshake(cb)
	if err != nil || typ != TypeClientHello {
		t.Fatalf("ReadHandshake(client) = %d, %v", typ, err)
	}
	ch, err := ParseClientHello(body)
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}
	typ, body, err = ReadHandshake(sb)
	if err != nil || typ != TypeServerHello {
		t.Fatalf("ReadHandshake(server) = %d, %v", typ, err)
	}
	sh, err := ParseServerHello(body)
	if err != nil {
		t.Fatalf("ParseServerHello: %v", err)
	}
	return ch, sh
}

func TestRealHandshakes(t *testing.T) {
	cases := []struct {
		name        string
		client      []tls.CurveID
		server      []tls.CurveID
		maxVersion  uint16
		wantGroup   uint16
		wantVersion uint16
		wantHRR     bool
	}{
		{name: "go default hybrid", wantGroup: 0x11ec, wantVersion: VersionTLS13},
		{name: "x25519 only", client: []tls.CurveID{tls.X25519}, server: []tls.CurveID{tls.X25519}, wantGroup: 0x001d, wantVersion: VersionTLS13},
		{name: "server refuses pq", server: []tls.CurveID{tls.X25519}, wantGroup: 0x001d, wantVersion: VersionTLS13},
		{name: "p384", client: []tls.CurveID{tls.CurveP384}, server: []tls.CurveID{tls.CurveP384}, wantGroup: 0x0018, wantVersion: VersionTLS13},
		{name: "hello retry request", client: []tls.CurveID{tls.X25519, tls.CurveP384}, server: []tls.CurveID{tls.CurveP384}, wantGroup: 0x0018, wantVersion: VersionTLS13, wantHRR: true},
		{name: "tls12", maxVersion: tls.VersionTLS12, wantVersion: VersionTLS12},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cc := &tls.Config{CurvePreferences: c.client, MaxVersion: c.maxVersion}
			sc := &tls.Config{CurvePreferences: c.server, MaxVersion: c.maxVersion}
			cb, sb := handshake(t, cc, sc)
			ch, sh := parseBoth(t, cb, sb)

			if ch.ServerName != "test.shorguard.local" {
				t.Errorf("SNI = %q", ch.ServerName)
			}
			if sh.Version != c.wantVersion {
				t.Errorf("Version = 0x%04x, want 0x%04x", sh.Version, c.wantVersion)
			}
			if sh.HelloRetryRequest != c.wantHRR {
				t.Errorf("HRR = %v, want %v", sh.HelloRetryRequest, c.wantHRR)
			}
			if c.wantGroup != 0 && sh.SelectedGroup != c.wantGroup {
				t.Errorf("SelectedGroup = 0x%04x, want 0x%04x", sh.SelectedGroup, c.wantGroup)
			}
			if c.maxVersion == tls.VersionTLS12 && sh.HasKeyShare {
				t.Errorf("TLS 1.2 ServerHello should not carry key_share")
			}
		})
	}
}

func TestServerCurveTLS12(t *testing.T) {
	for want, curve := range map[uint16]tls.CurveID{0x001d: tls.X25519, 0x0017: tls.CurveP256, 0x0018: tls.CurveP384} {
		cfg := func() *tls.Config {
			return &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{curve}}
		}
		cb, sb := handshake(t, cfg(), cfg())
		_, sh := parseBoth(t, cb, sb)
		if !UsesECDHE(sh.CipherSuite) {
			t.Fatalf("UsesECDHE(0x%04x) = false", sh.CipherSuite)
		}
		if g, err := ServerCurve(sb); err != nil || g != want {
			t.Errorf("ServerCurve = 0x%04x, %v, want 0x%04x", g, err, want)
		}
		// Every prefix is either incomplete or already has the right answer.
		seen := false
		for n := range sb {
			g, err := ServerCurve(sb[:n])
			if err == nil && g == want {
				seen = true
			} else if seen || err != ErrIncomplete {
				t.Fatalf("prefix %d: 0x%04x, %v", n, g, err)
			}
		}

		// The answer does not depend on how the flight is cut into records.
		var msgs, frag []byte
		for s := sb; len(s) >= 5 && s[0] == recordTypeHandshake; {
			n := int(s[3])<<8 | int(s[4])
			msgs = append(msgs, s[5:5+n]...)
			s = s[5+n:]
			if len(s) == 0 || s[0] != recordTypeHandshake {
				break
			}
		}
		for len(msgs) > 0 {
			n := min(7, len(msgs))
			frag = append(append(frag, recordTypeHandshake, 3, 3, 0, byte(n)), msgs[:n]...)
			msgs = msgs[n:]
		}
		if g, err := ServerCurve(frag); err != nil || g != want {
			t.Errorf("fragmented: ServerCurve = 0x%04x, %v, want 0x%04x", g, err, want)
		}
	}
}

func TestServerCurveNone(t *testing.T) {
	rec := func(typ byte, body ...byte) []byte {
		return append([]byte{typ, 3, 3, 0, byte(len(body))}, body...)
	}
	hello := slices.Clip(rec(22, TypeServerHello, 0, 0, 0))
	cases := map[string]struct {
		in  []byte
		err error
	}{
		"resumed":        {append(hello, rec(20, 1)...), nil},
		"alert":          {append(hello, rec(21, 2, 40)...), nil},
		"hello done":     {append(hello, rec(22, 14, 0, 0, 0)...), nil},
		"explicit curve": {append(hello, rec(22, 12, 0, 0, 4, 1, 0, 0x1d, 0)...), nil},
		"short":          {append(hello, rec(22, 12, 0, 0, 1, 3)...), ErrMalformed},
		"empty record":   {append(hello, rec(22)...), ErrMalformed},
		"hello only":     {hello, ErrIncomplete},
	}
	for name, c := range cases {
		if g, err := ServerCurve(c.in); g != 0 || err != c.err {
			t.Errorf("%s: 0x%04x, %v, want 0, %v", name, g, err, c.err)
		}
	}
}

func TestUsesECDHE(t *testing.T) {
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		want := strings.HasPrefix(s.Name, "TLS_ECDHE_")
		if got := UsesECDHE(s.ID); got != want {
			t.Errorf("UsesECDHE(%s) = %v, want %v", s.Name, got, want)
		}
	}
	for _, id := range []uint16{0xc004, 0xc00e, 0xc025, 0xc02d, 0xc031, 0xc035, 0xccaa, 0x009e} {
		if UsesECDHE(id) { // static ECDH, ECDHE_PSK, DHE
			t.Errorf("UsesECDHE(0x%04x) = true", id)
		}
	}
}

func TestClientHelloOffersHybrid(t *testing.T) {
	cb, sb := handshake(t, &tls.Config{}, &tls.Config{})
	ch, _ := parseBoth(t, cb, sb)
	found := false
	for _, g := range ch.KeyShareGroups {
		if g == 0x11ec {
			found = true
		}
	}
	if !found {
		t.Errorf("Go default client should send an X25519MLKEM768 key share, got %v", ch.KeyShareGroups)
	}
	if ch.MaxVersion() != VersionTLS13 {
		t.Errorf("MaxVersion = 0x%04x", ch.MaxVersion())
	}
}

func TestIncompleteAndFragmented(t *testing.T) {
	cb, sb := handshake(t, &tls.Config{}, &tls.Config{})

	// Every strict prefix shorter than the ServerHello must report ErrIncomplete.
	_, body, err := ReadHandshake(sb)
	if err != nil {
		t.Fatal(err)
	}
	shLen := 5 + 4 + len(body)
	for _, n := range []int{0, 1, 4, 5, 9, shLen / 2, shLen - 1} {
		if _, _, err := ReadHandshake(sb[:n]); err != ErrIncomplete {
			t.Errorf("prefix %d: err = %v, want ErrIncomplete", n, err)
		}
	}

	// Re-fragment the ClientHello into 100-byte records and make sure it still parses.
	_, chBody, err := ReadHandshake(cb)
	if err != nil {
		t.Fatal(err)
	}
	msg := append([]byte{TypeClientHello, byte(len(chBody) >> 16), byte(len(chBody) >> 8), byte(len(chBody))}, chBody...)
	var frag []byte
	for len(msg) > 0 {
		n := min(100, len(msg))
		frag = append(frag, recordTypeHandshake, 0x03, 0x01, byte(n>>8), byte(n))
		frag = append(frag, msg[:n]...)
		msg = msg[n:]
	}
	typ, got, err := ReadHandshake(frag)
	if err != nil || typ != TypeClientHello || !bytes.Equal(got, chBody) {
		t.Fatalf("fragmented ClientHello: typ=%d err=%v equal=%v", typ, err, bytes.Equal(got, chBody))
	}
}

func TestNotTLS(t *testing.T) {
	for _, in := range []string{"GET / HTTP/1.1\r\n", "PRI * HTTP/2.0\r\n", "\x00\x00\x00\x08\x04\xd2\x16\x2f"} {
		if _, _, err := ReadHandshake([]byte(in)); err != ErrNotTLS {
			t.Errorf("ReadHandshake(%q) err = %v, want ErrNotTLS", in, err)
		}
	}
}

func FuzzReadHandshake(f *testing.F) {
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00})
	f.Add([]byte{0x16, 0x03, 0x03, 0x00, 0x08, 0x0c, 0x00, 0x00, 0x04, 0x03, 0x00, 0x1d, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ServerCurve(b)
		typ, body, err := ReadHandshake(b)
		if err != nil {
			return
		}
		switch typ {
		case TypeClientHello:
			_, _ = ParseClientHello(body)
		case TypeServerHello:
			_, _ = ParseServerHello(body)
		}
	})
}
