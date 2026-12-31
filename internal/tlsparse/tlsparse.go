// Package tlsparse extracts key exchange metadata from the cleartext part of
// a TLS handshake: ClientHello, ServerHello, HelloRetryRequest and, for
// TLS 1.2 and older, the curve in the ServerKeyExchange.
//
// It never touches encrypted records, keys or application data. In TLS 1.3
// everything after the ServerHello is encrypted, but the negotiated key
// exchange group is visible in the ServerHello key_share extension, which is
// all shorguard needs. In TLS 1.2 and older the server names the curve in its
// ServerKeyExchange message, which is also sent in the clear.
package tlsparse

import (
	"bytes"
	"encoding/binary"
	"errors"
)

const (
	recordTypeHandshake = 22

	TypeClientHello uint8 = 1
	TypeServerHello uint8 = 2

	typeServerKeyExchange uint8 = 12
	typeServerHelloDone   uint8 = 14

	curveTypeNamedCurve = 3 // RFC 8422 section 5.4

	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304

	extServerName        = 0
	extSupportedGroups   = 10
	extALPN              = 16
	extSupportedVersions = 43
	extKeyShare          = 51

	maxRecordLen    = 1<<14 + 2048
	maxHandshakeLen = 1 << 16
)

var (
	// ErrIncomplete means more bytes are needed to finish the first handshake message.
	ErrIncomplete = errors.New("tlsparse: incomplete handshake")
	// ErrNotTLS means the stream does not start with a TLS handshake record.
	ErrNotTLS = errors.New("tlsparse: not a TLS handshake")
	// ErrMalformed means the message could not be parsed.
	ErrMalformed = errors.New("tlsparse: malformed message")
)

// helloRetryRequestRandom is SHA-256("HelloRetryRequest"), RFC 8446 section 4.1.3.
var helloRetryRequestRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// LooksLikeTLS reports whether b plausibly starts with a TLS handshake record.
func LooksLikeTLS(b []byte) bool {
	return len(b) >= 3 && b[0] == recordTypeHandshake && b[1] == 0x03 && b[2] <= 0x04
}

// ReadHandshake reassembles the first handshake message from a stream of TLS
// records. It returns ErrIncomplete if stream ends before the message does.
func ReadHandshake(stream []byte) (msgType uint8, body []byte, err error) {
	if len(stream) >= 3 && !LooksLikeTLS(stream) {
		return 0, nil, ErrNotTLS
	}
	var hs []byte
	for {
		if len(stream) < 5 {
			return 0, nil, ErrIncomplete
		}
		recType := stream[0]
		recLen := int(binary.BigEndian.Uint16(stream[3:5]))
		if recType != recordTypeHandshake {
			return 0, nil, ErrMalformed
		}
		if recLen == 0 || recLen > maxRecordLen {
			return 0, nil, ErrNotTLS
		}
		if len(stream) < 5+recLen {
			// Return what we have if the partial record already contains a
			// complete handshake message (common when we capture only the
			// beginning of a large flight).
			hs = append(hs, stream[5:]...)
			if t, b, ok := completeMessage(hs); ok {
				return t, b, nil
			}
			return 0, nil, ErrIncomplete
		}
		hs = append(hs, stream[5:5+recLen]...)
		stream = stream[5+recLen:]
		if t, b, ok := completeMessage(hs); ok {
			return t, b, nil
		}
		if len(hs) > maxHandshakeLen {
			return 0, nil, ErrMalformed
		}
	}
}

func completeMessage(hs []byte) (uint8, []byte, bool) {
	if len(hs) < 4 {
		return 0, nil, false
	}
	n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+n {
		return 0, nil, false
	}
	return hs[0], hs[4 : 4+n], true
}

// ClientHello holds the fields shorguard cares about.
type ClientHello struct {
	Random            [32]byte
	LegacyVersion     uint16
	SupportedVersions []uint16
	ServerName        string
	ALPN              []string
	SupportedGroups   []uint16 // groups the client is willing to use
	KeyShareGroups    []uint16 // groups the client sent key shares for
}

// MaxVersion returns the highest TLS version the client offered.
func (c *ClientHello) MaxVersion() uint16 {
	v := c.LegacyVersion
	for _, sv := range c.SupportedVersions {
		if sv&0x0f0f == 0x0a0a { // GREASE
			continue
		}
		if sv > v {
			v = sv
		}
	}
	return v
}

// ServerHello holds the fields shorguard cares about. A HelloRetryRequest is
// parsed as a ServerHello with HelloRetryRequest set.
type ServerHello struct {
	Random            [32]byte
	Version           uint16 // negotiated version (supported_versions wins over legacy_version)
	CipherSuite       uint16
	SelectedGroup     uint16 // from key_share; for TLS 1.2 and older the caller sets it from ServerCurve
	HasKeyShare       bool
	HelloRetryRequest bool
}

// ParseClientHello parses a ClientHello handshake body.
func ParseClientHello(body []byte) (*ClientHello, error) {
	s := reader(body)
	ch := &ClientHello{}
	var ok bool
	if ch.LegacyVersion, ok = s.u16(); !ok {
		return nil, ErrMalformed
	}
	rnd, ok := s.bytes(32)
	if !ok {
		return nil, ErrMalformed
	}
	copy(ch.Random[:], rnd)
	if _, ok = s.vec8(); !ok { // legacy_session_id
		return nil, ErrMalformed
	}
	if _, ok = s.vec16(); !ok { // cipher_suites
		return nil, ErrMalformed
	}
	if _, ok = s.vec8(); !ok { // legacy_compression_methods
		return nil, ErrMalformed
	}
	if len(s) == 0 {
		return ch, nil // no extensions (very old clients)
	}
	exts, ok := s.vec16()
	if !ok {
		return nil, ErrMalformed
	}
	for len(exts) > 0 {
		typ, ok1 := exts.u16()
		data, ok2 := exts.vec16()
		if !ok1 || !ok2 {
			return nil, ErrMalformed
		}
		switch typ {
		case extServerName:
			ch.ServerName = parseSNI(data)
		case extALPN:
			ch.ALPN = parseALPN(data)
		case extSupportedGroups:
			list, ok := data.vec16()
			if !ok {
				return nil, ErrMalformed
			}
			ch.SupportedGroups = u16list(list)
		case extSupportedVersions:
			list, ok := data.vec8()
			if !ok {
				return nil, ErrMalformed
			}
			ch.SupportedVersions = u16list(list)
		case extKeyShare:
			shares, ok := data.vec16()
			if !ok {
				return nil, ErrMalformed
			}
			for len(shares) > 0 {
				g, ok1 := shares.u16()
				_, ok2 := shares.vec16()
				if !ok1 || !ok2 {
					return nil, ErrMalformed
				}
				ch.KeyShareGroups = append(ch.KeyShareGroups, g)
			}
		}
	}
	return ch, nil
}

// ParseServerHello parses a ServerHello (or HelloRetryRequest) handshake body.
func ParseServerHello(body []byte) (*ServerHello, error) {
	s := reader(body)
	sh := &ServerHello{}
	legacy, ok := s.u16()
	if !ok {
		return nil, ErrMalformed
	}
	sh.Version = legacy
	rnd, ok := s.bytes(32)
	if !ok {
		return nil, ErrMalformed
	}
	copy(sh.Random[:], rnd)
	sh.HelloRetryRequest = bytes.Equal(rnd, helloRetryRequestRandom)
	if _, ok = s.vec8(); !ok { // legacy_session_id_echo
		return nil, ErrMalformed
	}
	if sh.CipherSuite, ok = s.u16(); !ok {
		return nil, ErrMalformed
	}
	if _, ok = s.u8(); !ok { // legacy_compression_method
		return nil, ErrMalformed
	}
	if len(s) == 0 {
		return sh, nil
	}
	exts, ok := s.vec16()
	if !ok {
		return nil, ErrMalformed
	}
	for len(exts) > 0 {
		typ, ok1 := exts.u16()
		data, ok2 := exts.vec16()
		if !ok1 || !ok2 {
			return nil, ErrMalformed
		}
		switch typ {
		case extSupportedVersions:
			if v, ok := data.u16(); ok {
				sh.Version = v
			}
		case extKeyShare:
			// ServerHello: KeyShareEntry (group + key_exchange).
			// HelloRetryRequest: just the selected group.
			if g, ok := data.u16(); ok {
				sh.SelectedGroup = g
				sh.HasKeyShare = true
			}
		}
	}
	return sh, nil
}

// UsesECDHE reports whether a TLS 1.2 (or older) server that picked this
// cipher suite sends its ephemeral curve in a ServerKeyExchange that
// ServerCurve can read: ECDHE_ECDSA, ECDHE_RSA and ECDH_anon suites. Static
// RSA and static ECDH have no ServerKeyExchange, finite-field DHE has no
// curve, and ECDHE_PSK uses a different message layout.
func UsesECDHE(suite uint16) bool {
	switch {
	case suite >= 0xc006 && suite <= 0xc00a, // ECDHE_ECDSA: NULL, RC4, 3DES, AES-CBC
		suite >= 0xc010 && suite <= 0xc019, // ECDHE_RSA and ECDH_anon: same ciphers
		suite == 0xc023, suite == 0xc024,   // ECDHE_ECDSA AES-CBC SHA-2
		suite == 0xc027, suite == 0xc028, // ECDHE_RSA AES-CBC SHA-2
		suite == 0xc02b, suite == 0xc02c, // ECDHE_ECDSA AES-GCM
		suite == 0xc02f, suite == 0xc030, // ECDHE_RSA AES-GCM
		suite == 0xc048, suite == 0xc049, suite == 0xc04c, suite == 0xc04d, // ARIA-CBC
		suite == 0xc05c, suite == 0xc05d, suite == 0xc060, suite == 0xc061, // ARIA-GCM
		suite == 0xc072, suite == 0xc073, suite == 0xc076, suite == 0xc077, // Camellia-CBC
		suite == 0xc086, suite == 0xc087, suite == 0xc08a, suite == 0xc08b, // Camellia-GCM
		suite >= 0xc0ac && suite <= 0xc0af, // ECDHE_ECDSA AES-CCM
		suite == 0xcca8, suite == 0xcca9:   // ChaCha20-Poly1305
		return true
	}
	return false
}

// ServerCurve returns the named curve from the ServerKeyExchange in a TLS 1.2
// (or older) server's first flight. Call it only when UsesECDHE is true for
// the negotiated suite. stream starts at the ServerHello record.
//
// It returns ErrIncomplete if stream ends before the curve, and 0 with no
// error if the flight has no named curve, which is normal for a resumed
// session. It stops at the first record that is not a handshake record, so it
// never looks past ChangeCipherSpec into encrypted data.
func ServerCurve(stream []byte) (uint16, error) {
	var hs []byte
	for {
		// Walk the complete messages, and the start of the last one.
		for len(hs) >= 4 {
			body := hs[4:]
			switch hs[0] {
			case typeServerHelloDone:
				return 0, nil
			case typeServerKeyExchange:
				if n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]); n < 3 {
					return 0, ErrMalformed
				}
				if len(body) >= 1 && body[0] != curveTypeNamedCurve {
					return 0, nil
				}
				if len(body) >= 3 {
					return binary.BigEndian.Uint16(body[1:3]), nil
				}
			}
			_, msg, ok := completeMessage(hs)
			if !ok {
				break
			}
			hs = hs[4+len(msg):]
		}

		if len(stream) < 5 {
			if len(stream) > 0 && stream[0] != recordTypeHandshake {
				return 0, nil
			}
			return 0, ErrIncomplete
		}
		if stream[0] != recordTypeHandshake {
			return 0, nil
		}
		recLen := int(binary.BigEndian.Uint16(stream[3:5]))
		if recLen == 0 || recLen > maxRecordLen {
			return 0, ErrMalformed
		}
		end := min(5+recLen, len(stream))
		hs = append(hs, stream[5:end]...)
		stream = stream[end:]
	}
}

func parseSNI(data reader) string {
	list, ok := data.vec16()
	if !ok {
		return ""
	}
	for len(list) > 0 {
		typ, ok1 := list.u8()
		name, ok2 := list.vec16()
		if !ok1 || !ok2 {
			return ""
		}
		if typ == 0 {
			return string(name)
		}
	}
	return ""
}

func parseALPN(data reader) []string {
	list, ok := data.vec16()
	if !ok {
		return nil
	}
	var out []string
	for len(list) > 0 {
		p, ok := list.vec8()
		if !ok {
			return out
		}
		out = append(out, string(p))
	}
	return out
}

func u16list(b reader) []uint16 {
	out := make([]uint16, 0, len(b)/2)
	for len(b) >= 2 {
		v, _ := b.u16()
		out = append(out, v)
	}
	return out
}

// reader is a minimal cursor over a byte slice.
type reader []byte

func (r *reader) u8() (uint8, bool) {
	if len(*r) < 1 {
		return 0, false
	}
	v := (*r)[0]
	*r = (*r)[1:]
	return v, true
}

func (r *reader) u16() (uint16, bool) {
	if len(*r) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(*r)
	*r = (*r)[2:]
	return v, true
}

func (r *reader) bytes(n int) ([]byte, bool) {
	if len(*r) < n {
		return nil, false
	}
	v := (*r)[:n]
	*r = (*r)[n:]
	return v, true
}

func (r *reader) vec8() (reader, bool) {
	n, ok := r.u8()
	if !ok {
		return nil, false
	}
	b, ok := r.bytes(int(n))
	return reader(b), ok
}

func (r *reader) vec16() (reader, bool) {
	n, ok := r.u16()
	if !ok {
		return nil, false
	}
	b, ok := r.bytes(int(n))
	return reader(b), ok
}
