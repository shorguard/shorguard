// Package tlsparse extracts key exchange metadata from the cleartext part of
// a TLS handshake: ClientHello, ServerHello and HelloRetryRequest.
//
// It never touches encrypted records, keys or application data. In TLS 1.3
// everything after the ServerHello is encrypted, but the negotiated key
// exchange group is visible in the ServerHello key_share extension, which is
// all shorguard needs.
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
	SelectedGroup     uint16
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
