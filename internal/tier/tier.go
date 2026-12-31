// Package tier maps TLS key exchange groups to quantum readiness tiers.
package tier

import "fmt"

// Tier is a quantum readiness classification for one connection.
type Tier string

const (
	// Plaintext means no TLS was observed (for example HTTP/1.x or h2c).
	Plaintext Tier = "PLAINTEXT"
	// Classical means the key exchange is quantum-vulnerable (ECDHE, FFDHE, RSA).
	Classical Tier = "CLASSICAL"
	// PQ means a post-quantum or hybrid key exchange below CNSA 2.0 level,
	// for example X25519MLKEM768. Protects against harvest-now-decrypt-later.
	PQ Tier = "PQ"
	// CNSA2 means the key exchange uses ML-KEM-1024, the CNSA 2.0 level.
	CNSA2 Tier = "CNSA2"
	// Unknown means the connection could not be classified.
	Unknown Tier = "UNKNOWN"
)

// Rank orders tiers from worst to best. Unknown sorts with Plaintext so that
// "worst tier" summaries never hide traffic we could not classify.
func (t Tier) Rank() int {
	switch t {
	case Plaintext, Unknown:
		return 0
	case Classical:
		return 1
	case PQ:
		return 2
	case CNSA2:
		return 3
	}
	return 0
}

// Worst returns the lower-ranked of two tiers.
func Worst(a, b Tier) Tier {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if b.Rank() < a.Rank() {
		return b
	}
	if a.Rank() == b.Rank() && b == Unknown {
		return b
	}
	return a
}

// Group describes a TLS NamedGroup code point.
type Group struct {
	ID         uint16
	Name       string
	Tier       Tier
	Deprecated bool   // pre-standard or otherwise discouraged
	WeakCurve  bool   // classical ECDH on a curve under 384 bits, see FindingWeakCurve
	Note       string // optional human-readable caveat
}

// Code points from the IANA TLS Supported Groups registry and
// RFC 10024 (hybrids) / draft-ietf-tls-mlkem.
var groups = map[uint16]Group{
	// TLS 1.2 and older only.
	0x0013: {ID: 0x0013, Name: "secp192r1", Tier: Classical, WeakCurve: true},
	0x0015: {ID: 0x0015, Name: "secp224r1", Tier: Classical, WeakCurve: true},
	0x0016: {ID: 0x0016, Name: "secp256k1", Tier: Classical, WeakCurve: true},
	0x001a: {ID: 0x001a, Name: "brainpoolP256r1", Tier: Classical, WeakCurve: true},
	0x001b: {ID: 0x001b, Name: "brainpoolP384r1", Tier: Classical},
	0x001c: {ID: 0x001c, Name: "brainpoolP512r1", Tier: Classical},

	0x0017: {ID: 0x0017, Name: "secp256r1", Tier: Classical, WeakCurve: true},
	0x0018: {ID: 0x0018, Name: "secp384r1", Tier: Classical},
	0x0019: {ID: 0x0019, Name: "secp521r1", Tier: Classical},
	0x001d: {ID: 0x001d, Name: "x25519", Tier: Classical, WeakCurve: true},
	0x001e: {ID: 0x001e, Name: "x448", Tier: Classical},
	0x0100: {ID: 0x0100, Name: "ffdhe2048", Tier: Classical},
	0x0101: {ID: 0x0101, Name: "ffdhe3072", Tier: Classical},
	0x0102: {ID: 0x0102, Name: "ffdhe4096", Tier: Classical},
	0x0103: {ID: 0x0103, Name: "ffdhe6144", Tier: Classical},
	0x0104: {ID: 0x0104, Name: "ffdhe8192", Tier: Classical},

	0x0200: {ID: 0x0200, Name: "MLKEM512", Tier: PQ},
	0x0201: {ID: 0x0201, Name: "MLKEM768", Tier: PQ},
	0x0202: {ID: 0x0202, Name: "MLKEM1024", Tier: CNSA2},

	0x11eb: {ID: 0x11eb, Name: "SecP256r1MLKEM768", Tier: PQ},
	0x11ec: {ID: 0x11ec, Name: "X25519MLKEM768", Tier: PQ},
	0x11ed: {ID: 0x11ed, Name: "SecP384r1MLKEM1024", Tier: CNSA2,
		Note: "hybrid containing ML-KEM-1024; whether hybrids satisfy a given CNSA 2.0 program is a policy decision"},

	0x6399: {ID: 0x6399, Name: "X25519Kyber768Draft00", Tier: PQ, Deprecated: true,
		Note: "pre-standard Kyber draft; migrate to X25519MLKEM768"},
}

// Lookup returns the Group for a code point. Unregistered code points
// (including GREASE values) return a Group with Tier Unknown.
func Lookup(id uint16) Group {
	if g, ok := groups[id]; ok {
		return g
	}
	if IsGREASE(id) {
		return Group{ID: id, Name: fmt.Sprintf("GREASE(0x%04x)", id), Tier: Unknown}
	}
	return Group{ID: id, Name: fmt.Sprintf("0x%04x", id), Tier: Unknown}
}

// IsGREASE reports whether v is a GREASE value (RFC 8701).
func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// IsPQ reports whether a group provides quantum-resistant key exchange.
func IsPQ(id uint16) bool {
	t := Lookup(id).Tier
	return t == PQ || t == CNSA2
}

// ByName looks a group up by its registry name.
func ByName(name string) (Group, bool) {
	for _, g := range groups {
		if g.Name == name {
			return g, true
		}
	}
	return Group{}, false
}
