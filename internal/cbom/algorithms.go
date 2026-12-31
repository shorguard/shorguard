package cbom

import (
	"strconv"
	"strings"

	"github.com/shorguard/shorguard/internal/certs"
)

// algorithm describes one algorithm asset.
type algorithm struct {
	props AlgorithmProperties
	oid   string
	parts []string // algorithms a hybrid combines
}

var (
	kexFunctions  = []string{"keygen", "keyderive"}
	kemFunctions  = []string{"keygen", "encapsulate", "decapsulate"}
	signFunctions = []string{"sign", "verify"}
)

func intp(n int) *int { return &n }

// curveBits maps curve names to their classical security level in bits, from
// NIST SP 800-57 Part 1 for the NIST curves.
var curveBits = map[string]int{
	"secp192r1": 80, "secp224r1": 112, "secp256r1": 128, "secp384r1": 192, "secp521r1": 256, "secp256k1": 128,
	"brainpoolP256r1": 128, "brainpoolP384r1": 192, "brainpoolP512r1": 256,
}

// nistCurves maps the curve names used for certificate keys to the ones TLS uses.
var nistCurves = map[string]string{
	"P-192": "secp192r1", "P-224": "secp224r1", "P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1",
}

// modulusBits is the classical security level of RSA and finite-field groups
// by size, from NIST SP 800-57 Part 1 and SP 800-56B.
var modulusBits = map[int]int{1024: 80, 2048: 112, 3072: 128, 4096: 152, 6144: 176, 8192: 200}

var hybrids = map[string][]string{
	"X25519MLKEM768":        {"x25519", "ML-KEM-768"},
	"SecP256r1MLKEM768":     {"secp256r1", "ML-KEM-768"},
	"SecP384r1MLKEM1024":    {"secp384r1", "ML-KEM-1024"},
	"X25519Kyber768Draft00": {"x25519", "Kyber768 (draft)"},
}

// mlkemGroups maps pure ML-KEM TLS groups to the algorithm they use.
var mlkemGroups = map[string]string{
	"MLKEM512": "ML-KEM-512", "MLKEM768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024",
}

// sized holds the post-quantum algorithms that have a fixed security level.
// NIST security categories are from FIPS 203, 204 and 205.
var sized = map[string]struct {
	params              string
	classical, category int
}{
	"ML-KEM-512": {"512", 128, 1}, "ML-KEM-768": {"768", 192, 3}, "ML-KEM-1024": {"1024", 256, 5},
	"ML-DSA-44": {"44", 128, 2}, "ML-DSA-65": {"65", 192, 3}, "ML-DSA-87": {"87", 256, 5},
}

// keyExchange describes a TLS group by its registry name.
func keyExchange(group string) algorithm {
	if parts := hybrids[group]; parts != nil {
		a := algorithm{parts: parts, props: AlgorithmProperties{Primitive: "combiner", CryptoFunctions: kemFunctions}}
		// A hybrid is as strong against a quantum computer as its KEM.
		if s, ok := sized[parts[1]]; ok {
			a.props.NISTQuantumSecurityLevel = intp(s.category)
		}
		return a
	}
	if s, ok := sized[group]; ok {
		return algorithm{props: AlgorithmProperties{
			Primitive: "kem", ParameterSetIdentifier: s.params, CryptoFunctions: kemFunctions,
			ClassicalSecurityLevel: s.classical, NISTQuantumSecurityLevel: intp(s.category),
		}}
	}
	kex := AlgorithmProperties{Primitive: "key-agree", CryptoFunctions: kexFunctions, NISTQuantumSecurityLevel: intp(0)}
	switch {
	case strings.HasPrefix(group, "Kyber"):
		return algorithm{props: AlgorithmProperties{Primitive: "kem", CryptoFunctions: kemFunctions}}
	case group == "x25519":
		kex.Curve, kex.ClassicalSecurityLevel = "Curve25519", 128
	case group == "x448":
		kex.Curve, kex.ClassicalSecurityLevel = "Curve448", 224
	case curveBits[group] != 0:
		kex.Curve, kex.ClassicalSecurityLevel = group, curveBits[group]
	case strings.HasPrefix(group, "ffdhe"):
		kex.ParameterSetIdentifier = strings.TrimPrefix(group, "ffdhe")
		n, _ := strconv.Atoi(kex.ParameterSetIdentifier)
		kex.ClassicalSecurityLevel = modulusBits[n]
	default:
		return algorithm{props: AlgorithmProperties{Primitive: "unknown"}}
	}
	return algorithm{props: kex}
}

// signature describes a key or signature algorithm by the name package certs
// gives it.
func signature(name string) algorithm {
	a := algorithm{oid: certs.OID(name), props: AlgorithmProperties{Primitive: "signature", CryptoFunctions: signFunctions}}
	p := &a.props
	switch {
	case strings.HasPrefix(name, "ML-DSA-"):
		s := sized[name]
		p.ParameterSetIdentifier, p.ClassicalSecurityLevel, p.NISTQuantumSecurityLevel = s.params, s.classical, intp(s.category)
	case strings.HasPrefix(name, "SLH-DSA-"):
		p.ParameterSetIdentifier = strings.TrimPrefix(name, "SLH-DSA-")
		for _, l := range []struct{ bits, category int }{{128, 1}, {192, 3}, {256, 5}} {
			if strings.Contains(name, "-"+strconv.Itoa(l.bits)) {
				p.ClassicalSecurityLevel, p.NISTQuantumSecurityLevel = l.bits, intp(l.category)
			}
		}
	case name == "HSS/LMS" || name == "XMSS" || name == "XMSSMT":
		// The parameter set is inside the key, which certs does not decode.
	case name == "Ed25519":
		p.Curve, p.ClassicalSecurityLevel, p.NISTQuantumSecurityLevel = name, 128, intp(0)
	case name == "Ed448":
		p.Curve, p.ClassicalSecurityLevel, p.NISTQuantumSecurityLevel = name, 224, intp(0)
	case strings.HasPrefix(name, "ECDSA "):
		p.Curve = strings.TrimPrefix(name, "ECDSA ")
		if c := nistCurves[p.Curve]; c != "" {
			p.Curve = c
		}
		p.ClassicalSecurityLevel, p.NISTQuantumSecurityLevel = curveBits[p.Curve], intp(0)
	case strings.HasPrefix(name, "RSA-") && keySize(name) > 0:
		p.ParameterSetIdentifier = strings.TrimPrefix(name, "RSA-")
		p.ClassicalSecurityLevel, p.NISTQuantumSecurityLevel = modulusBits[keySize(name)], intp(0)
	case strings.HasPrefix(name, "RSA"), strings.HasPrefix(name, "ECDSA"):
		p.NISTQuantumSecurityLevel = intp(0)
	default:
		// certs names algorithms it does not know by their OID.
		a.props = AlgorithmProperties{Primitive: "unknown"}
		if strings.Trim(name, "0123456789.") == "" {
			a.oid = name
		}
	}
	return a
}

// keySize returns the modulus size in an RSA key name, or 0.
func keySize(name string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(name, "RSA-"))
	return n
}
