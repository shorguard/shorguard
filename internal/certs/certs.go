// Package certs reads the public parts of X.509 certificates and classifies
// their keys and signatures by quantum readiness.
//
// It decodes only what classification needs, by OID, instead of using
// x509.ParseCertificate: that rejects certificates on curves Go does not
// implement (brainpool, P-192), and older Go versions do not know ML-DSA.
// It never verifies signatures and never looks at private keys.
package certs

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/shorguard/shorguard/internal/tier"
)

// Findings attached to a credential.
const (
	// FindingWeakCurve: the key is on a curve under 384 bits (P-256, Ed25519).
	// NIST deprecated signing with these in December 2026 and disallows it
	// after 2027.
	FindingWeakCurve = "weak_curve"
	// FindingWeakRSA: the RSA modulus is under 2048 bits, already disallowed.
	FindingWeakRSA = "weak_rsa"
	// FindingSHA1: signed over SHA-1. Not reported for self-signed roots,
	// whose signature is not what makes them trusted.
	FindingSHA1 = "sha1_signature"
	// FindingClassicalIssuer: a post-quantum key certified by a classical
	// signature, so the binding can still be forged. Fix the issuer.
	FindingClassicalIssuer = "classical_issuer"
	// FindingOutlivesDeadline: the certificate is valid past the date after
	// which NIST disallows signing with its key.
	FindingOutlivesDeadline = "outlives_deadline"
)

// Dates after which NIST disallows signing, from
// https://csrc.nist.gov/projects/crypto-transitions/timelines (Dec 30, 2026).
var (
	weakCurveDeadline = time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	classicalDeadline = time.Date(2033, 1, 1, 0, 0, 0, 0, time.UTC)
)

// Algorithm is a classified public key or signature algorithm.
type Algorithm struct {
	Name      string
	Tier      tier.Tier
	weakCurve bool
	weakRSA   bool
	sha1      bool
}

// Certificate is the public metadata of one certificate.
type Certificate struct {
	Subject    string    `json:"subject,omitempty"`
	Issuer     string    `json:"issuer,omitempty"`
	Key        string    `json:"key"`
	Signature  string    `json:"signature,omitempty"`
	NotBefore  time.Time `json:"notBefore"`
	NotAfter   time.Time `json:"notAfter"`
	SelfSigned bool      `json:"selfSigned,omitempty"`
	SPIFFEID   string    `json:"spiffeId,omitempty"`
	SHA256     string    `json:"sha256"`
	// KeySHA256 is the digest of the SubjectPublicKeyInfo, the same for every
	// certificate issued for one key.
	KeySHA256 string    `json:"keySha256"`
	Tier      tier.Tier `json:"tier"`
	Findings  []string  `json:"findings,omitempty"`
}

// ParsePEM returns every certificate in data. Blocks of any other type, such
// as a private key in a combined file, are skipped without being decoded
// further. Certificates that do not parse are counted in bad.
func ParsePEM(data []byte) (out []Certificate, bad int) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return out, bad
		}
		if b.Type != "CERTIFICATE" && b.Type != "TRUSTED CERTIFICATE" {
			continue
		}
		c, err := Parse(b.Bytes)
		if err != nil {
			bad++
			continue
		}
		out = append(out, c)
	}
}

type spki struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type certificate struct {
	TBS struct {
		Version   int `asn1:"optional,explicit,default:0,tag:0"`
		Serial    asn1.RawValue
		Signature pkix.AlgorithmIdentifier
		Issuer    asn1.RawValue
		Validity  struct{ NotBefore, NotAfter time.Time }
		Subject   asn1.RawValue
		SPKI      spki
		IssuerID  asn1.BitString   `asn1:"optional,tag:1"`
		SubjectID asn1.BitString   `asn1:"optional,tag:2"`
		Exts      []pkix.Extension `asn1:"omitempty,optional,explicit,tag:3"`
	}
	Signature pkix.AlgorithmIdentifier
	Value     asn1.BitString
}

// Parse reads one DER certificate. Trailing data is allowed because OpenSSL's
// TRUSTED CERTIFICATE format appends trust settings.
func Parse(der []byte) (Certificate, error) {
	var raw certificate
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil {
		return Certificate{}, fmt.Errorf("parse certificate: %w", err)
	}
	sum := sha256.Sum256(der[:len(der)-len(rest)])
	keySum := sha256.Sum256(raw.TBS.SPKI.Raw)
	key := keyAlgorithm(raw.TBS.SPKI)
	sig := signatureAlgorithm(raw.Signature.Algorithm)
	c := Certificate{
		Subject:    name(raw.TBS.Subject.FullBytes),
		Issuer:     name(raw.TBS.Issuer.FullBytes),
		Key:        key.Name,
		Signature:  sig.Name,
		NotBefore:  raw.TBS.Validity.NotBefore.UTC(),
		NotAfter:   raw.TBS.Validity.NotAfter.UTC(),
		SelfSigned: bytes.Equal(raw.TBS.Subject.FullBytes, raw.TBS.Issuer.FullBytes),
		SPIFFEID:   spiffeID(raw.TBS.Exts),
		SHA256:     hex.EncodeToString(sum[:]),
		KeySHA256:  hex.EncodeToString(keySum[:]),
		Tier:       key.Tier,
	}
	c.Findings = keyFindings(key, c.NotAfter)
	if !c.SelfSigned {
		c.Tier = tier.Worst(key.Tier, sig.Tier)
		if sig.sha1 {
			c.Findings = append(c.Findings, FindingSHA1)
		}
		if key.Tier.Rank() >= tier.PQ.Rank() && sig.Tier == tier.Classical {
			c.Findings = append(c.Findings, FindingClassicalIssuer)
		}
	}
	sort.Strings(c.Findings)
	return c, nil
}

// Declared classifies a cert-manager Certificate from its spec.privateKey,
// for when no issued certificate is available. Empty values take
// cert-manager's defaults.
func Declared(algorithm string, size int) (key string, t tier.Tier, findings []string) {
	var a Algorithm
	switch algorithm {
	case "", "RSA":
		if size == 0 {
			size = 2048
		}
		a = rsaKey(size)
	case "ECDSA":
		if size == 0 {
			size = 256
		}
		a = Algorithm{Name: fmt.Sprintf("ECDSA P-%d", size), Tier: tier.Classical, weakCurve: size < 384}
	case "Ed25519":
		a = ed25519
	default:
		a = Algorithm{Name: algorithm, Tier: tier.Unknown}
	}
	return a.Name, a.Tier, keyFindings(a, time.Time{})
}

func keyFindings(k Algorithm, notAfter time.Time) []string {
	var out []string
	if k.weakCurve {
		out = append(out, FindingWeakCurve)
	}
	if k.weakRSA {
		out = append(out, FindingWeakRSA)
	}
	deadline := classicalDeadline
	if k.weakCurve {
		deadline = weakCurveDeadline
	}
	if k.Tier == tier.Classical && !k.weakRSA && !notAfter.Before(deadline) {
		out = append(out, FindingOutlivesDeadline)
	}
	return out
}

func rsaKey(bits int) Algorithm {
	return Algorithm{Name: fmt.Sprintf("RSA-%d", bits), Tier: tier.Classical, weakRSA: bits < 2048}
}

var ed25519 = Algorithm{Name: "Ed25519", Tier: tier.Classical, weakCurve: true}

const (
	oidRSA    = "1.2.840.113549.1.1.1"
	oidRSAPSS = "1.2.840.113549.1.1.10"
	oidEC     = "1.2.840.10045.2.1"
)

var curves = map[string]Algorithm{
	"1.2.840.10045.3.1.1":   {Name: "P-192", weakCurve: true},
	"1.3.132.0.33":          {Name: "P-224", weakCurve: true},
	"1.2.840.10045.3.1.7":   {Name: "P-256", weakCurve: true},
	"1.3.132.0.10":          {Name: "secp256k1", weakCurve: true},
	"1.3.132.0.34":          {Name: "P-384"},
	"1.3.132.0.35":          {Name: "P-521"},
	"1.3.36.3.3.2.8.1.1.7":  {Name: "brainpoolP256r1", weakCurve: true},
	"1.3.36.3.3.2.8.1.1.11": {Name: "brainpoolP384r1"},
	"1.3.36.3.3.2.8.1.1.13": {Name: "brainpoolP512r1"},
}

// oneOID holds algorithms that use the same OID for the key and the signature.
var oneOID = map[string]Algorithm{
	"1.3.101.112": ed25519,
	"1.3.101.113": {Name: "Ed448", Tier: tier.Classical},

	// FIPS 204. CNSA 2.0 specifies ML-DSA-87 for signatures.
	"2.16.840.1.101.3.4.3.17": {Name: "ML-DSA-44", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.18": {Name: "ML-DSA-65", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.19": {Name: "ML-DSA-87", Tier: tier.CNSA2},

	// FIPS 205.
	"2.16.840.1.101.3.4.3.20": {Name: "SLH-DSA-SHA2-128s", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.21": {Name: "SLH-DSA-SHA2-128f", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.22": {Name: "SLH-DSA-SHA2-192s", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.23": {Name: "SLH-DSA-SHA2-192f", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.24": {Name: "SLH-DSA-SHA2-256s", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.25": {Name: "SLH-DSA-SHA2-256f", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.26": {Name: "SLH-DSA-SHAKE-128s", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.27": {Name: "SLH-DSA-SHAKE-128f", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.28": {Name: "SLH-DSA-SHAKE-192s", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.29": {Name: "SLH-DSA-SHAKE-192f", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.30": {Name: "SLH-DSA-SHAKE-256s", Tier: tier.PQ},
	"2.16.840.1.101.3.4.3.31": {Name: "SLH-DSA-SHAKE-256f", Tier: tier.PQ},

	// Stateful hash-based signatures (RFC 9802). CNSA 2.0 lists LMS and XMSS
	// for software and firmware signing only, so they stay at PQ here.
	"1.2.840.113549.1.9.16.3.17": {Name: "HSS/LMS", Tier: tier.PQ},
	"1.3.6.1.5.5.7.6.34":         {Name: "XMSS", Tier: tier.PQ},
	"1.3.6.1.5.5.7.6.35":         {Name: "XMSSMT", Tier: tier.PQ},
}

var signatures = map[string]Algorithm{
	"1.2.840.113549.1.1.4":  {Name: "RSA-MD5", Tier: tier.Classical},
	"1.2.840.113549.1.1.5":  {Name: "RSA-SHA1", Tier: tier.Classical, sha1: true},
	"1.2.840.113549.1.1.14": {Name: "RSA-SHA224", Tier: tier.Classical},
	"1.2.840.113549.1.1.11": {Name: "RSA-SHA256", Tier: tier.Classical},
	"1.2.840.113549.1.1.12": {Name: "RSA-SHA384", Tier: tier.Classical},
	"1.2.840.113549.1.1.13": {Name: "RSA-SHA512", Tier: tier.Classical},
	oidRSAPSS:               {Name: "RSA-PSS", Tier: tier.Classical},
	"1.2.840.10045.4.1":     {Name: "ECDSA-SHA1", Tier: tier.Classical, sha1: true},
	"1.2.840.10045.4.3.1":   {Name: "ECDSA-SHA224", Tier: tier.Classical},
	"1.2.840.10045.4.3.2":   {Name: "ECDSA-SHA256", Tier: tier.Classical},
	"1.2.840.10045.4.3.3":   {Name: "ECDSA-SHA384", Tier: tier.Classical},
	"1.2.840.10045.4.3.4":   {Name: "ECDSA-SHA512", Tier: tier.Classical},
}

func keyAlgorithm(k spki) Algorithm {
	oid := k.Algorithm.Algorithm.String()
	switch oid {
	case oidRSA, oidRSAPSS:
		var pub struct{ N, E *big.Int }
		if _, err := asn1.Unmarshal(k.PublicKey.RightAlign(), &pub); err != nil {
			return Algorithm{Name: "RSA", Tier: tier.Classical}
		}
		return rsaKey(pub.N.BitLen())
	case oidEC:
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(k.Algorithm.Parameters.FullBytes, &curve); err != nil {
			return Algorithm{Name: "ECDSA", Tier: tier.Classical}
		}
		c, ok := curves[curve.String()]
		if !ok {
			c.Name = curve.String()
		}
		return Algorithm{Name: "ECDSA " + c.Name, Tier: tier.Classical, weakCurve: c.weakCurve}
	}
	if a, ok := oneOID[oid]; ok {
		return a
	}
	return Algorithm{Name: oid, Tier: tier.Unknown}
}

func signatureAlgorithm(id asn1.ObjectIdentifier) Algorithm {
	oid := id.String()
	if a, ok := signatures[oid]; ok {
		return a
	}
	if a, ok := oneOID[oid]; ok {
		return a
	}
	return Algorithm{Name: oid, Tier: tier.Unknown}
}

// OID returns the object identifier behind an algorithm name used in
// Certificate.Key or Certificate.Signature. It is empty for RSA and ECDSA
// keys, whose OID says nothing about the size or curve in the name.
func OID(name string) string {
	for _, m := range []map[string]Algorithm{signatures, oneOID} {
		for oid, a := range m {
			if a.Name == name {
				return oid
			}
		}
	}
	return ""
}

// name renders a distinguished name as its common name, or in full if it has none.
func name(der []byte) string {
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(der, &rdn); err != nil {
		return ""
	}
	var n pkix.Name
	n.FillFromRDNSequence(&rdn)
	if n.CommonName != "" {
		return n.CommonName
	}
	return n.String()
}

var oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}

// spiffeID returns the SPIFFE ID in the URI SANs, if there is one.
func spiffeID(exts []pkix.Extension) string {
	for _, e := range exts {
		if !e.Id.Equal(oidSAN) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(e.Value, &names); err != nil {
			return ""
		}
		for _, n := range names {
			if n.Class == asn1.ClassContextSpecific && n.Tag == 6 && strings.HasPrefix(string(n.Bytes), "spiffe://") {
				return string(n.Bytes)
			}
		}
	}
	return ""
}
