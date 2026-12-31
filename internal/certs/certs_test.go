package certs

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/shorguard/shorguard/internal/tier"
)

func load(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The fixtures were made with Go 1.27 and OpenSSL 3.0. No private keys were kept.
func TestParse(t *testing.T) {
	for _, tc := range []struct {
		file, key, sig string
		tier           tier.Tier
		findings       []string
	}{
		{"p256.pem", "ECDSA P-256", "ECDSA-SHA384", tier.Classical, []string{FindingWeakCurve}},
		{"rsa-root.pem", "RSA-2048", "RSA-SHA256", tier.Classical, []string{FindingOutlivesDeadline}},
		{"ed25519-svid.pem", "Ed25519", "ECDSA-SHA384", tier.Classical, []string{FindingOutlivesDeadline, FindingWeakCurve}},
		{"brainpool.pem", "ECDSA brainpoolP256r1", "ECDSA-SHA256", tier.Classical, []string{FindingWeakCurve}},
		{"rsa1024-sha1.pem", "RSA-1024", "RSA-SHA1", tier.Classical, []string{FindingSHA1, FindingWeakRSA}},
		{"mldsa65.pem", "ML-DSA-65", "ML-DSA-87", tier.PQ, nil},
		{"mldsa65-classical-issuer.pem", "ML-DSA-65", "ECDSA-SHA384", tier.Classical, []string{FindingClassicalIssuer}},
		{"mldsa87-root.pem", "ML-DSA-87", "ML-DSA-87", tier.CNSA2, nil},
	} {
		t.Run(tc.file, func(t *testing.T) {
			cs, bad := ParsePEM(load(t, tc.file))
			if len(cs) != 1 || bad != 0 {
				t.Fatalf("got %d certs, %d bad", len(cs), bad)
			}
			c := cs[0]
			if c.Key != tc.key || c.Signature != tc.sig || c.Tier != tc.tier || !reflect.DeepEqual(c.Findings, tc.findings) {
				t.Errorf("got %+v", c)
			}
		})
	}
}

func TestParseMetadata(t *testing.T) {
	cs, _ := ParsePEM(load(t, "ed25519-svid.pem"))
	c := cs[0]
	if c.SPIFFEID != "spiffe://example.org/ns/a/sa/b" || c.Issuer != "p384-ca" || c.SelfSigned ||
		c.NotAfter.Format("2006-01-02") != "2029-01-01" {
		t.Errorf("got %+v", c)
	}
}

func TestParsePEMSkipsOtherBlocks(t *testing.T) {
	in := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})
	in = append(in, load(t, "p256.pem")...)
	in = append(in, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})...)
	cs, bad := ParsePEM(in)
	if len(cs) != 1 || bad != 1 {
		t.Errorf("got %d certs, %d bad, want 1 and 1", len(cs), bad)
	}
}

func TestDeclared(t *testing.T) {
	for _, tc := range []struct {
		alg      string
		size     int
		key      string
		tier     tier.Tier
		findings []string
	}{
		{"", 0, "RSA-2048", tier.Classical, nil},
		{"ECDSA", 0, "ECDSA P-256", tier.Classical, []string{FindingWeakCurve}},
		{"ECDSA", 384, "ECDSA P-384", tier.Classical, nil},
		{"Ed25519", 0, "Ed25519", tier.Classical, []string{FindingWeakCurve}},
		{"Future", 0, "Future", tier.Unknown, nil},
	} {
		key, tr, f := Declared(tc.alg, tc.size)
		if key != tc.key || tr != tc.tier || !reflect.DeepEqual(f, tc.findings) {
			t.Errorf("Declared(%q, %d) = %q %s %v", tc.alg, tc.size, key, tr, f)
		}
	}
}

func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob("testdata/*.pem")
	for _, name := range files {
		b, _ := pem.Decode(load(f, filepath.Base(name)))
		f.Add(b.Bytes)
	}
	f.Fuzz(func(t *testing.T, der []byte) { Parse(der) })
}
