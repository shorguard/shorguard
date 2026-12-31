package cbom

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shorguard/shorguard/internal/certs"
	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
)

func pod(ns, w string) model.Peer { return model.Peer{Kind: "pod", Namespace: ns, Workload: w} }

func parse(t *testing.T, file string) []certs.Certificate {
	t.Helper()
	b, err := os.ReadFile("../certs/testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	cs, bad := certs.ParsePEM(b)
	if len(cs) == 0 || bad != 0 {
		t.Fatalf("%s: %d certificates, %d bad", file, len(cs), bad)
	}
	return cs
}

func testInput(t *testing.T) Input {
	in := Input{Cluster: "test", Time: time.Date(2027, 1, 2, 3, 4, 5, 6, time.UTC)}
	seen := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	add := func(src, dst model.Peer, port uint16, groups, versions, findings map[string]int) {
		in.Edges = append(in.Edges, &model.Edge{Source: src, Dest: dst, Port: port,
			ByGroup: groups, ByVersion: versions, Findings: findings, LastSeen: seen})
	}
	type m = map[string]int
	add(pod("a", "web"), pod("a", "db"), 8443, m{"X25519MLKEM768": 5}, m{"TLS1.3": 5}, nil)
	add(pod("a", "web"), pod("a", "mixed"), 443, m{"x25519": 1, "TLS1.2": 2, "http": 3}, m{"TLS1.3": 1, "TLS1.2": 2}, m{"legacy_tls": 2, "plaintext": 3})
	add(pod("a", "web"), pod("a", "plain"), 80, m{"http": 4}, nil, m{"plaintext": 4})
	add(pod("a", "web"), pod("a", "cache"), 6379, m{"unknown": 1}, nil, nil)
	add(pod("b", "train"), pod("b", "models"), 443, m{"MLKEM1024": 1}, m{"TLS1.3": 1}, nil)
	add(pod("b", "train"), model.Peer{Kind: "external", Workload: "192.0.2.1"}, 443, m{"0x1234": 1, "tls": 1}, nil, nil)
	for _, g := range []string{"secp384r1", "ffdhe2048", "SecP384r1MLKEM1024", "X25519Kyber768Draft00"} {
		add(pod("c", g), pod("c", "s"), 443, m{g: 1}, m{"TLS1.3": 1}, nil)
	}

	files, err := os.ReadDir("../certs/testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		in.Credentials = append(in.Credentials, Credential{Locations: []string{"Secret a/" + f.Name()}, Certificates: parse(t, f.Name())})
	}
	in.Credentials = append(in.Credentials,
		Credential{Locations: []string{"ConfigMap x/copy", "ConfigMap y/copy"}, Certificates: parse(t, "rsa-root.pem")},
		Credential{Locations: []string{"Certificate a/pending"}, Key: "RSA-2048", Tier: tier.Classical})
	return in
}

// TestReferences checks that bom-refs are unique and every reference resolves,
// which the CycloneDX schema cannot express.
func TestReferences(t *testing.T) {
	b := Build(testInput(t))
	refs := map[string]bool{b.Metadata.Component.BOMRef: true}
	for _, c := range b.Components {
		if refs[c.BOMRef] {
			t.Errorf("duplicate bom-ref %s", c.BOMRef)
		}
		if c.Name == "" {
			t.Errorf("%s has no name", c.BOMRef)
		}
		refs[c.BOMRef] = true
	}
	check := func(from string, to ...string) {
		for _, r := range to {
			if !refs[r] {
				t.Errorf("%s refers to unknown %q", from, r)
			}
		}
	}
	reached := map[string]bool{clusterRef: true}
	for _, d := range b.Dependencies {
		check("dependency", d.Ref)
		check(d.Ref, d.DependsOn...)
		for _, r := range d.DependsOn {
			reached[r] = true
		}
	}
	for r := range refs {
		if !reached[r] {
			t.Errorf("nothing depends on %s", r)
		}
	}
	for _, c := range b.Components {
		p := c.CryptoProperties
		if p == nil {
			continue
		}
		if p.Protocol != nil {
			check(c.BOMRef, p.Protocol.CryptoRefArray...)
		}
		if p.Certificate != nil {
			check(c.BOMRef, p.Certificate.SignatureAlgorithmRef, p.Certificate.SubjectPublicKeyRef)
		}
		if p.Material != nil {
			check(c.BOMRef, p.Material.AlgorithmRef)
		}
	}
	// For checking a sample against the schema by hand.
	if path := os.Getenv("CBOM_SAMPLE"); path != "" {
		out, _ := json.Marshal(b)
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStableOutput(t *testing.T) {
	a, b := Build(testInput(t)), Build(testInput(t))
	if a.SerialNumber == b.SerialNumber {
		t.Error("serial numbers repeat")
	}
	a.SerialNumber = b.SerialNumber
	if !reflect.DeepEqual(a, b) {
		t.Error("the same input gave two different documents")
	}
}

func TestContent(t *testing.T) {
	b := Build(testInput(t))
	byRef := map[string]*Component{}
	for _, c := range b.Components {
		byRef[c.BOMRef] = c
	}
	deps := map[string]string{}
	for _, d := range b.Dependencies {
		deps[d.Ref] = strings.Join(d.DependsOn, " ")
	}
	props := func(ref, name string) string {
		c := byRef[ref]
		if c == nil {
			t.Fatalf("no component %s", ref)
		}
		var vs []string
		for _, p := range c.Properties {
			if p.Name == name {
				vs = append(vs, p.Value)
			}
		}
		return strings.Join(vs, ",")
	}

	if got := deps["algorithm:X25519MLKEM768"]; got != "algorithm:ML-KEM-768 algorithm:x25519" {
		t.Errorf("hybrid depends on %q", got)
	}
	if a := byRef["algorithm:X25519MLKEM768"].CryptoProperties.Algorithm; a.Primitive != "combiner" || *a.NISTQuantumSecurityLevel != 3 {
		t.Errorf("hybrid: %+v", a)
	}
	// The TLS group MLKEM1024 and the algorithm ML-KEM-1024 are one asset.
	if got := byRef["tls:pod:b/train>pod:b/models:443"].CryptoProperties.Protocol.CryptoRefArray; len(got) != 1 || got[0] != "algorithm:ML-KEM-1024" {
		t.Errorf("MLKEM1024 refs: %v", got)
	}
	pq := byRef["tls:pod:a/web>pod:a/db:8443"]
	if pq.CryptoProperties.Protocol.Version != "1.3" || props(pq.BOMRef, propTier) != "PQ" {
		t.Errorf("PQ connection: %+v", pq)
	}

	// Mixed TLS and plaintext: the plaintext part is not in the TLS asset.
	const mixed = "tls:pod:a/web>pod:a/mixed:443"
	if v := byRef[mixed].CryptoProperties.Protocol.Version; v != "" {
		t.Errorf("mixed versions reported as %q", v)
	}
	for name, want := range map[string]string{
		propGroup: "TLS1.2 2,x25519 1", propTLSVersion: "1.2 2,1.3 1", propFinding: "legacy_tls", propTier: "CLASSICAL",
	} {
		if got := props(mixed, name); got != want {
			t.Errorf("mixed %s = %q, want %q", name, got, want)
		}
	}
	if got := props("pod:a/mixed", propPlaintext); got != "a/web 443 http 3" {
		t.Errorf("mixed plaintext = %q", got)
	}
	if got := props("pod:a/plain", propPlaintext); got != "a/web 80 http 4" {
		t.Errorf("plain = %q", got)
	}
	if byRef["tls:pod:a/web>pod:a/plain:80"] != nil {
		t.Error("a plaintext connection became a TLS asset")
	}
	if got := props("pod:a/cache", propUnclassified); got != "a/web 6379 unknown 1" {
		t.Errorf("cache = %q", got)
	}

	// One certificate found in three objects is one asset.
	root := byRef["certificate:sha256:"+parse(t, "rsa-root.pem")[0].SHA256]
	var where []string
	for _, o := range root.Evidence.Occurrences {
		where = append(where, o.Location)
	}
	if got := strings.Join(where, ","); got != "ConfigMap x/copy,ConfigMap y/copy,Secret a/rsa-root.pem" {
		t.Errorf("root found in %s", got)
	}
	if props("key:declared:Certificate a/pending", propDeclared) != "true" {
		t.Error("declared key is not marked")
	}
}

func TestAlgorithms(t *testing.T) {
	str := func(p *int) int {
		if p == nil {
			return -1
		}
		return *p
	}
	cases := []struct {
		got                 algorithm
		primitive           string
		params, curve       string
		classical, category int
		oid                 string
	}{
		{keyExchange("x25519"), "key-agree", "", "Curve25519", 128, 0, ""},
		{keyExchange("ffdhe3072"), "key-agree", "3072", "", 128, 0, ""},
		{keyExchange("ML-KEM-1024"), "kem", "1024", "", 256, 5, ""},
		{keyExchange("X25519Kyber768Draft00"), "combiner", "", "", 0, -1, ""},
		{keyExchange("0x1234"), "unknown", "", "", 0, -1, ""},
		{signature("ECDSA P-256"), "signature", "", "secp256r1", 128, 0, ""},
		{signature("ECDSA-SHA256"), "signature", "", "", 0, 0, "1.2.840.10045.4.3.2"},
		{signature("RSA-2048"), "signature", "2048", "", 112, 0, ""},
		{signature("RSA-2047"), "signature", "2047", "", 0, 0, ""},
		{signature("RSA-SHA256"), "signature", "", "", 0, 0, "1.2.840.113549.1.1.11"},
		{signature("ML-DSA-65"), "signature", "65", "", 192, 3, "2.16.840.1.101.3.4.3.18"},
		{signature("SLH-DSA-SHA2-256f"), "signature", "SHA2-256f", "", 256, 5, "2.16.840.1.101.3.4.3.25"},
		{signature("SLH-DSA-SHAKE-128s"), "signature", "SHAKE-128s", "", 128, 1, "2.16.840.1.101.3.4.3.26"},
		{signature("1.2.3.4"), "unknown", "", "", 0, -1, "1.2.3.4"},
	}
	for i, c := range cases {
		p := c.got.props
		if p.Primitive != c.primitive || p.ParameterSetIdentifier != c.params || p.Curve != c.curve ||
			p.ClassicalSecurityLevel != c.classical || str(p.NISTQuantumSecurityLevel) != c.category || c.got.oid != c.oid {
			t.Errorf("case %d: %+v oid %q, quantum level %d", i, p, c.got.oid, str(p.NISTQuantumSecurityLevel))
		}
	}
}
