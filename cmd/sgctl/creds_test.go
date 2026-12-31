package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/shorguard/shorguard/internal/tier"
)

func pemFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../internal/certs/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestSecretsNeverPrintPrivateKey(t *testing.T) {
	list := fmt.Sprintf(`{"items":[
	  {"metadata":{"namespace":"a","name":"both"},"data":{"tls.crt":%q,"tls.key":%q,"ca.crt":%q}},
	  {"metadata":{"namespace":"a","name":"no-ca"},"data":{"tls.crt":%q,"tls.key":%q}},
	  {"metadata":{"namespace":"a","name":"empty"}}]}`,
		b64(pemFile(t, "mldsa65.pem")), b64("PRIVATE"), b64(pemFile(t, "mldsa87-root.pem")),
		b64(pemFile(t, "p256.pem")), b64("PRIVATE"))
	var data any
	if err := json.Unmarshal([]byte(list), &data); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := template.Must(template.New("").Parse(secretTemplate)).Execute(&out, data); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), b64("PRIVATE")) {
		t.Fatal("the template printed tls.key")
	}
	cs, bad, err := parseSecrets(out.Bytes())
	if err != nil || bad != 0 || len(cs) != 2 {
		t.Fatalf("got %d credentials, %d bad, err %v", len(cs), bad, err)
	}
	if cs[0].Tier != tier.PQ || len(cs[0].Certificates) != 2 || cs[0].Key != "ML-DSA-65" {
		t.Errorf("both: %+v", cs[0])
	}
	if cs[1].Tier != tier.Classical || cs[1].Key != "ECDSA P-256" {
		t.Errorf("no-ca: %+v", cs[1])
	}
}

func TestCertManager(t *testing.T) {
	certificates := `{"items":[
	  {"metadata":{"namespace":"a","name":"web"},"spec":{"secretName":"web-tls"}},
	  {"metadata":{"namespace":"a","name":"pending"},"spec":{"secretName":"p","privateKey":{"algorithm":"ECDSA"}}}]}`
	req := func(name, owner, rev, cert string) string {
		return fmt.Sprintf(`{"metadata":{"namespace":"a","name":%q,"annotations":{"cert-manager.io/certificate-name":%q,"cert-manager.io/certificate-revision":%q}},"status":{"certificate":%q}}`,
			name, owner, rev, b64(cert))
	}
	requests := `{"items":[` + strings.Join([]string{
		req("web-10", "web", "10", pemFile(t, "mldsa65.pem")),
		req("web-9", "web", "9", pemFile(t, "p256.pem")),
		req("svid", "", "", pemFile(t, "ed25519-svid.pem")),
		req("old", "", "", pemFile(t, "p256.pem")), // expired at the time below
		req("waiting", "pending", "1", ""),
	}, ",") + `]}`
	now := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	cs, bad, err := parseCertManager([]byte(certificates), []byte(requests), now)
	if err != nil || bad != 0 || len(cs) != 3 {
		t.Fatalf("got %d credentials, %d bad, err %v", len(cs), bad, err)
	}
	if cs[0].Key != "ML-DSA-65" || cs[0].Declared {
		t.Errorf("web should use its newest revision: %+v", cs[0])
	}
	if cs[1].Key != "ECDSA P-256" || !cs[1].Declared {
		t.Errorf("pending should fall back to its spec: %+v", cs[1])
	}
	if cs[2].Kind != kindRequest || cs[2].Certificates[0].SPIFFEID == "" {
		t.Errorf("svid: %+v", cs[2])
	}

	// The Secret a Certificate writes folds into the Certificate's row.
	secrets, _, err := parseSecrets([]byte("a\tweb-tls\t" + b64(pemFile(t, "p256.pem")) + "\t\nb\tweb-tls\t" + b64(pemFile(t, "p256.pem")) + "\t\n"))
	if err != nil {
		t.Fatal(err)
	}
	merged := mergeCredentials(append(cs, secrets...))
	if len(merged) != 4 {
		t.Fatalf("got %d rows, want 4", len(merged))
	}
	if cs[0].Key != "ECDSA P-256" {
		t.Errorf("the Secret should win over the request: %+v", cs[0])
	}
}

func TestConfigMapsCollapse(t *testing.T) {
	cm := func(ns, name, data string) string {
		return fmt.Sprintf(`{"metadata":{"namespace":%q,"name":%q},"data":{"ca.crt":%q}}`, ns, name, data)
	}
	root, other := pemFile(t, "rsa-root.pem"), pemFile(t, "mldsa87-root.pem")
	cs, _, err := parseConfigMaps([]byte(`{"items":[` + strings.Join([]string{
		cm("b", "root", root), cm("a", "root", root), cm("c", "root", other), cm("a", "settings", "x=1"),
	}, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	merged := mergeCredentials(cs)
	if len(merged) != 2 || len(merged[0].Namespaces) != 2 || merged[0].Namespaces[0] != "a" || merged[1].Tier != tier.CNSA2 {
		t.Fatalf("got %+v", merged)
	}
	var out bytes.Buffer
	printCreds(&out, merged, false)
	for _, want := range []string{"a/root (+1 ns)", "2 credential(s) | CLASSICAL 1 | PQ 0 | CNSA2 1", "use -secrets"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
}
