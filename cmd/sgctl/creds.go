package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shorguard/shorguard/internal/certs"
	"github.com/shorguard/shorguard/internal/tier"
)

// Kinds of object a credential is read from.
const (
	kindCertificate = "Certificate"        // cert-manager
	kindRequest     = "CertificateRequest" // cert-manager, with no Certificate behind it
	kindConfigMap   = "ConfigMap"
	kindSecret      = "Secret"
)

// credential is one object that holds certificates.
type credential struct {
	Kind string `json:"kind"`
	// Namespaces has more than one entry when the same ConfigMap content is
	// copied to several namespaces, as kube-root-ca.crt is.
	Namespaces []string `json:"namespaces"`
	Name       string   `json:"name"`
	// Key and Signature describe the first certificate, the leaf in a chain.
	Key       string `json:"key"`
	Signature string `json:"signature,omitempty"`
	// Tier is the worst tier over all certificates, and Findings their union.
	Tier     tier.Tier `json:"tier"`
	Findings []string  `json:"findings,omitempty"`
	// Declared means no issued certificate was readable, so Key comes from
	// the Certificate's spec.
	Declared     bool                `json:"declared,omitempty"`
	Certificates []certs.Certificate `json:"certificates,omitempty"`

	secretName string
}

func (c *credential) setCerts(cs []certs.Certificate) {
	c.Certificates = cs
	c.Declared = false
	c.Key, c.Signature, c.Tier = cs[0].Key, cs[0].Signature, ""
	seen := map[string]bool{}
	c.Findings = nil
	for _, x := range cs {
		c.Tier = tier.Worst(c.Tier, x.Tier)
		for _, f := range x.Findings {
			if !seen[f] {
				seen[f] = true
				c.Findings = append(c.Findings, f)
			}
		}
	}
	sort.Strings(c.Findings)
}

// secretTemplate makes kubectl print only the public certificate fields of a
// Secret, so tls.key never reaches sgctl. kubectl itself still receives it,
// because the API server can only return whole Secrets.
const secretTemplate = `{{range .items}}{{.metadata.namespace}}{{"\t"}}{{.metadata.name}}{{"\t"}}` +
	`{{with .data}}{{with index . "tls.crt"}}{{.}}{{end}}{{"\t"}}{{with index . "ca.crt"}}{{.}}{{end}}{{end}}{{"\n"}}{{end}}`

type objectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Annotations map[string]string `json:"annotations"`
}

func parseConfigMaps(body []byte) (out []*credential, bad int, err error) {
	var list struct {
		Items []struct {
			Metadata objectMeta        `json:"metadata"`
			Data     map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, 0, err
	}
	for _, it := range list.Items {
		keys := make([]string, 0, len(it.Data))
		for k := range it.Data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var all []certs.Certificate
		for _, k := range keys {
			cs, n := certs.ParsePEM([]byte(it.Data[k]))
			all = append(all, cs...)
			bad += n
		}
		if len(all) == 0 {
			continue
		}
		c := &credential{Kind: kindConfigMap, Namespaces: []string{it.Metadata.Namespace}, Name: it.Metadata.Name}
		c.setCerts(all)
		out = append(out, c)
	}
	return out, bad, nil
}

// parseSecrets reads the output of secretTemplate.
func parseSecrets(body []byte) (out []*credential, bad int, err error) {
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 3 {
			return nil, 0, fmt.Errorf("unexpected kubectl output for Secrets")
		}
		var all []certs.Certificate
		for _, v := range f[2:] {
			cs, n := parseBase64PEM(v)
			all = append(all, cs...)
			bad += n
		}
		if len(all) == 0 {
			continue
		}
		c := &credential{Kind: kindSecret, Namespaces: []string{f[0]}, Name: f[1]}
		c.setCerts(all)
		out = append(out, c)
	}
	return out, bad, nil
}

func parseBase64PEM(v string) ([]certs.Certificate, int) {
	if v == "" {
		return nil, 0
	}
	data, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, 1
	}
	return certs.ParsePEM(data)
}

// parseCertManager reads cert-manager Certificates and the certificates
// issued for them, which are in the status of their CertificateRequests.
// Requests with no Certificate behind them (csi-driver, csi-driver-spiffe,
// istio-csr) are listed on their own, unless they have expired.
func parseCertManager(certificates, requests []byte, now time.Time) (out []*credential, bad int, err error) {
	var cl struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
			Spec     struct {
				SecretName string `json:"secretName"`
				PrivateKey struct {
					Algorithm string `json:"algorithm"`
					Size      int    `json:"size"`
				} `json:"privateKey"`
			} `json:"spec"`
		} `json:"items"`
	}
	var rl struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
			Status   struct {
				Certificate string `json:"certificate"`
				CA          string `json:"ca"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(certificates, &cl); err != nil {
		return nil, 0, err
	}
	if err := json.Unmarshal(requests, &rl); err != nil {
		return nil, 0, err
	}

	byName := map[string]*credential{}
	for _, it := range cl.Items {
		c := &credential{
			Kind: kindCertificate, Namespaces: []string{it.Metadata.Namespace}, Name: it.Metadata.Name,
			Declared: true, secretName: it.Spec.SecretName,
		}
		c.Key, c.Tier, c.Findings = certs.Declared(it.Spec.PrivateKey.Algorithm, it.Spec.PrivateKey.Size)
		byName[it.Metadata.Namespace+"/"+it.Metadata.Name] = c
		out = append(out, c)
	}
	revision := map[*credential]int{}
	for _, it := range rl.Items {
		leaf, n := parseBase64PEM(it.Status.Certificate)
		bad += n
		if len(leaf) == 0 {
			continue // pending, denied or failed
		}
		ca, n := parseBase64PEM(it.Status.CA)
		bad += n
		all := append(leaf, ca...)

		owner := byName[it.Metadata.Namespace+"/"+it.Metadata.Annotations["cert-manager.io/certificate-name"]]
		if owner == nil {
			if leaf[0].NotAfter.Before(now) {
				continue
			}
			c := &credential{Kind: kindRequest, Namespaces: []string{it.Metadata.Namespace}, Name: it.Metadata.Name}
			c.setCerts(all)
			out = append(out, c)
			continue
		}
		// Old revisions are kept around; only the newest one is in use.
		rev, _ := strconv.Atoi(it.Metadata.Annotations["cert-manager.io/certificate-revision"])
		if prev, ok := revision[owner]; ok && rev <= prev {
			continue
		}
		revision[owner] = rev
		owner.setCerts(all)
	}
	return out, bad, nil
}

// mergeCredentials removes duplicates. A Secret written by a cert-manager
// Certificate becomes part of that Certificate's row, and wins over the
// CertificateRequest because it is what workloads mount. ConfigMaps with the
// same name and certificates in several namespaces become one row.
func mergeCredentials(in []*credential) []*credential {
	bySecret := map[string]*credential{}
	for _, c := range in {
		if c.Kind == kindCertificate {
			bySecret[c.Namespaces[0]+"/"+c.secretName] = c
		}
	}
	configMaps := map[string]*credential{}
	var out []*credential
	for _, c := range in {
		switch c.Kind {
		case kindSecret:
			if owner := bySecret[c.Namespaces[0]+"/"+c.Name]; owner != nil {
				owner.setCerts(c.Certificates)
				continue
			}
		case kindConfigMap:
			k := c.Name
			for _, x := range c.Certificates {
				k += " " + x.SHA256
			}
			if first := configMaps[k]; first != nil {
				first.Namespaces = append(first.Namespaces, c.Namespaces...)
				continue
			}
			configMaps[k] = c
		}
		out = append(out, c)
	}
	for _, c := range out {
		sort.Strings(c.Namespaces)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Tier.Rank() != b.Tier.Rank() {
			return a.Tier.Rank() < b.Tier.Rank()
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Namespaces[0] != b.Namespaces[0] {
			return a.Namespaces[0] < b.Namespaces[0]
		}
		return a.Name < b.Name
	})
	return out
}

// scanMisses counts what a credential scan could not read.
type scanMisses struct {
	sources int // kinds of object, per namespace scope
	certs   int // certificates that did not parse
}

// scanCreds reads the credentials in the given comma-separated namespaces, or
// in all of them, and warns on stderr about anything it could not read.
func (s *source) scanCreds(ns string, secrets bool) (creds []*credential, missed scanMisses) {
	scopes := [][]string{{"--all-namespaces"}}
	if ns != "" {
		scopes = nil
		for _, n := range strings.Split(ns, ",") {
			if n = strings.TrimSpace(n); n != "" {
				scopes = append(scopes, []string{"-n", n})
			}
		}
	}

	var all []*credential
	add := func(what string, cs []*credential, n int, err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not read %s: %v\n", what, err)
			missed.sources++
			return
		}
		all = append(all, cs...)
		missed.certs += n
	}
	certManager := true
	for _, scope := range scopes {
		get := func(args ...string) ([]byte, error) {
			out, err := s.kubectl(append(append([]string{"get"}, args...), scope...)...)
			if err != nil {
				return nil, errors.New(strings.ReplaceAll(err.Error(), secretTemplate, "..."))
			}
			return out, nil
		}

		if certManager {
			cs, n, err := func() ([]*credential, int, error) {
				c, err := get("certificates.cert-manager.io", "-o", "json")
				if err != nil {
					return nil, 0, err
				}
				r, err := get("certificaterequests.cert-manager.io", "-o", "json")
				if err != nil {
					return nil, 0, err
				}
				return parseCertManager(c, r, time.Now())
			}()
			if err != nil && strings.Contains(err.Error(), "the server doesn't have a resource type") {
				certManager = false // not installed
			} else {
				add("cert-manager certificates", cs, n, err)
			}
		}

		body, err := get("configmaps", "-o", "json")
		if err != nil {
			add("ConfigMaps", nil, 0, err)
		} else {
			cs, n, err := parseConfigMaps(body)
			add("ConfigMaps", cs, n, err)
		}

		if secrets {
			body, err := get("secrets", "--field-selector", "type=kubernetes.io/tls", "-o", "go-template="+secretTemplate)
			if err != nil {
				add("Secrets", nil, 0, err)
			} else {
				cs, n, err := parseSecrets(body)
				add("Secrets", cs, n, err)
			}
		}
	}
	if missed.certs > 0 {
		fmt.Fprintf(os.Stderr, "warning: skipped %d certificate(s) that could not be parsed\n", missed.certs)
	}

	return mergeCredentials(all), missed
}

func cmdCreds(args []string) error {
	fs := flag.NewFlagSet("creds", flag.ExitOnError)
	var src source
	fs.StringVar(&src.kubeCtx, "context", "", "kubectl context")
	fs.StringVar(&src.output, "o", "table", "output format: table or json")
	ns := fs.String("n", "", "namespaces to scan (comma-separated, default all)")
	secrets := fs.Bool("secrets", false, "also read the certificates in kubernetes.io/tls Secrets")
	minTierFlag := fs.String("min-tier", "", "fail (exit 2) if any credential is below this tier")
	fs.Parse(args)

	var minTier tier.Tier
	if *minTierFlag != "" {
		t, err := parseTier(*minTierFlag)
		if err != nil {
			return err
		}
		if t == tier.Plaintext {
			return fmt.Errorf("invalid -min-tier %q for creds: want CLASSICAL, PQ or CNSA2", *minTierFlag)
		}
		minTier = t
	}

	creds, missed := src.scanCreds(*ns, *secrets)
	if src.output == "json" {
		if creds == nil {
			creds = []*credential{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(creds); err != nil {
			return err
		}
	} else {
		printCreds(os.Stdout, creds, *secrets)
	}

	if minTier != "" {
		below := 0
		for _, c := range creds {
			if c.Tier.Rank() < minTier.Rank() {
				below++
			}
		}
		if below > 0 {
			fmt.Fprintf(os.Stderr, "\n%d credential(s) below %s\n", below, minTier)
			return exitError(2)
		}
		// Do not pass the gate on a scan that missed something.
		if missed.sources > 0 || missed.certs > 0 {
			return fmt.Errorf("the scan is incomplete, so -min-tier cannot pass")
		}
	}
	if missed.sources > 0 && len(creds) == 0 {
		return fmt.Errorf("nothing could be read")
	}
	return nil
}

func printCreds(w io.Writer, creds []*credential, secrets bool) {
	rows := [][]string{{"KIND", "NAME", "TIER", "KEY", "SIGNED WITH", "EXPIRES", "NOTES"}}
	totals := map[tier.Tier]int{}
	for _, c := range creds {
		totals[c.Tier]++
		name := c.Namespaces[0] + "/" + c.Name
		if n := len(c.Namespaces); n > 1 {
			name = fmt.Sprintf("%s (+%d ns)", name, n-1)
		}
		key, expires := c.Key, "-"
		var notes []string
		if n := len(c.Certificates); n > 0 {
			expires = c.Certificates[0].NotAfter.Format("2006-01-02")
			if n > 1 {
				key = fmt.Sprintf("%s (+%d)", key, n-1)
			}
			if c.Certificates[0].SPIFFEID != "" {
				notes = append(notes, "spiffe")
			}
		}
		if c.Declared {
			notes = append(notes, "declared")
		}
		signature := c.Signature
		if signature == "" {
			signature = "-"
		}
		rows = append(rows, []string{
			c.Kind, name, string(c.Tier), key, signature, expires,
			strings.Join(append(notes, c.Findings...), ","),
		})
	}
	printTable(w, rows, 2)

	fmt.Fprintf(w, "\n%d credential(s)", len(creds))
	for _, t := range []tier.Tier{tier.Classical, tier.PQ, tier.CNSA2, tier.Unknown} {
		if t == tier.Unknown && totals[t] == 0 {
			continue
		}
		if len(creds) > 0 {
			fmt.Fprintf(w, " | %s %d", colorTier(t, string(t)), totals[t])
		}
	}
	fmt.Fprintln(w)
	if !secrets {
		fmt.Fprintln(w, "TLS Secrets were not read; use -secrets to include them (needs permission to list Secrets)")
	}
}
