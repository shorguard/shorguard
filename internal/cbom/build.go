package cbom

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/shorguard/shorguard/internal/certs"
	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
	"github.com/shorguard/shorguard/internal/version"
)

// Property names. Consumers read these, so treat them as an API.
const (
	propKind         = "shorguard:kind"
	propTier         = "shorguard:tier"
	propFinding      = "shorguard:finding"
	propSource       = "shorguard:source"
	propDestination  = "shorguard:destination"
	propPort         = "shorguard:port"
	propGroup        = "shorguard:group"       // "<group> <connections>"
	propTLSVersion   = "shorguard:tls-version" // "<version> <connections>"
	propLastSeen     = "shorguard:last-seen"
	propPlaintext    = "shorguard:plaintext-from"    // "<source> <port> <protocol> <connections>"
	propUnclassified = "shorguard:unclassified-from" // same
	propSPIFFE       = "shorguard:spiffe-id"
	propDeclared     = "shorguard:declared"
)

const clusterRef = "cluster"

// Credential is one Kubernetes object that holds certificates.
type Credential struct {
	Locations []string // "Kind namespace/name"
	// Key, Tier and Findings are used only when there are no certificates,
	// which means the key is declared and not observed.
	Key          string
	Tier         tier.Tier
	Findings     []string
	Certificates []certs.Certificate
}

// Input is what goes into a BOM.
type Input struct {
	Cluster     string
	Time        time.Time
	Edges       []*model.Edge
	Credentials []Credential
	Properties  []Property // about the scan itself
}

type builder struct {
	components map[string]*Component
	deps       map[string]map[string]bool
}

// add returns the component with this ref, creating it if it is new.
func (b *builder) add(ref string, create func() *Component) *Component {
	c, ok := b.components[ref]
	if !ok {
		c = create()
		c.BOMRef = ref
		b.components[ref] = c
		b.deps[ref] = map[string]bool{}
	}
	return c
}

// Build turns observations into a BOM. Apart from the serial number, the same
// input always gives the same document.
func Build(in Input) *BOM {
	b := &builder{components: map[string]*Component{}, deps: map[string]map[string]bool{clusterRef: {}}}
	for _, e := range in.Edges {
		b.edge(e)
	}
	for _, c := range in.Credentials {
		b.credential(c)
	}

	out := &BOM{
		Schema:    "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: serialNumber(), Version: 1,
		Components: []*Component{}, Dependencies: []Dependency{},
		// shorguard sees connections made while it runs and certificates it is
		// allowed to read, so the inventory is never known to be complete.
		Compositions: []Composition{{Aggregate: "incomplete", Assemblies: []string{clusterRef}}},
	}
	out.Metadata = Metadata{
		Timestamp:  in.Time.UTC().Truncate(time.Second),
		Lifecycles: []Lifecycle{{Phase: "operations"}},
		Component:  &Component{Type: "platform", BOMRef: clusterRef, Name: in.Cluster},
		Properties: in.Properties,
	}
	out.Metadata.Tools.Components = []*Component{{
		Type: "application", Group: "shorguard", Name: "sgctl", Version: version.Version,
	}}
	for _, c := range b.components {
		sort.SliceStable(c.Properties, func(i, j int) bool {
			x, y := c.Properties[i], c.Properties[j]
			if x.Name != y.Name {
				return x.Name < y.Name
			}
			return x.Value < y.Value
		})
		if c.Evidence != nil {
			sort.Slice(c.Evidence.Occurrences, func(i, j int) bool {
				return c.Evidence.Occurrences[i].Location < c.Evidence.Occurrences[j].Location
			})
		}
		out.Components = append(out.Components, c)
	}
	sort.Slice(out.Components, func(i, j int) bool { return out.Components[i].BOMRef < out.Components[j].BOMRef })
	for _, ref := range sortedKeys(b.deps) {
		out.Dependencies = append(out.Dependencies, Dependency{Ref: ref, DependsOn: sortedKeys(b.deps[ref])})
	}
	return out
}

func (b *builder) workload(p model.Peer) string {
	ref := p.Kind + ":" + peerName(p)
	b.add(ref, func() *Component {
		typ := "application"
		if p.Kind == "node" {
			typ = "platform"
		}
		return &Component{Type: typ, Group: p.Namespace, Name: p.Workload, Properties: []Property{{propKind, p.Kind}}}
	})
	b.deps[clusterRef][ref] = true
	return ref
}

// edge adds both workloads and, if any of the connections used TLS, one
// protocol asset for them. Connections without TLS are not a cryptographic
// asset, so they become properties of the workload that accepted them.
func (b *builder) edge(e *model.Edge) {
	src, dst := b.workload(e.Source), b.workload(e.Dest)

	var worst tier.Tier
	var groups []string
	var props []Property
	for _, label := range sortedKeys(e.ByGroup) {
		t, ok := model.GroupTier(label)
		if !ok {
			t = tier.Unknown
		}
		count := e.ByGroup[label]
		if t == tier.Plaintext || label == model.ProtoUnknown {
			name := propPlaintext
			if t != tier.Plaintext {
				name = propUnclassified
			}
			d := b.components[dst]
			d.Properties = append(d.Properties, Property{name, fmt.Sprintf("%s %d %s %d", peerName(e.Source), e.Port, label, count)})
			continue
		}
		worst = tier.Worst(worst, t)
		props = append(props, Property{propGroup, fmt.Sprintf("%s %d", label, count)})
		// Labels such as TLS1.2 mean no group was observed.
		if label != model.ProtoTLS && !strings.HasPrefix(label, "TLS1.") {
			groups = append(groups, label)
		}
	}
	if worst == "" {
		return
	}

	ref := fmt.Sprintf("tls:%s>%s:%d", src, dst, e.Port)
	where := fmt.Sprintf("%s -> %s:%d", peerName(e.Source), peerName(e.Dest), e.Port)
	proto := &ProtocolProperties{Type: "tls"}
	name := "TLS"
	for v, n := range e.ByVersion {
		v = strings.TrimPrefix(v, "TLS")
		props = append(props, Property{propTLSVersion, fmt.Sprintf("%s %d", v, n)})
		if len(e.ByVersion) == 1 {
			proto.Version = v
			name = "TLSv" + v
		}
	}
	props = append(props,
		Property{propTier, string(worst)},
		Property{propSource, peerName(e.Source)},
		Property{propDestination, peerName(e.Dest)},
		Property{propPort, fmt.Sprint(e.Port)},
		Property{propLastSeen, e.LastSeen.UTC().Format(time.RFC3339)},
	)
	for f := range e.Findings {
		if f != model.FindingPlaintext {
			props = append(props, Property{propFinding, f})
		}
	}
	b.add(ref, func() *Component {
		return &Component{
			Type: "cryptographic-asset", Name: name, Description: where, Properties: props,
			Evidence:         &Evidence{Occurrences: []Occurrence{{where}}},
			CryptoProperties: &CryptoProperties{AssetType: "protocol", Protocol: proto},
		}
	})
	b.deps[src][ref] = true
	b.deps[dst][ref] = true
	for _, g := range groups {
		a := b.keyExchange(g)
		proto.CryptoRefArray = append(proto.CryptoRefArray, a)
		b.deps[ref][a] = true
	}
}

func (b *builder) keyExchange(name string) string {
	if n := mlkemGroups[name]; n != "" {
		name = n
	}
	a := keyExchange(name)
	ref := b.algorithm(name, a)
	for _, p := range a.parts {
		b.deps[ref][b.keyExchange(p)] = true
	}
	return ref
}

func (b *builder) algorithm(name string, a algorithm) string {
	ref := "algorithm:" + name
	b.add(ref, func() *Component {
		return &Component{Type: "cryptographic-asset", Name: name, CryptoProperties: &CryptoProperties{
			AssetType: "algorithm", Algorithm: &a.props, OID: a.oid,
		}}
	})
	return ref
}

func (b *builder) publicKey(ref, id, name, algo string) *Component {
	alg := b.algorithm(algo, signature(algo))
	c := b.add(ref, func() *Component {
		return &Component{Type: "cryptographic-asset", Name: name, CryptoProperties: &CryptoProperties{
			AssetType: "related-crypto-material",
			Material:  &MaterialProperties{Type: "public-key", ID: id, AlgorithmRef: alg, Size: keySize(algo)},
		}}
	})
	b.deps[ref][alg] = true
	return c
}

func (b *builder) credential(c Credential) {
	if len(c.Certificates) == 0 {
		ref := "key:declared:" + c.Locations[0]
		k := b.publicKey(ref, "", c.Key+" public key", c.Key)
		k.Properties = append([]Property{{propDeclared, "true"}}, ratings(c.Tier, c.Findings)...)
		addOccurrences(k, c.Locations)
		b.deps[clusterRef][ref] = true
		return
	}
	for _, x := range c.Certificates {
		keyRef := "key:sha256:" + x.KeySHA256
		b.publicKey(keyRef, "sha256:"+x.KeySHA256, x.Key+" public key", x.Key)
		sigRef := b.algorithm(x.Signature, signature(x.Signature))
		ref := "certificate:sha256:" + x.SHA256
		cert := b.add(ref, func() *Component {
			name := x.Subject
			if name == "" {
				name = x.SPIFFEID // SVIDs often have an empty subject
			}
			if name == "" {
				name = "certificate " + x.SHA256[:12]
			}
			props := ratings(x.Tier, x.Findings)
			if x.SPIFFEID != "" {
				props = append(props, Property{propSPIFFE, x.SPIFFEID})
			}
			return &Component{
				Type: "cryptographic-asset", Name: name, Properties: props,
				Hashes: []Hash{{Alg: "SHA-256", Content: x.SHA256}},
				CryptoProperties: &CryptoProperties{AssetType: "certificate", Certificate: &CertificateProperties{
					SubjectName: x.Subject, IssuerName: x.Issuer,
					NotValidBefore: x.NotBefore, NotValidAfter: x.NotAfter,
					SignatureAlgorithmRef: sigRef, SubjectPublicKeyRef: keyRef, CertificateFormat: "X.509",
				}},
			}
		})
		addOccurrences(cert, c.Locations)
		b.deps[ref][keyRef] = true
		b.deps[ref][sigRef] = true
		b.deps[clusterRef][ref] = true
	}
}

func ratings(t tier.Tier, findings []string) []Property {
	props := []Property{{propTier, string(t)}}
	for _, f := range findings {
		props = append(props, Property{propFinding, f})
	}
	return props
}

func addOccurrences(c *Component, locations []string) {
	if c.Evidence == nil {
		c.Evidence = &Evidence{}
	}
next:
	for _, l := range locations {
		for _, o := range c.Evidence.Occurrences {
			if o.Location == l {
				continue next
			}
		}
		c.Evidence.Occurrences = append(c.Evidence.Occurrences, Occurrence{l})
	}
}

func peerName(p model.Peer) string {
	if p.Namespace != "" {
		return p.Namespace + "/" + p.Workload
	}
	return p.Workload
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// serialNumber returns a random (version 4) UUID URN.
func serialNumber() string {
	var u [16]byte
	rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
}
