// Package cbom writes what shorguard observed as a CycloneDX 1.6
// cryptography bill of materials.
//
// Only the parts of the format that shorguard fills in are modelled. The
// result is validated against the official schema in hack/e2e.sh.
package cbom

import "time"

// BOM is a CycloneDX document.
type BOM struct {
	Schema       string        `json:"$schema"`
	BOMFormat    string        `json:"bomFormat"`
	SpecVersion  string        `json:"specVersion"`
	SerialNumber string        `json:"serialNumber"`
	Version      int           `json:"version"`
	Metadata     Metadata      `json:"metadata"`
	Components   []*Component  `json:"components"`
	Dependencies []Dependency  `json:"dependencies"`
	Compositions []Composition `json:"compositions"`
}

type Metadata struct {
	Timestamp  time.Time   `json:"timestamp"`
	Lifecycles []Lifecycle `json:"lifecycles"`
	Tools      struct {
		Components []*Component `json:"components"`
	} `json:"tools"`
	Component  *Component `json:"component"`
	Properties []Property `json:"properties,omitempty"`
}

type Lifecycle struct {
	Phase string `json:"phase"`
}

type Component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref,omitempty"`
	Group            string            `json:"group,omitempty"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	Hashes           []Hash            `json:"hashes,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

type Occurrence struct {
	Location string `json:"location"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CryptoProperties struct {
	AssetType   string                 `json:"assetType"`
	Algorithm   *AlgorithmProperties   `json:"algorithmProperties,omitempty"`
	Certificate *CertificateProperties `json:"certificateProperties,omitempty"`
	Material    *MaterialProperties    `json:"relatedCryptoMaterialProperties,omitempty"`
	Protocol    *ProtocolProperties    `json:"protocolProperties,omitempty"`
	OID         string                 `json:"oid,omitempty"`
}

type AlgorithmProperties struct {
	Primitive              string   `json:"primitive"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	Curve                  string   `json:"curve,omitempty"`
	CryptoFunctions        []string `json:"cryptoFunctions,omitempty"`
	// ClassicalSecurityLevel is left out when it is not known.
	ClassicalSecurityLevel int `json:"classicalSecurityLevel,omitempty"`
	// NISTQuantumSecurityLevel is 0 for quantum-vulnerable algorithms and nil
	// when it is not known.
	NISTQuantumSecurityLevel *int `json:"nistQuantumSecurityLevel,omitempty"`
}

type CertificateProperties struct {
	SubjectName           string    `json:"subjectName,omitempty"`
	IssuerName            string    `json:"issuerName,omitempty"`
	NotValidBefore        time.Time `json:"notValidBefore"`
	NotValidAfter         time.Time `json:"notValidAfter"`
	SignatureAlgorithmRef string    `json:"signatureAlgorithmRef"`
	SubjectPublicKeyRef   string    `json:"subjectPublicKeyRef"`
	CertificateFormat     string    `json:"certificateFormat"`
}

type MaterialProperties struct {
	Type         string `json:"type"`
	ID           string `json:"id,omitempty"`
	AlgorithmRef string `json:"algorithmRef"`
	Size         int    `json:"size,omitempty"`
}

type ProtocolProperties struct {
	Type           string   `json:"type"`
	Version        string   `json:"version,omitempty"`
	CryptoRefArray []string `json:"cryptoRefArray,omitempty"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type Composition struct {
	Aggregate  string   `json:"aggregate"`
	Assemblies []string `json:"assemblies"`
}
