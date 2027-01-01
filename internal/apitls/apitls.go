// Package apitls configures TLS for the agent's own API. All cryptography is
// the Go standard library's; this package only picks settings and supplies
// the certificate.
package apitls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"sync"
	"time"
)

const (
	selfSignedValidity = 90 * 24 * time.Hour
	selfSignedRenew    = 30 * 24 * time.Hour // renew when less than this is left
	reloadInterval     = time.Minute
)

// SelfSigned returns a config whose certificate is generated in memory and
// never stored or shared. Clients cannot verify it, so it protects against
// recording traffic, not against an active man in the middle. It is replaced
// before it expires.
func SelfSigned(name string) (*tls.Config, error) {
	s := &selfSigned{name: name, now: time.Now}
	if _, err := s.get(nil); err != nil {
		return nil, err
	}
	return config(s.get), nil
}

// FromFiles returns a config that serves the PEM certificate chain and key in
// the given files, and picks up changes to them (such as a cert-manager
// renewal) within a minute. If a changed pair does not load, the previous
// one stays in use.
func FromFiles(certFile, keyFile string) (*tls.Config, error) {
	f := &files{certFile: certFile, keyFile: keyFile, now: time.Now}
	if err := f.load(); err != nil {
		return nil, err
	}
	f.checked = f.now()
	return config(f.get), nil
}

func config(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		// Post-quantum key exchange only exists in TLS 1.3.
		MinVersion: tls.VersionTLS13,
		// Go picks the hybrid group whenever the client supports it, even if
		// that takes a HelloRetryRequest. The classical groups are for API
		// servers, kubelets and scrapers that don't support it yet; those
		// connections show up as CLASSICAL in shorguard's own map.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP384, tls.CurveP256},
		GetCertificate:   get,
	}
}

type selfSigned struct {
	name string
	now  func() time.Time

	mu       sync.Mutex
	cert     *tls.Certificate
	notAfter time.Time
}

func (s *selfSigned) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.cert != nil && s.notAfter.Sub(now) > selfSignedRenew {
		return s.cert, nil
	}
	// P-384 rather than P-256, which shorguard itself flags as weak_curve.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "shorguard-agent"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(selfSignedValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{s.name},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	s.cert = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	s.notAfter = tmpl.NotAfter
	return s.cert, nil
}

type files struct {
	certFile, keyFile string
	now               func() time.Time

	mu              sync.Mutex
	cert            *tls.Certificate
	certPEM, keyPEM []byte
	checked         time.Time
	lastErr         string
}

func (f *files) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now := f.now(); now.Sub(f.checked) >= reloadInterval {
		f.checked = now
		if err := f.load(); err == nil {
			f.lastErr = ""
		} else if err.Error() != f.lastErr {
			f.lastErr = err.Error()
			slog.Error("reloading the API certificate failed, still serving the previous one", "err", err)
		}
	}
	return f.cert, nil
}

func (f *files) load() error {
	certPEM, err := os.ReadFile(f.certFile)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(f.keyFile)
	if err != nil {
		return err
	}
	if f.cert != nil && bytes.Equal(certPEM, f.certPEM) && bytes.Equal(keyPEM, f.keyPEM) {
		return nil
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("%s: %w", f.certFile, err)
	}
	f.cert, f.certPEM, f.keyPEM = &c, certPEM, keyPEM
	return nil
}
