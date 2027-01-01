package apitls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shorguard/shorguard/internal/tier"
	"github.com/shorguard/shorguard/internal/tlsparse"
)

// recorder keeps what the server sent, to read the negotiated group from the
// wire the way the agent does.
type recorder struct {
	net.Conn
	read bytes.Buffer
}

func (r *recorder) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.read.Write(p[:n])
	return n, err
}

// serverTier does a handshake and classifies it with shorguard's own parser.
func serverTier(t *testing.T, srv, cli *tls.Config) (tier.Tier, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = tls.Server(c, srv).Handshake()
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	rec := &recorder{Conn: raw}
	if err := tls.Client(rec, cli).Handshake(); err != nil {
		return "", err
	}
	return wireTier(t, rec.read.Bytes()), nil
}

// wireTier reads the group from the first ServerHello. A HelloRetryRequest
// names the same group that the final ServerHello uses.
func wireTier(t *testing.T, stream []byte) tier.Tier {
	t.Helper()
	typ, body, err := tlsparse.ReadHandshake(stream)
	if err != nil || typ != tlsparse.TypeServerHello {
		t.Fatalf("ReadHandshake = %d, %v", typ, err)
	}
	sh, err := tlsparse.ParseServerHello(body)
	if err != nil {
		t.Fatal(err)
	}
	return tier.Lookup(sh.SelectedGroup).Tier
}

func TestNegotiation(t *testing.T) {
	srv, err := SelfSigned("node-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		client *tls.Config
		want   tier.Tier // empty: the handshake must fail
	}{
		{"default client", &tls.Config{}, tier.PQ},
		{"client that prefers classical", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}, tier.PQ},
		{"client without PQ", &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, tier.Classical},
		{"TLS 1.2 client", &tls.Config{MaxVersion: tls.VersionTLS12}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.client.InsecureSkipVerify = true
			got, err := serverTier(t, srv, c.client)
			if c.want == "" {
				if err == nil {
					t.Fatal("handshake succeeded")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("tier = %s, want %s", got, c.want)
			}
		})
	}
}

func TestSelfSignedRenews(t *testing.T) {
	now := time.Now()
	s := &selfSigned{name: "node-1", now: func() time.Time { return now }}
	first, err := s.get(nil)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(selfSignedValidity - selfSignedRenew - time.Hour)
	if c, _ := s.get(nil); c != first {
		t.Error("replaced too early")
	}
	now = now.Add(2 * time.Hour)
	second, err := s.get(nil)
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatal("not replaced before expiry")
	}
	leaf, err := x509.ParseCertificate(second.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotAfter.After(now.Add(selfSignedRenew)) {
		t.Errorf("new certificate expires %s", leaf.NotAfter)
	}
}

// writePair writes a fresh certificate and key, and returns the certificate.
func writePair(t *testing.T, certFile, keyFile string) []byte {
	t.Helper()
	c, err := (&selfSigned{name: "agent.example", now: time.Now}).get(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for f, b := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: c.Certificate[0]},
		keyFile:  {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return c.Certificate[0]
}

func TestFilesReload(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if _, err := FromFiles(certFile, keyFile); err == nil {
		t.Fatal("missing files accepted")
	}
	first := writePair(t, certFile, keyFile)
	now := time.Now()
	f := &files{certFile: certFile, keyFile: keyFile, now: func() time.Time { return now }}
	serves := func(want []byte, when string) {
		t.Helper()
		c, err := f.get(nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(c.Certificate[0], want) {
			t.Errorf("wrong certificate %s", when)
		}
	}
	serves(first, "at start")
	second := writePair(t, certFile, keyFile)
	serves(first, "right after the change")
	now = now.Add(reloadInterval)
	serves(second, "after the reload interval")
	if err := os.WriteFile(certFile, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(reloadInterval)
	serves(second, "after a broken update")
}
