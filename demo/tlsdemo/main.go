// Command tlsdemo is a tiny HTTP(S) client/server used by the kind demo to
// generate traffic with a chosen key exchange. It is demo-only code: the
// client skips certificate verification and the server uses a throwaway
// self-signed certificate.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
)

var curveNames = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768,
	"X25519":         tls.X25519,
	"P256":           tls.CurveP256,
	"P384":           tls.CurveP384,
	"P521":           tls.CurveP521,
}

func main() {
	mode := flag.String("mode", "server", "server or client")
	listen := flag.String("listen", ":8443", "server listen address")
	target := flag.String("target", "", "client target, e.g. ledger:8443")
	groups := flag.String("groups", "", "comma-separated key exchange groups (default: Go defaults). Known: X25519MLKEM768,X25519,P256,P384,P521")
	plaintext := flag.Bool("plaintext", false, "use plain HTTP instead of TLS")
	maxTLS := flag.String("max-tls", "1.3", "highest TLS version the server accepts: 1.2 or 1.3")
	interval := flag.Duration("interval", 5*time.Second, "client request interval")
	flag.Parse()

	curves, err := parseCurves(*groups)
	if err != nil {
		log.Fatal(err)
	}
	switch *mode {
	case "server":
		maxVersion, ok := map[string]uint16{"1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}[*maxTLS]
		if !ok {
			log.Fatalf("unknown -max-tls %q", *maxTLS)
		}
		server(*listen, curves, maxVersion, *plaintext)
	case "client":
		client(*target, curves, *plaintext, *interval)
	default:
		log.Fatalf("unknown mode %q", *mode)
	}
}

func parseCurves(s string) ([]tls.CurveID, error) {
	if s == "" {
		return nil, nil
	}
	var out []tls.CurveID
	for _, n := range strings.Split(s, ",") {
		c, ok := curveNames[strings.TrimSpace(n)]
		if !ok {
			return nil, fmt.Errorf("unknown group %q", n)
		}
		out = append(out, c)
	}
	return out, nil
}

func server(addr string, curves []tls.CurveID, maxVersion uint16, plaintext bool) {
	host, _ := os.Hostname()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		proto := "plaintext"
		if r.TLS != nil {
			proto = tls.VersionName(r.TLS.Version)
		}
		fmt.Fprintf(w, "hello from %s (%s)\n", host, proto)
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if plaintext {
		log.Printf("serving plain HTTP on %s", addr)
		log.Fatal(srv.ListenAndServe())
	}
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{selfSigned(host)}, CurvePreferences: curves, MaxVersion: maxVersion}
	log.Printf("serving HTTPS on %s groups=%v max=%s", addr, curves, tls.VersionName(maxVersion))
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func client(target string, curves []tls.CurveID, plaintext bool, every time.Duration) {
	if target == "" {
		log.Fatal("-target is required in client mode")
	}
	scheme := "https"
	if plaintext {
		scheme = "http"
	}
	tr := &http.Transport{
		// New connection per request so every request is a fresh handshake.
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // demo only: throwaway self-signed server certs
			CurvePreferences:   curves,
		},
	}
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	url := fmt.Sprintf("%s://%s/", scheme, target)
	for {
		resp, err := c.Get(url)
		if err != nil {
			log.Printf("GET %s: %v", url, err)
		} else {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			log.Printf("GET %s: %s", url, strings.TrimSpace(string(body)))
		}
		time.Sleep(every)
	}
}

func selfSigned(host string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
