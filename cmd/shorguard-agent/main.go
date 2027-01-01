// Command shorguard-agent runs on every node (as a DaemonSet), passively
// observes TCP connection setups, classifies their key exchange and serves
// the results over HTTP or HTTPS.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/shorguard/shorguard/internal/apitls"
	"github.com/shorguard/shorguard/internal/capture"
	"github.com/shorguard/shorguard/internal/k8s"
	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/store"
	"github.com/shorguard/shorguard/internal/version"
)

func main() {
	var (
		listen      = flag.String("listen", ":9477", "address for the HTTP API and /metrics")
		useTLS      = flag.Bool("tls", false, "serve the API over TLS 1.3 with hybrid post-quantum key exchange; without -tls-cert it uses an in-memory self-signed certificate")
		tlsCert     = flag.String("tls-cert", "", "PEM certificate chain for -tls, reloaded when it changes")
		tlsKey      = flag.String("tls-key", "", "PEM private key for -tls-cert")
		noK8s       = flag.Bool("no-k8s", false, "run without Kubernetes (local testing): record every connection with raw IPs")
		nodeName    = flag.String("node-name", os.Getenv("NODE_NAME"), "name of this node (defaults to $NODE_NAME)")
		refresh     = flag.Duration("refresh", 15*time.Second, "how often to refresh pod/service/node lookups")
		logHS       = flag.Bool("log-handshakes", false, "log every recorded handshake as JSON")
		showVersion = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()
	if *showVersion {
		os.Stdout.WriteString(version.Version + "\n")
		return
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	tlsConfig, err := apiTLS(*useTLS, *tlsCert, *tlsKey, *nodeName)
	if err != nil {
		slog.Error("API TLS", "err", err)
		os.Exit(1)
	}
	if err := run(ctx, *listen, tlsConfig, *noK8s, *nodeName, *refresh, *logHS); err != nil {
		slog.Error("agent failed", "err", err)
		os.Exit(1)
	}
}

// apiTLS returns the TLS settings for the API, or nil for plain HTTP.
func apiTLS(enabled bool, cert, key, name string) (*tls.Config, error) {
	switch {
	case (cert == "") != (key == ""):
		return nil, errors.New("-tls-cert and -tls-key must be set together")
	case !enabled && cert != "":
		return nil, errors.New("-tls-cert needs -tls")
	case !enabled:
		return nil, nil
	case cert != "":
		return apitls.FromFiles(cert, key)
	}
	return apitls.SelfSigned(name)
}

func run(ctx context.Context, listen string, tlsConfig *tls.Config, noK8s bool, nodeName string, refresh time.Duration, logHS bool) error {
	if nodeName == "" {
		nodeName, _ = os.Hostname()
	}
	st := store.New(nodeName, version.Version)

	var resolver *k8s.Resolver
	ready := func() bool { return true }
	if !noK8s {
		client, err := k8s.InCluster()
		if err != nil {
			return errors.New("kubernetes config: " + err.Error() + " (use -no-k8s for local testing)")
		}
		resolver = k8s.NewResolver(client, nodeName, refresh)
		go resolver.Run(ctx)
		ready = resolver.Ready
	}

	src, err := capture.Open()
	if err != nil {
		return err
	}
	defer src.Close()

	logger := json.NewEncoder(os.Stdout)
	var logMu sync.Mutex
	record := func(h *model.Handshake) {
		if st.Add(h) && logHS {
			logMu.Lock()
			_ = logger.Encode(h)
			logMu.Unlock()
		}
	}
	tracker := capture.NewTracker(func(h *model.Handshake) {
		if resolver == nil {
			h.Client.Kind, h.Client.Workload = k8s.KindUnresolved, h.Client.IP
			h.Server.Kind, h.Server.Workload = k8s.KindUnresolved, h.Server.IP
			record(h)
			return
		}
		miss := resolver.Resolve(&h.Client)
		miss = resolver.Resolve(&h.Server) || miss
		if !resolver.ShouldRecord(h) {
			return
		}
		if miss {
			// Most likely a pod newer than the resolver's snapshot: wait
			// for a refresh so it is recorded by name.
			resolver.Hold(h, record)
			return
		}
		record(h)
	}, src.InterfaceName)

	srv := &http.Server{Addr: listen, Handler: st.Handler(ready), TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second}
	serve := srv.ListenAndServe
	if tlsConfig != nil {
		serve = func() error { return srv.ListenAndServeTLS("", "") }
	}
	errc := make(chan error, 2)
	go func() {
		if err := serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	go func() { errc <- src.Run(ctx, tracker) }()

	slog.Info("shorguard agent started", "version", version.Version, "node", nodeName, "listen", listen, "tls", tlsConfig != nil, "kubernetes", !noK8s)
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	return err
}
