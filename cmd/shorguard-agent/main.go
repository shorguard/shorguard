// Command shorguard-agent runs on every node (as a DaemonSet), passively
// observes TCP connection setups, classifies their key exchange and serves
// the results over HTTP.
package main

import (
	"context"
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

	"github.com/shorguard/shorguard/internal/capture"
	"github.com/shorguard/shorguard/internal/k8s"
	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/store"
	"github.com/shorguard/shorguard/internal/version"
)

func main() {
	var (
		listen      = flag.String("listen", ":9477", "address for the HTTP API and /metrics")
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

	if err := run(ctx, *listen, *noK8s, *nodeName, *refresh, *logHS); err != nil {
		slog.Error("agent failed", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, listen string, noK8s bool, nodeName string, refresh time.Duration, logHS bool) error {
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

	srv := &http.Server{Addr: listen, Handler: st.Handler(ready), ReadHeaderTimeout: 5 * time.Second}
	errc := make(chan error, 2)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	go func() { errc <- src.Run(ctx, tracker) }()

	slog.Info("shorguard agent started", "version", version.Version, "node", nodeName, "listen", listen, "kubernetes", !noK8s)
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	return err
}
