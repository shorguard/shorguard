// Command sgctl queries shorguard agents and prints the cluster's quantum
// readiness map.
//
// By default it finds agent pods with kubectl and reads them through the
// API server's pod proxy, so it works anywhere kubectl works. For local
// testing, point it at agents directly with -agent-url.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
	"github.com/shorguard/shorguard/internal/version"
)

const usage = `sgctl: shorguard command line

Usage:
  sgctl map         [flags]   cluster map of connections and their quantum readiness tier
  sgctl handshakes  [flags]   recent individual handshakes
  sgctl creds       [flags]   certificates in the cluster and their quantum readiness tier
  sgctl cbom        [flags]   CycloneDX 1.6 CBOM of the connections and certificates
  sgctl version

Common flags:
  -agent-url URL[,URL]   read agents directly instead of via kubectl
  -agent-ca FILE         PEM CA certificates to verify https -agent-url with
  -agent-insecure        don't verify https -agent-url certificates, such as
                         the agents' default self-signed ones
  -agent-namespace NS    namespace of the agent DaemonSet (default "shorguard")
  -context NAME          kubectl context
  -o table|json          output format (default table)

map flags:
  -n NS[,NS]             only show connections whose source or destination is
                         in one of these namespaces
  -all                   also show node-local traffic (kubelet probes and other
                         connections from a node or hostNetwork pod to a
                         workload pod) and UNKNOWN (non-TLS, unrecognised)
                         connections; both are hidden by default
  -min-tier TIER         exit with status 2 if any shown connection is below
                         TIER (PLAINTEXT, CLASSICAL, PQ, CNSA2); hidden rows
                         are not gated unless -all is set; also fails (status
                         1) if an agent could not be read; useful in CI

handshakes flags:
  -limit N               handshakes per agent (default 50)

creds flags (uses your own kubectl access, not the agents; of the common
flags, only -context and -o apply):
  -n NS[,NS]             only scan these namespaces
  -secrets               also read tls.crt and ca.crt from kubernetes.io/tls
                         Secrets; off by default, needs permission to list
                         Secrets; private keys are never printed or parsed
  -min-tier TIER         exit with status 2 if any credential is below TIER
                         (CLASSICAL, PQ, CNSA2)

cbom flags (always prints JSON to stdout; of the common flags, -o does not
apply):
  -n NS[,NS]             only cover these namespaces
  -secrets               as for creds
  -all                   also include node-local traffic, as for map
  -only PART             connections or certificates (default both)
  -name NAME             cluster name to put in the CBOM
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "map":
		err = cmdMap(os.Args[2:])
	case "handshakes", "hs":
		err = cmdHandshakes(os.Args[2:])
	case "creds", "credentials":
		err = cmdCreds(os.Args[2:])
	case "cbom":
		err = cmdCBOM(os.Args[2:])
	case "version":
		fmt.Println(version.Version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(1)
	}
	if err != nil {
		var ex exitError
		if errors.As(err, &ex) {
			os.Exit(int(ex))
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

type source struct {
	agentURLs string
	agentCA   string
	insecure  bool
	namespace string
	kubeCtx   string
	port      int
	output    string
	unreached int // agents the last fetch could not read
}

func (s *source) register(fs *flag.FlagSet) {
	fs.StringVar(&s.agentURLs, "agent-url", "", "comma-separated agent base URLs (skips kubectl)")
	fs.StringVar(&s.agentCA, "agent-ca", "", "PEM CA certificates to verify https -agent-url with")
	fs.BoolVar(&s.insecure, "agent-insecure", false, "don't verify https -agent-url certificates")
	fs.StringVar(&s.namespace, "agent-namespace", "shorguard", "agent namespace")
	fs.StringVar(&s.kubeCtx, "context", "", "kubectl context")
	fs.IntVar(&s.port, "agent-port", 9477, "agent API port")
	fs.StringVar(&s.output, "o", "table", "output format: table or json")
}

// client returns the HTTP client for -agent-url.
func (s *source) client() (*http.Client, error) {
	cfg := &tls.Config{InsecureSkipVerify: s.insecure}
	if s.agentCA != "" {
		pem, err := os.ReadFile(s.agentCA)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", s.agentCA)
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = cfg
	return &http.Client{Timeout: 15 * time.Second, Transport: tr}, nil
}

// fetch GETs path from every agent and calls fn with each body.
func (s *source) fetch(path string, fn func(agent string, body []byte) error) error {
	if s.agentURLs != "" {
		client, err := s.client()
		if err != nil {
			return err
		}
		for _, u := range strings.Split(s.agentURLs, ",") {
			u = strings.TrimRight(strings.TrimSpace(u), "/")
			resp, err := client.Get(u + path)
			if err != nil {
				return err
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("%s%s: %s", u, path, resp.Status)
			}
			if err := fn(u, body); err != nil {
				return err
			}
		}
		return nil
	}

	pods, err := s.agentPods()
	if err != nil {
		return err
	}
	if len(pods) == 0 {
		return fmt.Errorf("no running shorguard agents found in namespace %q (is the chart installed?)", s.namespace)
	}
	var failed []string
	var firstErr error
	for _, p := range pods {
		body, err := s.kubectl("get", "--raw", p.proxyPath(s.namespace, s.port, path))
		if err != nil {
			failed = append(failed, p.name)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := fn(p.name, body); err != nil {
			return err
		}
	}
	s.unreached = len(failed)
	if len(failed) == len(pods) {
		return fmt.Errorf("could not read any of %d agent(s): %w", len(pods), firstErr)
	}
	if len(failed) > 0 {
		fmt.Fprintf(os.Stderr, "warning: could not reach %d agent(s): %s\n", len(failed), strings.Join(failed, ", "))
	}
	return nil
}

type agentPod struct {
	name  string
	https bool
}

// proxyPath is the API server path that proxies to path on the pod. The API
// server connects to the pod itself, over TLS if the path says https. It
// doesn't verify the pod's certificate.
func (p agentPod) proxyPath(namespace string, port int, path string) string {
	scheme := ""
	if p.https {
		scheme = "https:"
	}
	return fmt.Sprintf("/api/v1/namespaces/%s/pods/%s%s:%d/proxy%s", namespace, scheme, p.name, port, path)
}

func (s *source) agentPods() ([]agentPod, error) {
	out, err := s.kubectl("get", "pods", "-n", s.namespace,
		"-l", "app.kubernetes.io/name=shorguard,app.kubernetes.io/component=agent",
		"--field-selector", "status.phase=Running", "-o", "json")
	if err != nil {
		return nil, err
	}
	return parseAgentPods(out, s.port)
}

// parseAgentPods reads a pod list. The chart names the API port "https" when
// the agent serves TLS and "http" when it doesn't, as do agents from before
// v0.2.1, so a cluster halfway through an upgrade works too.
func parseAgentPods(podList []byte, port int) ([]agentPod, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Ports []struct {
						Name          string `json:"name"`
						ContainerPort int    `json:"containerPort"`
					} `json:"ports"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal(podList, &list); err != nil {
		return nil, err
	}
	var pods []agentPod
	for _, it := range list.Items {
		p := agentPod{name: it.Metadata.Name}
		for _, c := range it.Spec.Containers {
			for _, cp := range c.Ports {
				if cp.ContainerPort == port && cp.Name == "https" {
					p.https = true
				}
			}
		}
		pods = append(pods, p)
	}
	return pods, nil
}

func (s *source) kubectl(args ...string) ([]byte, error) {
	if s.kubeCtx != "" {
		args = append([]string{"--context", s.kubeCtx}, args...)
	}
	cmd := exec.Command("kubectl", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("kubectl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// ---- map ----

type edgeKey struct {
	src, dst model.Peer
	port     uint16
}

// edges reads every agent and merges what they saw per workload pair.
func (s *source) edges() (edges []*model.Edge, agents int, err error) {
	merged := map[edgeKey]*model.Edge{}
	err = s.fetch("/v1/connections", func(agent string, body []byte) error {
		var resp model.ConnectionsResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return fmt.Errorf("agent %s: %w", agent, err)
		}
		agents++
		for _, e := range resp.Edges {
			k := edgeKey{e.Source, e.Dest, e.Port}
			if m, ok := merged[k]; ok {
				m.Merge(e)
			} else {
				merged[k] = e
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	edges = make([]*model.Edge, 0, len(merged))
	for _, e := range merged {
		edges = append(edges, e)
	}
	return edges, agents, nil
}

func cmdMap(args []string) error {
	fs := flag.NewFlagSet("map", flag.ExitOnError)
	var src source
	src.register(fs)
	ns := fs.String("n", "", "namespace filter (comma-separated)")
	all := fs.Bool("all", false, "also show node-local (kubelet probe, hostNetwork) and UNKNOWN connections")
	minTierFlag := fs.String("min-tier", "", "fail (exit 2) if any shown connection is below this tier")
	fs.Parse(args)

	var minTier tier.Tier
	if *minTierFlag != "" {
		t, err := parseTier(*minTierFlag)
		if err != nil {
			return err
		}
		minTier = t
	}

	in, agents, err := src.edges()
	if err != nil {
		return err
	}
	v := selectEdges(in, viewOpts{namespace: *ns, all: *all})
	edges := v.edges
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.Worst.Rank() != b.Worst.Rank() {
			return a.Worst.Rank() < b.Worst.Rank()
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if peerName(a.Source) != peerName(b.Source) {
			return peerName(a.Source) < peerName(b.Source)
		}
		if peerName(a.Dest) != peerName(b.Dest) {
			return peerName(a.Dest) < peerName(b.Dest)
		}
		return a.Port < b.Port
	})

	// The gate applies to exactly the rows shown, in every output format.
	// Its message goes to stderr so -o json stays parseable.
	if src.output == "json" {
		if edges == nil {
			edges = []*model.Edge{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(edges); err != nil {
			return err
		}
	} else {
		printMap(os.Stdout, edges, agents, v)
	}
	if minTier != "" {
		if n := belowTier(edges, minTier); n > 0 {
			fmt.Fprintf(os.Stderr, "\n%d connection(s) below %s\n", n, minTier)
			return exitError(2)
		}
		// A gate must not pass on connections it could not see.
		if src.unreached > 0 {
			return fmt.Errorf("-min-tier %s: %d agent(s) could not be read", minTier, src.unreached)
		}
	}
	return nil
}

func peerName(p model.Peer) string {
	if p.Namespace != "" {
		return p.Namespace + "/" + p.Workload
	}
	return p.Workload
}

func topGroup(e *model.Edge) string {
	best, n := "", -1
	for g, c := range e.ByGroup {
		if c > n || (c == n && g < best) {
			best, n = g, c
		}
	}
	if len(e.ByGroup) > 1 {
		best += fmt.Sprintf(" (+%d)", len(e.ByGroup)-1)
	}
	return best
}

func notes(e *model.Edge) string {
	keys := make([]string, 0, len(e.Findings))
	for k := range e.Findings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func printMap(w io.Writer, edges []*model.Edge, agents int, v view) {
	rows := [][]string{{"SOURCE", "DEST", "PORT", "TIER", "GROUP", "COUNT", "NOTES"}}
	totals := map[tier.Tier]int{}
	total := 0
	for _, e := range edges {
		rows = append(rows, []string{
			peerName(e.Source), peerName(e.Dest), fmt.Sprint(e.Port),
			string(e.Worst), topGroup(e), fmt.Sprint(e.Count), notes(e),
		})
		for t, n := range e.ByTier {
			totals[t] += n
			total += n
		}
	}
	printTable(w, rows, 3)

	fmt.Fprintf(w, "\n%d connections from %d agent(s)", total, agents)
	if total > 0 {
		var parts []string
		for _, t := range []tier.Tier{tier.Plaintext, tier.Classical, tier.PQ, tier.CNSA2, tier.Unknown} {
			if t == tier.Unknown && totals[t] == 0 {
				continue
			}
			parts = append(parts, fmt.Sprintf("%s %d%%", colorTier(t, string(t)), pct(totals[t], total)))
		}
		fmt.Fprintf(w, " | %s", strings.Join(parts, " | "))
	}
	fmt.Fprintln(w)
	if v.hiddenNodeLocal > 0 {
		fmt.Fprintf(w, "%d node-local (kubelet probe, hostNetwork) workload pair(s) hidden; use -all to show\n", v.hiddenNodeLocal)
	}
	if v.hiddenUnknown > 0 {
		fmt.Fprintf(w, "%d UNKNOWN (non-TLS, unrecognised) workload pair(s) hidden; use -all to show\n", v.hiddenUnknown)
	}
}

func pct(n, total int) int {
	return int(float64(n)*100/float64(total) + 0.5)
}

// printTable pads columns from plain text, then colors the tier column so
// ANSI codes never break alignment.
func printTable(w io.Writer, rows [][]string, tierCol int) {
	widths := make([]int, len(rows[0]))
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], len(c))
		}
	}
	for ri, r := range rows {
		var b strings.Builder
		for i, c := range r {
			cell := c
			if i < len(r)-1 {
				cell += strings.Repeat(" ", widths[i]-len(c)+2)
			}
			if i == tierCol && ri > 0 {
				cell = colorTier(tier.Tier(c), cell)
			}
			b.WriteString(cell)
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
}

var useColor = func() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}()

func colorTier(t tier.Tier, s string) string {
	if !useColor {
		return s
	}
	code := map[tier.Tier]string{
		tier.Plaintext: "31;1", tier.Classical: "33", tier.PQ: "32", tier.CNSA2: "36;1", tier.Unknown: "90",
	}[t]
	if code == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// ---- handshakes ----

func cmdHandshakes(args []string) error {
	fs := flag.NewFlagSet("handshakes", flag.ExitOnError)
	var src source
	src.register(fs)
	limit := fs.Int("limit", 50, "handshakes per agent")
	fs.Parse(args)

	var all []*model.Handshake
	err := src.fetch(fmt.Sprintf("/v1/handshakes?limit=%d", *limit), func(agent string, body []byte) error {
		var resp model.HandshakesResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return fmt.Errorf("agent %s: %w", agent, err)
		}
		all = append(all, resp.Handshakes...)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Time.After(all[j].Time) })

	if src.output == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(all)
	}
	rows := [][]string{{"TIME", "CLIENT", "SERVER", "PROTO", "TIER", "GROUP", "SNI", "OFFERED"}}
	for _, h := range all {
		proto := h.Protocol
		if h.TLSVersion != "" {
			proto = h.TLSVersion
		}
		rows = append(rows, []string{
			h.Time.Local().Format("15:04:05"),
			endpointName(h.Client), fmt.Sprintf("%s:%d", endpointName(h.Server), h.Server.Port),
			proto, string(h.Tier), h.SelectedGroup, h.SNI, strings.Join(h.OfferedGroups, ","),
		})
	}
	printTable(os.Stdout, rows, 4)
	return nil
}

func endpointName(ep model.Endpoint) string {
	if ep.Kind == "pod" && ep.Namespace != "" {
		return ep.Namespace + "/" + ep.Workload
	}
	if ep.Workload != "" {
		return ep.Workload
	}
	return ep.IP
}
