package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/shorguard/shorguard/internal/cbom"
	"github.com/shorguard/shorguard/internal/model"
)

func cmdCBOM(args []string) error {
	fs := flag.NewFlagSet("cbom", flag.ExitOnError)
	var src source
	src.register(fs)
	ns := fs.String("n", "", "namespaces to cover (comma-separated, default all)")
	secrets := fs.Bool("secrets", false, "also read the certificates in kubernetes.io/tls Secrets")
	all := fs.Bool("all", false, "also include node-local (kubelet probe, hostNetwork) connections")
	only := fs.String("only", "", "connections or certificates (default both)")
	name := fs.String("name", "kubernetes-cluster", "cluster name to put in the CBOM")
	fs.Parse(args)
	switch *only {
	case "", "connections", "certificates":
	default:
		return fmt.Errorf("invalid -only %q: want connections or certificates", *only)
	}

	if src.output != "table" && src.output != "json" {
		return fmt.Errorf("invalid -o %q: cbom always prints JSON to stdout, so redirect it to a file", src.output)
	}

	in := cbom.Input{Cluster: *name, Time: time.Now()}
	// Everything left out is recorded in the document, because whoever reads
	// it later does not see stderr.
	note := func(k, v string) {
		in.Properties = append(in.Properties, cbom.Property{Name: "shorguard:scan:" + k, Value: v})
	}
	if *ns != "" {
		note("namespaces", *ns)
	}

	if *only == "certificates" {
		note("connections", "not scanned")
	} else {
		edges, agents, err := src.edges()
		if err != nil {
			return fmt.Errorf("%w\n(use -only certificates to leave connections out)", err)
		}
		if agents == 0 {
			return fmt.Errorf("no agent could be read (use -only certificates to leave connections out)")
		}
		if src.unreached > 0 {
			note("agents-unreachable", fmt.Sprint(src.unreached))
		}
		var hidden int
		in.Edges, hidden = cbomEdges(edges, *ns, *all)
		if hidden > 0 {
			note("node-local-hidden", fmt.Sprint(hidden))
			fmt.Fprintf(os.Stderr, "%d node-local (kubelet probe, hostNetwork) workload pair(s) left out; use -all to include\n", hidden)
		}
	}

	if *only == "connections" {
		note("certificates", "not scanned")
	} else {
		creds, missed := src.scanCreds(*ns, *secrets)
		if missed.sources > 0 && len(creds) == 0 {
			return fmt.Errorf("no certificates could be read (use -only connections to leave them out)")
		}
		if missed.sources > 0 {
			note("certificate-sources-unreadable", fmt.Sprint(missed.sources))
		}
		if missed.certs > 0 {
			note("certificates-unparsable", fmt.Sprint(missed.certs))
		}
		if !*secrets {
			note("tls-secrets", "not scanned")
			fmt.Fprintln(os.Stderr, "TLS Secrets were not read; use -secrets to include them (needs permission to list Secrets)")
		}
		for _, c := range creds {
			in.Credentials = append(in.Credentials, cbomCredential(c))
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(cbom.Build(in))
}

// cbomEdges applies the namespace and node-local filters of sgctl map. Unlike
// the map it keeps UNKNOWN edges: an inventory should say what it could not
// classify.
func cbomEdges(edges []*model.Edge, ns string, all bool) (kept []*model.Edge, hidden int) {
	for _, e := range selectEdges(edges, viewOpts{namespace: ns, all: true}).edges {
		if !all && isNodeLocal(e) {
			hidden++
			continue
		}
		kept = append(kept, e)
	}
	return kept, hidden
}

func cbomCredential(c *credential) cbom.Credential {
	out := cbom.Credential{Key: c.Key, Tier: c.Tier, Findings: c.Findings, Certificates: c.Certificates}
	for _, n := range c.Namespaces {
		out.Locations = append(out.Locations, c.Kind+" "+n+"/"+c.Name)
	}
	return out
}
