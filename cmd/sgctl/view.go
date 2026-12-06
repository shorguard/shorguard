package main

import (
	"fmt"
	"strings"

	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
)

// controlPlane names the components that run as host-network static pods.
// Node traffic to them (kubelet to kube-apiserver, for example) is real
// cluster TLS and stays visible.
var controlPlane = map[string]bool{
	"kube-apiserver":          true,
	"etcd":                    true,
	"kube-controller-manager": true,
	"kube-scheduler":          true,
}

// isNodeLocal reports whether e is node-local traffic: a node, or a
// host-network pod (which shares the node's IP), connecting to a workload
// pod. Kubelet liveness, readiness and startup probes are the bulk of it.
// Node to node and node to control-plane connections are not node-local.
func isNodeLocal(e *model.Edge) bool {
	if e.Source.Kind != "node" || e.Dest.Kind != "pod" {
		return false
	}
	return !(e.Dest.Namespace == "kube-system" && controlPlane[e.Dest.Workload])
}

type viewOpts struct {
	namespace string // comma-separated; only edges with source or dest in one of them
	all       bool   // include node-local and UNKNOWN edges
}

type view struct {
	edges           []*model.Edge // what sgctl map shows and -min-tier gates on
	hiddenNodeLocal int
	hiddenUnknown   int
}

// selectEdges applies the map filters. The namespace filter runs first, so
// hidden counts only cover edges the namespace filter kept.
func selectEdges(in []*model.Edge, o viewOpts) view {
	var v view
	nsSet := map[string]bool{}
	for _, ns := range strings.Split(o.namespace, ",") {
		if ns = strings.TrimSpace(ns); ns != "" {
			nsSet[ns] = true
		}
	}
	for _, e := range in {
		if len(nsSet) > 0 && !nsSet[e.Source.Namespace] && !nsSet[e.Dest.Namespace] {
			continue
		}
		if !o.all {
			if isNodeLocal(e) {
				v.hiddenNodeLocal++
				continue
			}
			if e.Worst == tier.Unknown {
				v.hiddenUnknown++
				continue
			}
		}
		v.edges = append(v.edges, e)
	}
	return v
}

// parseTier accepts a gateable tier name in any case.
func parseTier(s string) (tier.Tier, error) {
	t := tier.Tier(strings.ToUpper(strings.TrimSpace(s)))
	switch t {
	case tier.Plaintext, tier.Classical, tier.PQ, tier.CNSA2:
		return t, nil
	}
	return "", fmt.Errorf("invalid -min-tier %q: want PLAINTEXT, CLASSICAL, PQ or CNSA2", s)
}

// belowTier counts edges whose worst tier ranks below want.
func belowTier(edges []*model.Edge, want tier.Tier) int {
	n := 0
	for _, e := range edges {
		if e.Worst.Rank() < want.Rank() {
			n++
		}
	}
	return n
}
