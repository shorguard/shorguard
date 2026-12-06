package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/shorguard/shorguard/internal/model"
	"github.com/shorguard/shorguard/internal/tier"
)

func pod(ns, w string) model.Peer { return model.Peer{Kind: "pod", Namespace: ns, Workload: w} }
func node(n string) model.Peer    { return model.Peer{Kind: "node", Workload: "node/" + n} }

func edge(src, dst model.Peer, port uint16, t tier.Tier) *model.Edge {
	return &model.Edge{Source: src, Dest: dst, Port: port, Count: 1, Worst: t, Last: t,
		ByTier: map[tier.Tier]int{t: 1}, ByGroup: map[string]int{"x": 1}}
}

// fixture: one real edge per tier, kubelet probes, control-plane traffic and
// an UNKNOWN edge.
func fixture() []*model.Edge {
	return []*model.Edge{
		edge(pod("payments", "checkout"), pod("payments", "ledger"), 8443, tier.PQ),
		edge(pod("ml-training", "trainer"), pod("ml-training", "model-registry"), 8443, tier.CNSA2),
		// kubelet HTTP probe: plaintext, would fail -min-tier PQ if shown
		edge(node("worker-1"), pod("ml-serving", "llm-server"), 8080, tier.Plaintext),
		// kubelet HTTPS probe on a pod in kube-system (coredns is a workload)
		edge(node("worker-2"), pod("kube-system", "coredns"), 8181, tier.Plaintext),
		// node to control plane and node to node: real TLS, keep
		edge(node("worker-1"), pod("kube-system", "kube-apiserver"), 6443, tier.PQ),
		edge(pod("kube-system", "kube-apiserver"), model.Peer{Kind: "node", Workload: "kubelet"}, 10250, tier.PQ),
		edge(pod("payments", "checkout"), pod("payments", "cache"), 6379, tier.Unknown),
	}
}

func TestIsNodeLocal(t *testing.T) {
	want := []bool{false, false, true, true, false, false, false}
	for i, e := range fixture() {
		if got := isNodeLocal(e); got != want[i] {
			t.Errorf("%s -> %s: isNodeLocal = %v, want %v", peerName(e.Source), peerName(e.Dest), got, want[i])
		}
	}
}

// A probe to a pod the agent could only place by pod CIDR (named by its IP,
// no namespace) is still node-local.
func TestIsNodeLocalUnnamedPod(t *testing.T) {
	e := edge(node("worker-1"), model.Peer{Kind: "pod", Workload: "10.244.2.4"}, 8080, tier.Plaintext)
	if !isNodeLocal(e) {
		t.Error("node -> unnamed pod should be node-local")
	}
}

func TestSelectEdges(t *testing.T) {
	cases := []struct {
		name                    string
		opts                    viewOpts
		shown, nodeLocal, unkwn int
		belowPQ                 int
	}{
		{"default", viewOpts{}, 4, 2, 1, 0},
		{"all", viewOpts{all: true}, 7, 0, 0, 3},
		{"namespace", viewOpts{namespace: "ml-serving"}, 0, 1, 0, 0},
		{"namespace all", viewOpts{namespace: "ml-serving", all: true}, 1, 0, 0, 1},
		{"kube-system", viewOpts{namespace: "kube-system"}, 2, 1, 0, 0},
		{"namespace list", viewOpts{namespace: "ml-serving, kube-system"}, 2, 2, 0, 0},
		{"namespace list all", viewOpts{namespace: "ml-serving,kube-system", all: true}, 4, 0, 0, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := selectEdges(fixture(), c.opts)
			if len(v.edges) != c.shown || v.hiddenNodeLocal != c.nodeLocal || v.hiddenUnknown != c.unkwn {
				t.Errorf("shown=%d nodeLocal=%d unknown=%d, want %d %d %d",
					len(v.edges), v.hiddenNodeLocal, v.hiddenUnknown, c.shown, c.nodeLocal, c.unkwn)
			}
			if n := belowTier(v.edges, tier.PQ); n != c.belowPQ {
				t.Errorf("belowTier(PQ) = %d, want %d", n, c.belowPQ)
			}
		})
	}
}

func TestParseTier(t *testing.T) {
	for _, s := range []string{"pq", "PQ", " cnsa2 ", "Classical", "PLAINTEXT"} {
		if _, err := parseTier(s); err != nil {
			t.Errorf("parseTier(%q): %v", s, err)
		}
	}
	for _, s := range []string{"", "UNKNOWN", "PQC", "high"} {
		if _, err := parseTier(s); err == nil {
			t.Errorf("parseTier(%q) accepted", s)
		}
	}
}

// TestMapMinTier runs the map command against a fake agent and checks that
// -min-tier gates exactly the shown rows, in table and JSON output alike.
func TestMapMinTier(t *testing.T) {
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(model.ConnectionsResponse{Node: "worker-1", Edges: fixture()})
	}))
	defer agent.Close()

	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()

	cases := []struct {
		args     []string
		wantExit int
	}{
		{[]string{"-min-tier", "PQ"}, 0},
		{[]string{"-min-tier", "PQ", "-o", "json"}, 0},
		{[]string{"-min-tier", "PQ", "-all"}, 2},
		{[]string{"-min-tier", "PQ", "-all", "-o", "json"}, 2},
		{[]string{"-min-tier", "CNSA2"}, 2},
		{[]string{"-min-tier", "CNSA2", "-o", "json"}, 2},
		{[]string{"-min-tier", "PQ", "-n", "ml-serving", "-all"}, 2},
		{[]string{"-min-tier", "PQ", "-n", "ml-serving"}, 0},
	}
	for _, c := range cases {
		args := append([]string{"-agent-url", agent.URL}, c.args...)
		err := cmdMap(args)
		got := 0
		var ex exitError
		switch {
		case errors.As(err, &ex):
			got = int(ex)
		case err != nil:
			t.Errorf("%v: %v", c.args, err)
			continue
		}
		if got != c.wantExit {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.wantExit)
		}
	}

	if err := cmdMap([]string{"-agent-url", agent.URL, "-min-tier", "bogus"}); err == nil || errors.As(err, new(exitError)) {
		t.Errorf("invalid -min-tier: err = %v, want a usage error", err)
	}
}
