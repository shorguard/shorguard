package k8s

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/shorguard/shorguard/internal/model"
)

const podsJSON = `{"items":[
 {"metadata":{"name":"ledger-7d9f8c6b5-abcde","namespace":"payments","labels":{"pod-template-hash":"7d9f8c6b5"},
   "ownerReferences":[{"kind":"ReplicaSet","name":"ledger-7d9f8c6b5"}]},
  "spec":{"nodeName":"worker-1"},"status":{"phase":"Running","podIPs":[{"ip":"10.244.1.5"}]}},
 {"metadata":{"name":"kube-apiserver-cp","namespace":"kube-system","ownerReferences":[{"kind":"Node","name":"cp"}]},
  "spec":{"nodeName":"cp","hostNetwork":true},"status":{"phase":"Running","podIPs":[{"ip":"172.18.0.2"}]}},
 {"metadata":{"name":"agent-x","namespace":"shorguard","ownerReferences":[{"kind":"DaemonSet","name":"shorguard-agent"}]},
  "spec":{"nodeName":"cp","hostNetwork":true,"containers":[{"ports":[{"containerPort":9477}]}]},"status":{"phase":"Running"}}
]}`

const svcJSON = `{"items":[{"metadata":{"name":"kubernetes","namespace":"default"},"spec":{"clusterIPs":["10.96.0.1"]}}]}`

const nodesJSON = `{"items":[
 {"metadata":{"name":"cp"},"status":{"addresses":[{"type":"InternalIP","address":"172.18.0.2"},{"type":"Hostname","address":"cp"}]}},
 {"metadata":{"name":"worker-1"},"spec":{"podCIDRs":["10.244.1.0/24","fd00:10:244:1::/64"]},"status":{"addresses":[{"type":"InternalIP","address":"172.18.0.3"}]}}
]}`

func snap(t *testing.T) *Snapshot {
	var p PodList
	var s ServiceList
	var n NodeList
	for _, x := range []struct {
		raw string
		v   any
	}{{podsJSON, &p}, {svcJSON, &s}, {nodesJSON, &n}} {
		if err := json.Unmarshal([]byte(x.raw), x.v); err != nil {
			t.Fatal(err)
		}
	}
	return BuildSnapshot(p, s, n)
}

func TestResolve(t *testing.T) {
	s := snap(t)
	cases := []struct {
		ip       string
		port     uint16
		kind     string
		workload string
	}{
		{"10.244.1.5", 8443, KindPod, "ledger"},
		{"172.18.0.2", 6443, KindPod, "kube-apiserver"},
		{"172.18.0.2", 9477, KindPod, "shorguard-agent"},
		{"172.18.0.3", 10250, KindNode, "kubelet"},
		{"172.18.0.3", 22, KindNode, "node/worker-1"},
		{"10.96.0.1", 443, KindService, "svc/kubernetes"},
		{"93.184.216.34", 443, KindExternal, "93.184.216.34"},
		// CNI gateway on worker-1: where kubelet probes come from.
		{"10.244.1.1", 41234, KindNode, "node/worker-1"},
		{"fd00:10:244:1::1", 41234, KindNode, "node/worker-1"},
		// In worker-1's pod CIDR but not in the snapshot: a pod that just
		// started. Still a pod on worker-1, named by its IP.
		{"10.244.1.2", 8080, KindPod, "10.244.1.2"},
		{"10.244.9.9", 8080, KindExternal, "10.244.9.9"},
	}
	for _, c := range cases {
		ep := model.Endpoint{IP: c.ip, Port: c.port}
		resolve(s, &ep)
		if ep.Kind != c.kind || ep.Workload != c.workload {
			t.Errorf("%s:%d => %s/%s, want %s/%s", c.ip, c.port, ep.Kind, ep.Workload, c.kind, c.workload)
		}
	}
}

func TestShouldRecord(t *testing.T) {
	s := snap(t)
	r := &Resolver{nodeName: "worker-1", snap: s}
	mk := func(cip string, cport uint16, sip string, sport uint16) *model.Handshake {
		h := &model.Handshake{Client: model.Endpoint{IP: cip, Port: cport}, Server: model.Endpoint{IP: sip, Port: sport}}
		r.Resolve(&h.Client)
		r.Resolve(&h.Server)
		return h
	}
	if !r.ShouldRecord(mk("10.244.2.8", 5000, "10.244.1.5", 8443)) {
		t.Error("server pod on this node should be recorded")
	}
	if r.ShouldRecord(mk("10.244.1.5", 5000, "10.96.0.1", 443)) {
		t.Error("ClusterIP observation should be dropped")
	}
	if !r.ShouldRecord(mk("10.244.1.5", 5000, "93.184.216.34", 443)) {
		t.Error("egress from a local pod should be recorded")
	}
	if r.ShouldRecord(mk("10.244.1.5", 5000, "172.18.0.2", 6443)) {
		t.Error("apiserver on another node should be recorded there, not here")
	}
}

// A kubelet probe to a pod that started after the last refresh: the miss
// refreshes the snapshot and the pod resolves by name.
func TestResolveRefreshesOnPodCIDRMiss(t *testing.T) {
	old := snap(t)
	old.updated = time.Now().Add(-10 * time.Second)

	fresh := snap(t)
	fresh.pods[mustAddr(t, "10.244.1.7")] = &podInfo{namespace: "ml-serving", name: "llm-server-abc", workload: "llm-server", node: "worker-1"}

	fetches := 0
	r := &Resolver{nodeName: "worker-1", snap: old, fetch: func(context.Context) (*Snapshot, error) {
		fetches++
		return fresh, nil
	}}

	ep := model.Endpoint{IP: "10.244.1.7", Port: 8080}
	r.Resolve(&ep)
	if ep.Kind != KindPod || ep.Namespace != "ml-serving" || ep.Workload != "llm-server" || ep.Node != "worker-1" {
		t.Fatalf("got %+v, want ml-serving/llm-server on worker-1", ep)
	}
	if fetches != 1 {
		t.Fatalf("fetches = %d, want 1", fetches)
	}

	// A second unknown IP right away does not refresh again (rate limit),
	// and still lands as a pod on the CIDR's node.
	ep = model.Endpoint{IP: "10.244.1.8", Port: 8080}
	r.Resolve(&ep)
	if fetches != 1 {
		t.Errorf("fetches = %d after a fresh snapshot, want 1", fetches)
	}
	if ep.Kind != KindPod || ep.Node != "worker-1" || ep.Workload != "10.244.1.8" || ep.Namespace != "" {
		t.Errorf("got %+v, want unnamed pod on worker-1", ep)
	}
	if !r.ShouldRecord(&model.Handshake{Client: model.Endpoint{Kind: KindNode, Node: "worker-1"}, Server: ep}) {
		t.Error("unnamed pod on this node should be recorded here")
	}

	// IPs outside every pod CIDR never trigger a refresh.
	r.snap.updated = time.Now().Add(-time.Minute)
	ep = model.Endpoint{IP: "93.184.216.34", Port: 443}
	r.Resolve(&ep)
	if fetches != 1 {
		t.Errorf("external IP triggered a refresh")
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
