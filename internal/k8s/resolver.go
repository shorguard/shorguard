package k8s

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/shorguard/shorguard/internal/model"
)

// Endpoint kinds.
const (
	KindPod        = "pod"
	KindNode       = "node"
	KindService    = "service"
	KindExternal   = "external"
	KindUnresolved = "unresolved"
)

// wellKnownPorts names control-plane components that usually run as
// host-network static pods without declared container ports.
var wellKnownPorts = map[uint16]string{
	6443:  "kube-apiserver",
	2379:  "etcd",
	2380:  "etcd",
	10250: "kubelet",
	10257: "kube-controller-manager",
	10259: "kube-scheduler",
}

// missRefreshGap is how old the snapshot must be before a lookup miss inside
// a pod CIDR triggers an immediate refresh. It bounds the extra API load
// when an IP stays unknown (a pod that is not Running yet, for example).
const missRefreshGap = 3 * time.Second

// missRefreshTimeout bounds how long a miss refresh may hold up capture.
const missRefreshTimeout = 3 * time.Second

type podInfo struct {
	namespace, name, workload, node string
	ports                           map[uint16]bool
}

// Snapshot is an indexed view of the cluster used for IP lookups.
type Snapshot struct {
	pods        map[netip.Addr]*podInfo
	hostNetPods map[string][]*podInfo // node name -> host-network pods
	services    map[netip.Addr][2]string
	nodes       map[netip.Addr]string
	podCIDRs    []nodeCIDR
	updated     time.Time
}

type nodeCIDR struct {
	prefix netip.Prefix
	node   string
}

// Resolver maps IPs to Kubernetes identities using periodic list calls.
// (v0.1 polls; informers/watches are a planned improvement.)
type Resolver struct {
	nodeName string
	interval time.Duration
	fetch    func(context.Context) (*Snapshot, error)

	mu        sync.RWMutex
	snap      *Snapshot
	refreshMu sync.Mutex // one miss refresh at a time
}

// NewResolver creates a Resolver for the agent running on nodeName.
func NewResolver(c *Client, nodeName string, interval time.Duration) *Resolver {
	r := &Resolver{nodeName: nodeName, interval: interval, snap: &Snapshot{}}
	r.fetch = func(ctx context.Context) (*Snapshot, error) { return fetchSnapshot(ctx, c) }
	return r
}

// Run refreshes the snapshot until ctx is done.
func (r *Resolver) Run(ctx context.Context) {
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		if err := r.Refresh(ctx); err != nil {
			slog.Warn("resolver refresh failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Refresh reloads pods, services and nodes.
func (r *Resolver) Refresh(ctx context.Context) error {
	s, err := r.fetch(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	if s.updated.After(r.snap.updated) {
		r.snap = s
	}
	r.mu.Unlock()
	return nil
}

func fetchSnapshot(ctx context.Context, c *Client) (*Snapshot, error) {
	var pods PodList
	var svcs ServiceList
	var nodes NodeList
	if err := c.Get(ctx, "/api/v1/pods?fieldSelector=status.phase%3DRunning", &pods); err != nil {
		return nil, err
	}
	if err := c.Get(ctx, "/api/v1/services", &svcs); err != nil {
		return nil, err
	}
	if err := c.Get(ctx, "/api/v1/nodes", &nodes); err != nil {
		return nil, err
	}
	return BuildSnapshot(pods, svcs, nodes), nil
}

func (r *Resolver) snapshot() *Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snap
}

// Ready reports whether at least one refresh has succeeded.
func (r *Resolver) Ready() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return !r.snap.updated.IsZero()
}

// BuildSnapshot indexes API objects for lookup.
func BuildSnapshot(pods PodList, svcs ServiceList, nodes NodeList) *Snapshot {
	s := &Snapshot{
		pods:        map[netip.Addr]*podInfo{},
		hostNetPods: map[string][]*podInfo{},
		services:    map[netip.Addr][2]string{},
		nodes:       map[netip.Addr]string{},
		updated:     time.Now(),
	}
	for i := range pods.Items {
		p := &pods.Items[i]
		pi := &podInfo{
			namespace: p.Metadata.Namespace,
			name:      p.Metadata.Name,
			workload:  WorkloadName(p),
			node:      p.Spec.NodeName,
			ports:     map[uint16]bool{},
		}
		for _, c := range p.Spec.Containers {
			for _, port := range c.Ports {
				pi.ports[uint16(port.ContainerPort)] = true
			}
		}
		if p.Spec.HostNetwork {
			s.hostNetPods[pi.node] = append(s.hostNetPods[pi.node], pi)
			continue
		}
		for _, ip := range p.Status.PodIPs {
			if a, err := netip.ParseAddr(ip.IP); err == nil {
				s.pods[a.Unmap()] = pi
			}
		}
	}
	for _, svc := range svcs.Items {
		for _, ip := range svc.Spec.ClusterIPs {
			if a, err := netip.ParseAddr(ip); err == nil {
				s.services[a.Unmap()] = [2]string{svc.Metadata.Namespace, svc.Metadata.Name}
			}
		}
	}
	for _, n := range nodes.Items {
		for _, addr := range n.Status.Addresses {
			if addr.Type != "InternalIP" && addr.Type != "ExternalIP" {
				continue
			}
			if a, err := netip.ParseAddr(addr.Address); err == nil {
				s.nodes[a.Unmap()] = n.Metadata.Name
			}
		}
		// Bridge and ptp CNIs (kindnet, flannel, the reference plugins)
		// give the host side the first address of the node's pod CIDR, and
		// host-local IPAM never hands it to a pod. Traffic the node itself
		// sends to local pods, such as kubelet probes, comes from there.
		for _, cidr := range n.Spec.PodCIDRs {
			if p, err := netip.ParsePrefix(cidr); err == nil {
				s.podCIDRs = append(s.podCIDRs, nodeCIDR{p.Masked(), n.Metadata.Name})
			}
			if gw, ok := podCIDRGateway(cidr); ok {
				if _, taken := s.nodes[gw]; !taken {
					s.nodes[gw] = n.Metadata.Name
				}
			}
		}
	}
	return s
}

// podCIDRGateway returns the first host address of cidr.
func podCIDRGateway(cidr string) (netip.Addr, bool) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Addr{}, false
	}
	gw := p.Masked().Addr().Next()
	if !gw.IsValid() || !p.Contains(gw) {
		return netip.Addr{}, false
	}
	return gw.Unmap(), true
}

// WorkloadName returns the owning controller's name where it can be inferred
// without extra API calls (Deployment via ReplicaSet + pod-template-hash).
func WorkloadName(p *Pod) string {
	for _, o := range p.Metadata.OwnerReferences {
		switch o.Kind {
		case "ReplicaSet":
			if h := p.Metadata.Labels["pod-template-hash"]; h != "" {
				return strings.TrimSuffix(o.Name, "-"+h)
			}
			return o.Name
		case "Node": // static/mirror pod: kube-apiserver-<node>
			return strings.TrimSuffix(p.Metadata.Name, "-"+p.Spec.NodeName)
		default:
			return o.Name
		}
	}
	return p.Metadata.Name
}

// Resolve fills in the Kubernetes identity of ep in place.
//
// The snapshot can be up to one refresh interval old, and kubelet starts
// probing a new pod within seconds, so an IP inside a node's pod CIDR that
// the snapshot does not know is most likely a pod that just started. Rather
// than record it under a bare IP for good, Resolve refreshes the snapshot
// once (rate limited) and looks again.
func (r *Resolver) Resolve(ep *model.Endpoint) {
	s := r.snapshot()
	if !resolve(s, ep) {
		return
	}
	if r.refreshAfterMiss(s) {
		resolve(r.snapshot(), ep)
	}
}

// refreshAfterMiss refreshes the snapshot after a lookup in stale missed,
// unless it is too fresh to be worth it. It reports whether a newer
// snapshot is now in place.
func (r *Resolver) refreshAfterMiss(stale *Snapshot) bool {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	if r.snapshot() != stale {
		return true // another lookup refreshed while this one waited
	}
	if r.fetch == nil || time.Since(stale.updated) < missRefreshGap {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), missRefreshTimeout)
	defer cancel()
	if err := r.Refresh(ctx); err != nil {
		slog.Warn("resolver refresh after miss failed", "err", err)
		return false
	}
	return r.snapshot() != stale
}

// resolve fills in ep from s. It reports a miss: an IP inside a node's pod
// CIDR that s has no pod for, which a fresher snapshot may know. On a miss
// ep is still filled in, as a pod on that node named by its IP, so that the
// node-local view and record ownership treat it like the pod it is.
func resolve(s *Snapshot, ep *model.Endpoint) (miss bool) {
	ep.Namespace, ep.Pod, ep.Node = "", "", ""
	a, err := netip.ParseAddr(ep.IP)
	if err != nil {
		ep.Kind, ep.Workload = KindUnresolved, ep.IP
		return false
	}
	a = a.Unmap()
	if p, ok := s.pods[a]; ok {
		setPod(ep, p)
		return false
	}
	if node, ok := s.nodes[a]; ok {
		// Host-network pod on that node listening on this port?
		for _, p := range s.hostNetPods[node] {
			if p.ports[ep.Port] {
				setPod(ep, p)
				return false
			}
		}
		if comp, ok := wellKnownPorts[ep.Port]; ok {
			for _, p := range s.hostNetPods[node] {
				if p.workload == comp {
					setPod(ep, p)
					return false
				}
			}
			ep.Kind, ep.Node, ep.Workload = KindNode, node, comp
			return false
		}
		ep.Kind, ep.Node, ep.Workload = KindNode, node, "node/"+node
		return false
	}
	for _, c := range s.podCIDRs {
		if c.prefix.Contains(a) {
			ep.Kind, ep.Node, ep.Workload = KindPod, c.node, ep.IP
			return true
		}
	}
	if svc, ok := s.services[a]; ok {
		ep.Kind, ep.Namespace, ep.Workload = KindService, svc[0], "svc/"+svc[1]
		return false
	}
	if s.updated.IsZero() {
		ep.Kind, ep.Workload = KindUnresolved, ep.IP
		return false
	}
	ep.Kind, ep.Workload = KindExternal, ep.IP
	return false
}

func setPod(ep *model.Endpoint, p *podInfo) {
	ep.Kind = KindPod
	ep.Namespace = p.namespace
	ep.Pod = p.name
	ep.Workload = p.workload
	ep.Node = p.node
}

// ShouldRecord decides which agent records a handshake so that every
// connection is counted exactly once cluster-wide:
//   - the agent on the server's node records it (server-side capture sees the
//     post-DNAT pod IP, so Services resolve to real backends);
//   - for traffic leaving the cluster, the client's node records it.
//
// Observations whose server is a Service ClusterIP are dropped: the backend's
// node sees the same handshake with the real pod IP.
func (r *Resolver) ShouldRecord(h *model.Handshake) bool {
	local := func(ep model.Endpoint) bool {
		return (ep.Kind == KindPod || ep.Kind == KindNode) && ep.Node == r.nodeName
	}
	switch {
	case local(h.Server):
		return true
	case h.Server.Kind == KindExternal && local(h.Client):
		return true
	}
	return false
}
