//go:build linux

package capture

import (
	"context"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

// Source reads layer-3 packets from every interface on the host using an
// AF_PACKET SOCK_DGRAM socket ("cooked" capture: no link headers).
// It needs CAP_NET_RAW and, to see pod traffic, the host network namespace.
type Source struct {
	fd      int
	ifMu    sync.Mutex
	ifNames map[int]string
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Open creates the capture socket.
func Open() (*Source, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("open AF_PACKET socket (needs CAP_NET_RAW): %w", err)
	}
	// A large receive buffer absorbs bursts while we parse.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	tv := syscall.Timeval{Sec: 1}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return &Source{fd: fd, ifNames: map[int]string{}}, nil
}

// Close releases the socket.
func (s *Source) Close() error { return syscall.Close(s.fd) }

// InterfaceName returns the name for an interface index (cached).
func (s *Source) InterfaceName(idx int) string {
	s.ifMu.Lock()
	defer s.ifMu.Unlock()
	if n, ok := s.ifNames[idx]; ok {
		return n
	}
	n := fmt.Sprintf("if%d", idx)
	if ifc, err := net.InterfaceByIndex(idx); err == nil {
		n = ifc.Name
	}
	s.ifNames[idx] = n
	return n
}

// Run reads packets until ctx is cancelled and feeds TCP segments to t.
// Run is single-threaded: the Tracker is not safe for concurrent use.
func (s *Source) Run(ctx context.Context, t *Tracker) error {
	buf := make([]byte, 256<<10) // large enough for GRO/TSO super-packets
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, from, err := syscall.Recvfrom(s.fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				t.Tick(time.Now()) // lets the tracker expire idle flows
				continue
			}
			return fmt.Errorf("recvfrom: %w", err)
		}
		ll, ok := from.(*syscall.SockaddrLinklayer)
		if !ok {
			continue
		}
		seg, ok := DecodeTCP(htons(ll.Protocol), buf[:n])
		if !ok {
			continue
		}
		t.Handle(ll.Ifindex, seg, time.Now())
	}
}
