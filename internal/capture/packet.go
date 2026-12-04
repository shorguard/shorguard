package capture

import (
	"encoding/binary"
	"net/netip"
)

const (
	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86dd
	protoTCP      = 6

	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagACK = 0x10
)

// Segment is a decoded TCP segment.
type Segment struct {
	Src, Dst netip.AddrPort
	Seq      uint32
	Flags    uint8
	Payload  []byte
}

func (s *Segment) syn() bool { return s.Flags&flagSYN != 0 }
func (s *Segment) ack() bool { return s.Flags&flagACK != 0 }
func (s *Segment) fin() bool { return s.Flags&(flagFIN|flagRST) != 0 }

// DecodeTCP decodes a layer-3 packet (no link header) carrying TCP.
// It returns ok=false for anything that is not an unfragmented TCP segment.
func DecodeTCP(etherType uint16, pkt []byte) (seg Segment, ok bool) {
	var src, dst netip.Addr
	var l4 []byte
	switch etherType {
	case etherTypeIPv4:
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			return seg, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl || pkt[9] != protoTCP {
			return seg, false
		}
		// Skip fragments: MF flag or non-zero fragment offset.
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
			return seg, false
		}
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		if total == 0 || total > len(pkt) { // 0 with TSO/BIG TCP super-packets
			total = len(pkt)
		}
		if total < ihl {
			return seg, false
		}
		src = netip.AddrFrom4([4]byte(pkt[12:16]))
		dst = netip.AddrFrom4([4]byte(pkt[16:20]))
		l4 = pkt[ihl:total]
	case etherTypeIPv6:
		if len(pkt) < 40 || pkt[0]>>4 != 6 || pkt[6] != protoTCP {
			// Extension headers are not handled in v0.1.
			return seg, false
		}
		plen := int(binary.BigEndian.Uint16(pkt[4:6]))
		end := 40 + plen
		if plen == 0 || end > len(pkt) {
			end = len(pkt)
		}
		src = netip.AddrFrom16([16]byte(pkt[8:24])).Unmap()
		dst = netip.AddrFrom16([16]byte(pkt[24:40])).Unmap()
		l4 = pkt[40:end]
	default:
		return seg, false
	}
	if len(l4) < 20 {
		return seg, false
	}
	off := int(l4[12]>>4) * 4
	if off < 20 || off > len(l4) {
		return seg, false
	}
	seg.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4[0:2]))
	seg.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:4]))
	seg.Seq = binary.BigEndian.Uint32(l4[4:8])
	seg.Flags = l4[13]
	seg.Payload = l4[off:]
	return seg, true
}
