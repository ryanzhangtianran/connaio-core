package ruijie

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
)

// Routing is what the gateway advertised for this session during control TLV
// negotiation (TLV 0x89 routes and TLV 0x82 DNS).
type Routing struct {
	IP      []Range  `json:"ip"`
	Domains []string `json:"domains"`
	DNS     []string `json:"dns"`
}

// Range is a single IPv4 range with port and protocol bounds pushed by the gateway.
type Range struct {
	From     netip.Addr `json:"from"`
	To       netip.Addr `json:"to"`
	PortMin  uint16     `json:"portMin"`
	PortMax  uint16     `json:"portMax"`
	Protocol string     `json:"protocol"` // all, tcp, udp
}

// Key names a range as "from-to", or the single address when From == To.
func (rg Range) Key() string {
	if rg.From == rg.To {
		return rg.From.String()
	}
	return rg.From.String() + "-" + rg.To.String()
}

// Without returns a copy of r without the ranges (by Key) and domains in skip.
func (r Routing) Without(skip []string) Routing {
	r.IP = slices.DeleteFunc(slices.Clone(r.IP), func(rg Range) bool { return slices.Contains(skip, rg.Key()) })
	r.Domains = slices.DeleteFunc(slices.Clone(r.Domains), func(d string) bool { return slices.Contains(skip, d) })
	return r
}

// MatchHost reports whether host matches one of the advertised domains.
func (r *Routing) MatchHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range r.Domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// MatchIP reports whether ip:port over network ("tcp" or "udp") is covered by any gateway route.
func (r *Routing) MatchIP(ip netip.Addr, port uint16, network string) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, rg := range r.IP {
		if rg.Protocol != "all" && rg.Protocol != network {
			continue
		}
		if ip.Compare(rg.From) >= 0 && ip.Compare(rg.To) <= 0 && port >= rg.PortMin && port <= rg.PortMax {
			return true
		}
	}
	return false
}

// parseRouteTLV decodes a 13-byte TLV 0x89 route record:
// [ipv4:4B][netmask:4B][portMin:BE16][portMax:BE16][proto:1B]
func parseRouteTLV(val []byte) (Range, bool) {
	if len(val) != 13 {
		return Range{}, false
	}
	ip := binary.BigEndian.Uint32(val[0:4])
	mask := binary.BigEndian.Uint32(val[4:8])
	portMin := binary.BigEndian.Uint16(val[8:10])
	portMax := binary.BigEndian.Uint16(val[10:12])
	if portMax == 0 {
		portMin, portMax = 0, 65535
	}

	fromU32 := ip & mask
	toU32 := fromU32 | ^mask
	var fromBytes, toBytes [4]byte
	binary.BigEndian.PutUint32(fromBytes[:], fromU32)
	binary.BigEndian.PutUint32(toBytes[:], toU32)

	proto := "all"
	switch val[12] {
	case 0x01:
		proto = "tcp"
	case 0x02:
		proto = "udp"
	}

	return Range{
		From:     netip.AddrFrom4(fromBytes),
		To:       netip.AddrFrom4(toBytes),
		PortMin:  portMin,
		PortMax:  portMax,
		Protocol: proto,
	}, true
}
