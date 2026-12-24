package frame

import (
	"encoding/binary"
	"net/netip"
)

func ethernet(dst, src MAC, kind uint16, payload []byte) []byte {
	b := append(append(append([]byte{}, dst[:]...), src[:]...), byte(kind>>8), byte(kind))
	b = append(b, payload...)
	for len(b) < 60 { // the shortest frame Ethernet allows, without its checksum
		b = append(b, 0)
	}
	return b
}

// ARPProbe asks who has target. The sender address stays 0.0.0.0 (RFC 5227),
// so it needs no address on the laptop and changes nobody's ARP cache.
func ARPProbe(src MAC, target netip.Addr) []byte {
	b := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	b = append(b, src[:]...)
	b = append(b, 0, 0, 0, 0)
	b = append(b, 0, 0, 0, 0, 0, 0)
	return ethernet(Broadcast, src, TypeARP, append(b, target.AsSlice()...))
}

// Discover asks for DHCP servers. It is never followed by a request, so no
// server hands out an address because of it.
func Discover(src MAC, xid uint32) []byte {
	m := make([]byte, 240, 300)
	m[0], m[1], m[2] = 1, 1, 6
	binary.BigEndian.PutUint32(m[4:], xid)
	m[9] = 10    // seconds without an address: some servers let others go first
	m[10] = 0x80 // answer by broadcast
	copy(m[28:], src[:])
	copy(m[236:], dhcpMagic[:])
	m = append(m, 53, 1, DHCPDiscover)
	m = append(m, 55, 4, 1, 3, 6, 54) // ask for mask, router, DNS, server
	m = append(m, 255)
	m = append(m, make([]byte, 300-len(m))...) // BOOTP's minimum length

	udp := make([]byte, 8, 8+len(m))
	binary.BigEndian.PutUint16(udp[0:], DHCPClientPort)
	binary.BigEndian.PutUint16(udp[2:], DHCPServerPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(m)))
	udp = append(udp, m...) // a zero checksum means none, for IPv4

	ip := make([]byte, 20, 20+len(udp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
	ip[8], ip[9] = 64, ProtoUDP
	copy(ip[16:], []byte{255, 255, 255, 255})
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	return ethernet(Broadcast, src, TypeIPv4, append(ip, udp...))
}

// Hold tells iPXE on dst that its link isn't ready yet, or that it is. While it
// isn't, iPXE asks for an address every second for minutes, instead of giving
// up after 15 seconds. The frames are the first question and the last answer
// of a login on a switch port (802.1X), which iPXE takes in that way.
func Hold(dst, src MAC, ready bool) []byte {
	eap := []byte{1, 1, 0, 5, 1} // request 1, identity
	if ready {
		eap = []byte{3, 1, 0, 4} // success
	}
	return ethernet(dst, src, TypeEAP, append([]byte{2, 0, 0, byte(len(eap))}, eap...))
}

// Announce is an LLDP frame with nothing in it but src and a class for simple
// endpoints (LLDP-MED). Many switches answer a new neighbour of that kind with
// their own announcement at once, instead of within 30 seconds. They forget it
// after 5.
func Announce(src MAC) []byte {
	b := append([]byte{1 << 1, 7, 4}, src[:]...)
	b = append(append(b, 2<<1, 7, 3), src[:]...)
	b = append(b, 3<<1, 2, 0, 5)
	b = append(b, 127<<1, 7, 0x00, 0x12, 0xbb, 1, 0, 1, 1)
	b = append(b, 0, 0)
	return ethernet(MAC{0x01, 0x80, 0xc2, 0, 0, 0x0e}, src, TypeLLDP, b)
}

// LinkLocal returns the IPv6 link-local address made from a MAC (EUI-64).
func LinkLocal(m MAC) netip.Addr {
	return netip.AddrFrom16([16]byte{0xfe, 0x80, 8: m[0] ^ 2, 9: m[1], 10: m[2], 11: 0xff, 12: 0xfe, 13: m[3], 14: m[4], 15: m[5]})
}

// PingAllNodes pings every IPv6 machine on the cable. Even a machine that
// won't answer the ping gives itself away by asking where to send its answer.
func PingAllNodes(src MAC) []byte {
	echo := []byte{128, 0, 0, 0, 0xcc, 0xcc, 0, 1} // echo request, ID, sequence number
	return multicastICMPv6(src, LinkLocal(src), 1, echo)
}

// RouterSolicit asks the IPv6 routers on the cable to announce themselves. They
// answer to everyone, as it has no source address.
func RouterSolicit(src MAC) []byte {
	return multicastICMPv6(src, netip.IPv6Unspecified(), 2, []byte{133, 0, 0, 0, 0, 0, 0, 0})
}

// multicastICMPv6 builds a message to ff02::group on this cable.
func multicastICMPv6(src MAC, source netip.Addr, group byte, icmp []byte) []byte {
	from := source.As16()
	to := [16]byte{0xff, 0x02, 15: group}
	pseudo := append(append([]byte{}, from[:]...), to[:]...)
	pseudo = append(pseudo, 0, 0, 0, byte(len(icmp)), 0, 0, 0, ProtoICMPv6)
	binary.BigEndian.PutUint16(icmp[2:], checksum(append(pseudo, icmp...)))

	ip := []byte{0x60, 0, 0, 0, 0, byte(len(icmp)), ProtoICMPv6, 255}
	ip = append(append(append(ip, from[:]...), to[:]...), icmp...)
	return ethernet(MAC{0x33, 0x33, 0, 0, 0, group}, src, TypeIPv6, ip)
}

// checksum is the internet checksum (RFC 1071).
func checksum(b []byte) uint16 {
	var sum uint32
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
