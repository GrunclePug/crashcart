// Package frame parses and builds the Ethernet frames crashcart reads from and
// writes to the cable. Everything it parses is untrusted: a parser returns
// false for anything malformed and never reads past its input.
package frame

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MAC is an Ethernet address.
type MAC [6]byte

func (m MAC) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// Broadcast is the address every machine on the cable listens to.
var Broadcast = MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// EtherTypes crashcart looks at.
const (
	TypeIPv4 = 0x0800
	TypeARP  = 0x0806
	TypeVLAN = 0x8100
	TypeQinQ = 0x88a8
	TypeIPv6 = 0x86dd
	TypeLLDP = 0x88cc
	TypeEAP  = 0x888e
)

// Frame is one Ethernet frame. Type is 0 for an 802.3 frame, whose payload
// starts with an LLC header. VLAN is the tag's ID, or 0 without a tag.
type Frame struct {
	Dst, Src MAC
	Type     uint16
	VLAN     int
	Payload  []byte
}

// Parse splits an Ethernet frame. VLAN tags still in the frame are removed.
func Parse(b []byte) (Frame, bool) {
	if len(b) < 14 {
		return Frame{}, false
	}
	f := Frame{Dst: MAC(b[0:6]), Src: MAC(b[6:12])}
	f.Type = binary.BigEndian.Uint16(b[12:14])
	b = b[14:]
	for f.Type == TypeVLAN || f.Type == TypeQinQ {
		if len(b) < 4 {
			return Frame{}, false
		}
		if f.VLAN == 0 {
			f.VLAN = int(binary.BigEndian.Uint16(b[0:2]) & 0x0fff)
		}
		f.Type = binary.BigEndian.Uint16(b[2:4])
		b = b[4:]
	}
	if f.Type < 0x0600 { // a length, not a type
		if int(f.Type) > len(b) {
			return Frame{}, false
		}
		b = b[:f.Type]
		f.Type = 0
	}
	f.Payload = b
	return f, true
}

// IsBPDU reports whether f is a spanning tree frame, which only bridges and
// switches send: 802.1D/w/s, or Cisco's per-VLAN variant.
func IsBPDU(f Frame) bool {
	if f.Type != 0 {
		return false
	}
	return hasPrefix(f.Payload, 0x42, 0x42, 0x03) ||
		hasPrefix(f.Payload, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x0b)
}

func hasPrefix(b []byte, prefix ...byte) bool {
	return len(b) >= len(prefix) && string(b[:len(prefix)]) == string(prefix)
}

// ARP is an ARP packet for IPv4 over Ethernet.
type ARP struct {
	Reply              bool
	SenderMAC          MAC
	SenderIP, TargetIP netip.Addr
}

// ParseARP parses the payload of a TypeARP frame.
func ParseARP(b []byte) (ARP, bool) {
	if len(b) < 28 || !hasPrefix(b, 0, 1, 8, 0, 6, 4) {
		return ARP{}, false
	}
	op := binary.BigEndian.Uint16(b[6:8])
	if op != 1 && op != 2 {
		return ARP{}, false
	}
	return ARP{
		Reply:     op == 2,
		SenderMAC: MAC(b[8:14]),
		SenderIP:  netip.AddrFrom4([4]byte(b[14:18])),
		TargetIP:  netip.AddrFrom4([4]byte(b[24:28])),
	}, true
}

// IP is the part of an IPv4 or IPv6 packet crashcart looks at. Protocol is the
// IPv6 next header as it stands: extension headers aren't followed.
type IP struct {
	Src, Dst netip.Addr
	Protocol byte
	Payload  []byte
}

// Protocol numbers.
const (
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

// ParseIP parses the payload of a TypeIPv4 or TypeIPv6 frame.
func ParseIP(f Frame) (IP, bool) {
	b := f.Payload
	switch f.Type {
	case TypeIPv4:
		if len(b) < 20 || b[0]>>4 != 4 {
			return IP{}, false
		}
		header, total := int(b[0]&0x0f)*4, int(binary.BigEndian.Uint16(b[2:4]))
		if header < 20 || total < header || total > len(b) {
			return IP{}, false
		}
		ip := IP{
			Src:      netip.AddrFrom4([4]byte(b[12:16])),
			Dst:      netip.AddrFrom4([4]byte(b[16:20])),
			Protocol: b[9],
		}
		if binary.BigEndian.Uint16(b[6:8])&0x1fff == 0 { // later fragments have no port numbers
			ip.Payload = b[header:total]
		}
		return ip, true
	case TypeIPv6:
		if len(b) < 40 || b[0]>>4 != 6 {
			return IP{}, false
		}
		length := int(binary.BigEndian.Uint16(b[4:6]))
		if length > len(b)-40 {
			return IP{}, false
		}
		return IP{
			Src:      netip.AddrFrom16([16]byte(b[8:24])),
			Dst:      netip.AddrFrom16([16]byte(b[24:40])),
			Protocol: b[6],
			Payload:  b[40 : 40+length],
		}, true
	}
	return IP{}, false
}

// UDP is a UDP datagram.
type UDP struct {
	SrcPort, DstPort uint16
	Payload          []byte
}

// ParseUDP parses the datagram in an IP packet.
func ParseUDP(ip IP) (UDP, bool) {
	b := ip.Payload
	if ip.Protocol != ProtoUDP || len(b) < 8 {
		return UDP{}, false
	}
	length := int(binary.BigEndian.Uint16(b[4:6]))
	if length < 8 || length > len(b) {
		return UDP{}, false
	}
	return UDP{
		SrcPort: binary.BigEndian.Uint16(b[0:2]),
		DstPort: binary.BigEndian.Uint16(b[2:4]),
		Payload: b[8:length],
	}, true
}

// IsRouterAdvert reports whether ip is an IPv6 router announcing itself.
func IsRouterAdvert(ip IP) bool {
	return ip.Protocol == ProtoICMPv6 && len(ip.Payload) >= 16 && ip.Payload[0] == 134
}

// IsRouterSolicit reports whether ip is a question for IPv6 routers.
func IsRouterSolicit(ip IP) bool {
	return ip.Protocol == ProtoICMPv6 && len(ip.Payload) >= 8 && ip.Payload[0] == 133
}

// IsEAPRequest reports whether f asks for a login, which only a switch with
// port security (802.1X) does.
func IsEAPRequest(f Frame) bool {
	b := f.Payload
	return f.Type == TypeEAP && len(b) >= 5 && b[1] == 0 && b[4] == 1
}

// SolicitedAddr returns the address an IPv6 neighbour solicitation asks about.
// A machine checking that its own new address is free asks with no source.
func SolicitedAddr(ip IP) (netip.Addr, bool) {
	if ip.Protocol != ProtoICMPv6 || len(ip.Payload) < 24 || ip.Payload[0] != 135 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(ip.Payload[8:24])), true
}

// maxText is how much of a name from the cable is ever shown.
const maxText = 80

// text makes a string from the cable safe to print: no control characters
// (a name can't send escape sequences to the terminal), one line, bounded.
func text(b []byte) string {
	var s strings.Builder
	n := 0
	for len(b) > 0 && n < maxText {
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		switch {
		case r == 0:
			continue
		case unicode.IsSpace(r):
			r = ' '
		case r == utf8.RuneError || !unicode.IsPrint(r):
			r = '?'
		}
		s.WriteRune(r)
		n++
	}
	return strings.Join(strings.Fields(s.String()), " ")
}
