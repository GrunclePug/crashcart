// Package frametest builds the frames other devices send, for tests.
package frametest

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/grunclepug/crashcart/internal/frame"
)

// Addresses for the devices in tests, from the locally administered range.
var (
	Switch  = frame.MAC{0x02, 0, 0, 0, 0, 0x51}
	Server  = frame.MAC{0x02, 0, 0, 0, 0, 0x52}
	Machine = frame.MAC{0x02, 0, 0, 0, 0, 0x53}
)

// Ethernet builds a frame around a payload; kind is its EtherType.
func Ethernet(dst, src frame.MAC, kind uint16, payload []byte) []byte {
	b := append(append([]byte{}, dst[:]...), src[:]...)
	b = binary.BigEndian.AppendUint16(b, kind)
	b = append(b, payload...)
	for len(b) < 60 {
		b = append(b, 0)
	}
	return b
}

// LLC builds an 802.3 frame, whose type field is a length.
func LLC(dst, src frame.MAC, payload []byte) []byte {
	return Ethernet(dst, src, uint16(len(payload)), payload)
}

// Tagged puts a frame in a VLAN.
func Tagged(vlan uint16, b []byte) []byte {
	out := append([]byte{}, b[:12]...)
	out = append(out, 0x81, 0x00)
	out = binary.BigEndian.AppendUint16(out, vlan)
	return append(out, b[12:]...)
}

func tlv(kind int, v ...byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(kind<<9|len(v))), v...)
}

func text(first byte, s string) []byte { return append([]byte{first}, s...) }

// LLDPOptions pick what an LLDP announcement contains.
type LLDPOptions struct {
	Bare     bool   // name the port by its MAC, and say nothing else by itself
	Roles    bool   // send the capabilities TLV
	Enabled  uint16 // the capabilities enabled: 1<<2 is a bridge
	VLAN     uint16
	VLANName string
	Name     string
}

// LLDP builds an announcement from Switch for port "ge-0/0/7".
func LLDP(o LLDPOptions) []byte {
	b := tlv(1, append([]byte{4}, Switch[:]...)...)
	if o.Bare {
		b = append(b, tlv(2, append([]byte{3}, Switch[:]...)...)...)
		b = append(b, tlv(3, 0, 120)...)
	} else {
		b = append(b, tlv(2, text(5, "ge-0/0/7")...)...)
		b = append(b, tlv(3, 0, 120)...)
		b = append(b, tlv(4, []byte("desk 4")...)...)
	}
	if o.Name != "" {
		b = append(b, tlv(5, []byte(o.Name)...)...)
		b = append(b, tlv(6, []byte("Test switch 1.0")...)...)
	}
	if o.Roles {
		b = append(b, tlv(7, 0, 0x94, byte(o.Enabled>>8), byte(o.Enabled))...)
	}
	if !o.Bare {
		b = append(b, tlv(8, 5, 1, 192, 0, 2, 9, 2, 0, 0, 0, 7, 0)...)
	}
	if o.VLAN != 0 {
		b = append(b, tlv(127, 0x00, 0x80, 0xc2, 1, byte(o.VLAN>>8), byte(o.VLAN))...)
	}
	if o.VLANName != "" {
		v := []byte{0x00, 0x80, 0xc2, 3, byte(o.VLAN >> 8), byte(o.VLAN), byte(len(o.VLANName))}
		b = append(b, tlv(127, append(v, o.VLANName...)...)...)
	}
	b = append(b, 0, 0)
	return Ethernet(frame.MAC{0x01, 0x80, 0xc2, 0, 0, 0x0e}, Switch, frame.TypeLLDP, b)
}

func cdpTLV(kind uint16, v []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, kind)
	b = binary.BigEndian.AppendUint16(b, uint16(4+len(v)))
	return append(b, v...)
}

// CDP builds an announcement from Switch with these capability bits (8 is a
// switch, 16 a host).
func CDP(capabilities uint32, vlan uint16) []byte {
	b := []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00, 2, 180, 0, 0}
	b = append(b, cdpTLV(1, []byte("sw-cdp"))...)
	b = append(b, cdpTLV(2, []byte{0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 192, 0, 2, 10})...)
	b = append(b, cdpTLV(3, []byte("GigabitEthernet1/0/7"))...)
	b = append(b, cdpTLV(4, binary.BigEndian.AppendUint32(nil, capabilities))...)
	b = append(b, cdpTLV(6, []byte("Test C1000"))...)
	b = append(b, cdpTLV(10, binary.BigEndian.AppendUint16(nil, vlan))...)
	return LLC(frame.MAC{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, Switch, b)
}

// BPDU builds a rapid spanning tree frame.
func BPDU() []byte {
	b := append([]byte{0x42, 0x42, 0x03, 0, 0, 2, 2, 0x3c}, make([]byte, 32)...)
	return LLC(frame.MAC{0x01, 0x80, 0xc2, 0, 0, 0}, Switch, b)
}

// PVST builds a Cisco per-VLAN spanning tree frame.
func PVST() []byte {
	b := append([]byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x0b}, make([]byte, 40)...)
	return LLC(frame.MAC{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd}, Switch, b)
}

// ARP builds an ARP packet.
func ARP(reply bool, dst, src frame.MAC, sender, target string) []byte {
	op := byte(1)
	if reply {
		op = 2
	}
	b := append([]byte{0, 1, 8, 0, 6, 4, 0, op}, src[:]...)
	b = append(b, netip.MustParseAddr(sender).AsSlice()...)
	b = append(b, dst[:]...)
	b = append(b, netip.MustParseAddr(target).AsSlice()...)
	return Ethernet(dst, src, frame.TypeARP, b)
}

// UDP builds an IPv4 datagram.
func UDP(dst, src frame.MAC, from, to netip.AddrPort, payload []byte) []byte {
	udp := binary.BigEndian.AppendUint16(nil, from.Port())
	udp = binary.BigEndian.AppendUint16(udp, to.Port())
	udp = binary.BigEndian.AppendUint16(udp, uint16(8+len(payload)))
	udp = append(append(udp, 0, 0), payload...)
	ip := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, frame.ProtoUDP, 0, 0}
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
	ip = append(append(ip, from.Addr().AsSlice()...), to.Addr().AsSlice()...)
	return Ethernet(dst, src, frame.TypeIPv4, append(ip, udp...))
}

// RouterAdvert is an IPv6 router advertisement from Server.
func RouterAdvert() []byte {
	from, to := frame.LinkLocal(Server).As16(), netip.MustParseAddr("ff02::1").As16()
	icmp := []byte{134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0}
	ip := append([]byte{0x60, 0, 0, 0, 0, byte(len(icmp)), frame.ProtoICMPv6, 255}, from[:]...)
	return Ethernet(frame.MAC{0x33, 0x33, 0, 0, 0, 1}, Server, frame.TypeIPv6, append(append(ip, to[:]...), icmp...))
}

// EAP is an 802.1X frame: a switch's request for a login (code 1), or an
// answer to one (code 2).
func EAP(code byte) []byte {
	return Ethernet(frame.MAC{0x01, 0x80, 0xc2, 0, 0, 3}, Switch, frame.TypeEAP, []byte{2, 0, 0, 5, code, 1, 0, 5, 1})
}

// Option is a DHCP option.
type Option struct {
	Code  byte
	Value []byte
}

func dhcp(op byte, xid uint32, client frame.MAC, yours netip.Addr, options []Option) []byte {
	m := make([]byte, 240)
	m[0], m[1], m[2] = op, 1, 6
	binary.BigEndian.PutUint32(m[4:], xid)
	copy(m[16:], yours.AsSlice())
	copy(m[28:], client[:])
	copy(m[236:], []byte{99, 130, 83, 99})
	for _, o := range options {
		m = append(append(m, o.Code, byte(len(o.Value))), o.Value...)
	}
	return append(m, 255)
}

// Offer builds Server's answer to a DHCP discover: 192.0.2.77/24.
func Offer(xid uint32, client frame.MAC) []byte {
	server := netip.MustParseAddr("192.0.2.1")
	m := dhcp(2, xid, client, netip.MustParseAddr("192.0.2.77"), []Option{
		{53, []byte{frame.DHCPOffer}}, {54, server.AsSlice()}, {1, []byte{255, 255, 255, 0}},
		{3, server.AsSlice()}, {6, server.AsSlice()},
	})
	return UDP(frame.Broadcast, Server, netip.AddrPortFrom(server, 67), netip.MustParseAddrPort("255.255.255.255:68"), m)
}

// Asks builds a DHCP discover from Machine with these extra options.
func Asks(options ...Option) []byte {
	m := dhcp(1, 7, Machine, netip.IPv4Unspecified(), append([]Option{{53, []byte{frame.DHCPDiscover}}}, options...))
	return UDP(frame.Broadcast, Machine, netip.MustParseAddrPort("0.0.0.0:68"), netip.MustParseAddrPort("255.255.255.255:67"), m)
}

// Recorded is an entry of a recording: a frame, or a message.
type Recorded struct {
	Frame   []byte
	Sent    bool
	Message string
}

// Recording reads what crashcart recorded on a port, so that a test can play
// it back. It knows only the blocks crashcart writes.
func Recording(b []byte) ([]Recorded, error) {
	var out []Recorded
	for n := 0; len(b) > 0; n++ {
		if len(b) < 12 {
			return out, fmt.Errorf("block %d is cut off", n)
		}
		kind, size := binary.LittleEndian.Uint32(b), int(binary.LittleEndian.Uint32(b[4:]))
		if size < 12 || size%4 != 0 || size > len(b) || int(binary.LittleEndian.Uint32(b[size-4:])) != size {
			return out, fmt.Errorf("block %d has a wrong length", n)
		}
		body := b[8 : size-4]
		b = b[size:]
		switch kind {
		case 0x0a0d0d0a:
			if len(body) < 4 || binary.LittleEndian.Uint32(body) != 0x1a2b3c4d {
				return out, fmt.Errorf("block %d isn't in crashcart's byte order", n)
			}
		case 6:
			if len(body) < 20 {
				return out, fmt.Errorf("frame %d is cut off", n)
			}
			kept := int(binary.LittleEndian.Uint32(body[12:]))
			options := 20 + (kept+3)/4*4
			if options+8 > len(body) {
				return out, fmt.Errorf("frame %d is cut off", n)
			}
			direction := binary.LittleEndian.Uint32(body[options+4:])
			out = append(out, Recorded{Frame: body[20 : 20+kept], Sent: direction == 2})
		case 9:
			_, message, _ := strings.Cut(string(body), "\nMESSAGE=")
			message, _, _ = strings.Cut(message, "\n")
			out = append(out, Recorded{Message: message})
		}
	}
	return out, nil
}
