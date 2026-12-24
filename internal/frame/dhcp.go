package frame

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// DHCP message types (option 53).
const (
	DHCPDiscover = 1
	DHCPOffer    = 2
	DHCPRequest  = 3
	DHCPAck      = 5
)

// DHCP ports.
const (
	DHCPServerPort = 67
	DHCPClientPort = 68
)

// NoArch is DHCP.Arch when the client didn't say.
const NoArch = -1

// DHCP is a DHCP (or BOOTP) message. Options that are missing or malformed
// leave their field empty.
type DHCP struct {
	Reply     bool // from a server
	XID       uint32
	ClientMAC MAC
	YourIP    netip.Addr // the address offered
	Type      byte
	Hostname  string
	Class     string // vendor class: "PXEClient:..." for network boot firmware
	Server    netip.Addr
	Bits      int // the prefix length offered, 0 if missing
	Router    netip.Addr
	DNS       netip.Addr
	Arch      int // the client architecture of network boot firmware, or NoArch
	IPXE      bool
}

// Subnet returns the subnet a server offered an address in.
func (d DHCP) Subnet() (netip.Prefix, bool) {
	if d.Bits == 0 || !d.YourIP.IsValid() || d.YourIP.IsUnspecified() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(d.YourIP, d.Bits).Masked(), true
}

var dhcpMagic = [4]byte{99, 130, 83, 99}

// ParseDHCP parses the payload of a UDP datagram to or from the DHCP ports.
func ParseDHCP(b []byte) (DHCP, bool) {
	if len(b) < 240 || (b[0] != 1 && b[0] != 2) || !hasPrefix(b[1:], 1, 6) || [4]byte(b[236:240]) != dhcpMagic {
		return DHCP{}, false
	}
	d := DHCP{
		Reply:     b[0] == 2,
		XID:       binary.BigEndian.Uint32(b[4:8]),
		YourIP:    netip.AddrFrom4([4]byte(b[16:20])),
		ClientMAC: MAC(b[28:34]),
		Arch:      NoArch,
	}
	b = b[240:]
	for len(b) > 0 && b[0] != 255 {
		if b[0] == 0 { // padding
			b = b[1:]
			continue
		}
		if len(b) < 2 || len(b)-2 < int(b[1]) {
			break
		}
		d.option(b[0], b[2:2+int(b[1])])
		b = b[2+int(b[1]):]
	}
	return d, true
}

func (d *DHCP) option(code byte, v []byte) {
	addr := func() netip.Addr {
		if len(v) < 4 {
			return netip.Addr{}
		}
		return netip.AddrFrom4([4]byte(v[:4]))
	}
	switch code {
	case 1:
		if len(v) == 4 {
			mask := binary.BigEndian.Uint32(v)
			bits := 0
			for mask&0x80000000 != 0 {
				mask <<= 1
				bits++
			}
			if mask == 0 {
				d.Bits = bits
			}
		}
	case 3:
		d.Router = addr()
	case 6:
		d.DNS = addr()
	case 12:
		d.Hostname = text(v)
	case 53:
		if len(v) == 1 {
			d.Type = v[0]
		}
	case 54:
		d.Server = addr()
	case 60:
		d.Class = text(v)
	case 77:
		d.IPXE = d.IPXE || strings.Contains(string(v), "iPXE")
	case 93:
		if len(v) >= 2 {
			d.Arch = int(binary.BigEndian.Uint16(v))
		}
	case 175:
		d.IPXE = true
	}
}

// FrameDHCP returns the DHCP message in an Ethernet frame, if there is one.
func FrameDHCP(f Frame) (DHCP, bool) {
	if f.Type != TypeIPv4 {
		return DHCP{}, false
	}
	ip, ok := ParseIP(f)
	if !ok {
		return DHCP{}, false
	}
	udp, ok := ParseUDP(ip)
	if !ok || !isDHCPPort(udp.SrcPort) || !isDHCPPort(udp.DstPort) {
		return DHCP{}, false
	}
	return ParseDHCP(udp.Payload)
}

func isDHCPPort(p uint16) bool { return p == DHCPServerPort || p == DHCPClientPort }
