package frame

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Neighbor is what a device says about itself, and about the port the cable is
// in, over LLDP or CDP. Fields it didn't send are empty.
type Neighbor struct {
	Protocol    string // "LLDP" or "CDP"
	MAC         MAC    // the frame's sender: the port at the other end
	Name        string
	Description string
	Port        string
	PortNote    string
	VLAN        int // the untagged VLAN of the port, 0 if not announced
	VLANName    string
	Address     netip.Addr // management address

	// HasRoles is false when the device didn't say what it is. Bridge is true
	// when it says it forwards frames, as a switch and a desk phone with a port
	// for a computer do. "Access point" alone doesn't count: Linux says that of
	// any machine with a Wi-Fi card.
	HasRoles bool
	Bridge   bool

	// Card is true when all it said is its MAC. Some server network cards do
	// that by themselves; a switch names its port at least.
	Card bool
}

// ParseNeighbor returns the announcement in f, if it is an LLDP or CDP frame.
func ParseNeighbor(f Frame) (Neighbor, bool) {
	var n Neighbor
	var ok bool
	switch {
	case f.Type == TypeLLDP:
		n, ok = parseLLDP(f.Payload)
	case f.Type == 0 && hasPrefix(f.Payload, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00):
		n, ok = parseCDP(f.Payload[8:])
	}
	n.MAC = f.Src
	mac := n.MAC.String()
	n.Card = n == Neighbor{Protocol: "LLDP", MAC: n.MAC, Name: mac, Port: mac, Card: true}
	return n, ok
}

// parseLLDP parses an LLDP data unit (IEEE 802.1AB).
func parseLLDP(b []byte) (Neighbor, bool) {
	n := Neighbor{Protocol: "LLDP", Card: true} // until it says more
	vlanNames := map[int]string{}
	var chassis string
	seen := 0 // chassis ID, port ID and TTL come first, in this order
	for {
		if len(b) < 2 {
			break // some devices leave out the end TLV
		}
		head := binary.BigEndian.Uint16(b)
		kind, length := int(head>>9), int(head&0x1ff)
		b = b[2:]
		if length > len(b) {
			return Neighbor{}, false
		}
		v := b[:length]
		b = b[length:]
		if kind == 0 {
			break
		}
		if seen < 3 {
			seen++
			if kind != seen {
				return Neighbor{}, false
			}
		}
		switch kind {
		case 1:
			if length < 2 {
				return Neighbor{}, false
			}
			chassis = lldpID(v, 4, 5)
		case 2:
			if length < 2 {
				return Neighbor{}, false
			}
			n.Port = lldpID(v, 3, 4)
		case 4:
			n.PortNote = text(v)
		case 5:
			n.Name = text(v)
		case 6:
			n.Description = text(v)
		case 7:
			n.Card = false
			if length >= 4 {
				enabled := binary.BigEndian.Uint16(v[2:4])
				n.HasRoles = enabled != 0
				n.Bridge = enabled&(1<<2|1<<5|1<<8|1<<9|1<<10) != 0 // bridge, telephone, VLAN bridges, relay
			}
		case 8:
			if length >= 2 && int(v[0]) >= 1 && int(v[0]) < length {
				n.setAddress(lldpAddr(v[1 : 1+int(v[0])]))
			}
		case 127:
			if length < 4 || !hasPrefix(v, 0x00, 0x80, 0xc2) { // IEEE 802.1
				continue
			}
			switch v = v[3:]; v[0] {
			case 1: // port VLAN ID
				if len(v) >= 3 {
					n.VLAN = int(binary.BigEndian.Uint16(v[1:3])) & 0x0fff
				}
			case 3: // VLAN name
				if len(v) >= 4 && len(v)-4 >= int(v[3]) {
					vlanNames[int(binary.BigEndian.Uint16(v[1:3]))&0x0fff] = text(v[4 : 4+int(v[3])])
				}
			}
		}
	}
	if seen < 3 {
		return Neighbor{}, false
	}
	if n.Name == "" {
		n.Name = chassis
	}
	n.VLANName = vlanNames[n.VLAN]
	return n, true
}

// lldpID formats a chassis or port ID, whose first byte is its kind: mac and
// addr are the kinds that hold a MAC and a network address.
func lldpID(v []byte, mac, addr byte) string {
	kind, v := v[0], v[1:]
	switch {
	case kind == mac && len(v) == 6:
		return MAC(v).String()
	case kind == addr:
		if a := lldpAddr(v); a.IsValid() {
			return a.String()
		}
	}
	return text(v)
}

// lldpAddr parses an address preceded by its IANA address family.
func lldpAddr(v []byte) netip.Addr {
	if len(v) == 5 && v[0] == 1 || len(v) == 17 && v[0] == 2 {
		a, _ := netip.AddrFromSlice(v[1:])
		return a
	}
	return netip.Addr{}
}

func (n *Neighbor) setAddress(a netip.Addr) {
	if a.IsValid() && (!n.Address.IsValid() || a.Is4() && !n.Address.Is4()) {
		n.Address = a
	}
}

// parseCDP parses a Cisco Discovery Protocol packet, after its SNAP header.
func parseCDP(b []byte) (Neighbor, bool) {
	if len(b) < 4 || b[0] < 1 || b[0] > 2 {
		return Neighbor{}, false
	}
	n := Neighbor{Protocol: "CDP"}
	b = b[4:]
	for len(b) >= 4 {
		kind, length := binary.BigEndian.Uint16(b[0:2]), int(binary.BigEndian.Uint16(b[2:4]))
		if length < 4 || length > len(b) {
			return Neighbor{}, false
		}
		v := b[4:length]
		b = b[length:]
		switch kind {
		case 0x0001:
			n.Name = text(v)
		case 0x0002, 0x0016:
			n.setAddress(cdpAddr(v))
		case 0x0003:
			n.Port = text(v)
		case 0x0004:
			if len(v) >= 4 {
				n.HasRoles = binary.BigEndian.Uint32(v) != 0
				n.Bridge = binary.BigEndian.Uint32(v)&(0x02|0x04|0x08|0x80|0x400) != 0 // bridges, switch, phone, its relay
			}
		case 0x0006:
			n.Description = text(v)
		case 0x000a:
			if len(v) >= 2 {
				n.VLAN = int(binary.BigEndian.Uint16(v)) & 0x0fff
			}
		}
	}
	return n, n.Name != "" || n.Port != ""
}

// cdpAddr returns the first IPv4 address in a CDP address list.
func cdpAddr(v []byte) netip.Addr {
	if len(v) < 4 {
		return netip.Addr{}
	}
	count := binary.BigEndian.Uint32(v)
	v = v[4:]
	for ; count > 0 && len(v) >= 2; count-- {
		proto := int(v[1])
		if len(v) < 2+proto+2 {
			break
		}
		ipv4 := v[0] == 1 && proto == 1 && v[2] == 0xcc
		length := int(binary.BigEndian.Uint16(v[2+proto:]))
		v = v[2+proto+2:]
		if length > len(v) {
			break
		}
		if ipv4 && length == 4 {
			return netip.AddrFrom4([4]byte(v[:4]))
		}
		v = v[length:]
	}
	return netip.Addr{}
}

// VLANLabel formats the port's VLAN.
func (n Neighbor) VLANLabel() string {
	switch {
	case n.VLAN == 0:
		return ""
	case n.VLANName != "":
		return fmt.Sprintf("%d (%s)", n.VLAN, n.VLANName)
	}
	return fmt.Sprint(n.VLAN)
}
