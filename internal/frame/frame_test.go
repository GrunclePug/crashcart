package frame_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/grunclepug/crashcart/internal/frame"
	ft "github.com/grunclepug/crashcart/internal/frametest"
)

func parse(t *testing.T, b []byte) frame.Frame {
	t.Helper()
	f, ok := frame.Parse(b)
	if !ok {
		t.Fatalf("Parse refused %x", b)
	}
	return f
}

func TestNeighbor(t *testing.T) {
	base := frame.Neighbor{
		Protocol: "LLDP", MAC: ft.Switch, Name: ft.Switch.String(), Port: "ge-0/0/7", PortNote: "desk 4",
		Address: netip.MustParseAddr("192.0.2.9"),
	}
	with := func(change func(*frame.Neighbor)) frame.Neighbor {
		n := base
		change(&n)
		return n
	}
	tests := []struct {
		name string
		in   []byte
		want frame.Neighbor
	}{
		{"lldp minimal", ft.LLDP(ft.LLDPOptions{}), base},
		{"lldp switch", ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 2, VLAN: 20, VLANName: "office", Name: "sw1"}),
			with(func(n *frame.Neighbor) {
				n.Name, n.Description, n.HasRoles, n.Bridge, n.VLAN, n.VLANName = "sw1", "Test switch 1.0", true, true, 20, "office"
			})},
		{"lldp switch without a name", ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 2}),
			with(func(n *frame.Neighbor) { n.HasRoles, n.Bridge = true, true })},
		{"lldp host", ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 7}),
			with(func(n *frame.Neighbor) { n.HasRoles = true })},
		{"lldp switch that enabled nothing", ft.LLDP(ft.LLDPOptions{Roles: true}), base},
		{"lldp provider bridge", ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 9}),
			with(func(n *frame.Neighbor) { n.HasRoles, n.Bridge = true, true })},
		{"cdp switch", ft.CDP(0x28, 30), frame.Neighbor{
			Protocol: "CDP", MAC: ft.Switch, Name: "sw-cdp", Port: "GigabitEthernet1/0/7", Description: "Test C1000",
			VLAN: 30, Address: netip.MustParseAddr("192.0.2.10"), HasRoles: true, Bridge: true,
		}},
		{"cdp host", ft.CDP(0x10, 1), frame.Neighbor{
			Protocol: "CDP", MAC: ft.Switch, Name: "sw-cdp", Port: "GigabitEthernet1/0/7", Description: "Test C1000",
			VLAN: 1, Address: netip.MustParseAddr("192.0.2.10"), HasRoles: true,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := frame.ParseNeighbor(parse(t, tt.in))
			if !ok || got != tt.want {
				t.Errorf("got  %+v %v\nwant %+v", got, ok, tt.want)
			}
		})
	}
}

func TestNeighborRefuses(t *testing.T) {
	good := ft.LLDP(ft.LLDPOptions{Name: "sw"})
	overrun := append([]byte{}, good...)
	overrun[14], overrun[15] = 0x03, 0xff // the first TLV claims 511 bytes
	noChassis := append([]byte{}, good...)
	noChassis[14] = 0x04 // starts with a port ID
	for name, in := range map[string][]byte{
		"tlv past the end": overrun, "wrong order": noChassis, "too short": good[:20],
		"not an announcement": ft.BPDU(),
	} {
		if n, ok := frame.ParseNeighbor(parse(t, in)); ok {
			t.Errorf("%s: accepted as %+v", name, n)
		}
	}
}

func TestIsBPDU(t *testing.T) {
	for name, tt := range map[string]struct {
		in   []byte
		want bool
	}{
		"rstp": {ft.BPDU(), true}, "pvst": {ft.PVST(), true}, "cdp": {ft.CDP(8, 1), false}, "arp": {
			ft.ARP(false, frame.Broadcast, ft.Machine, "192.0.2.5", "192.0.2.1"), false},
	} {
		if got := frame.IsBPDU(parse(t, tt.in)); got != tt.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestVLANTag(t *testing.T) {
	f := parse(t, ft.Tagged(42, ft.BPDU()))
	if f.VLAN != 42 || !frame.IsBPDU(f) {
		t.Errorf("got VLAN %d, BPDU %v", f.VLAN, frame.IsBPDU(f))
	}
}

func TestDHCP(t *testing.T) {
	d, ok := frame.FrameDHCP(parse(t, ft.Offer(99, ft.Machine)))
	if !ok || !d.Reply || d.XID != 99 || d.Type != frame.DHCPOffer || d.ClientMAC != ft.Machine ||
		d.Server != netip.MustParseAddr("192.0.2.1") || d.Router != d.Server || d.DNS != d.Server {
		t.Errorf("offer: %+v %v", d, ok)
	}
	if p, ok := d.Subnet(); !ok || p != netip.MustParsePrefix("192.0.2.0/24") {
		t.Errorf("subnet %v %v", p, ok)
	}

	d, ok = frame.FrameDHCP(parse(t, ft.Asks(
		ft.Option{Code: 12, Value: []byte("web\x1b[31m1")}, ft.Option{Code: 60, Value: []byte("PXEClient:Arch:00007")},
		ft.Option{Code: 93, Value: []byte{0, 7}})))
	if !ok || d.Reply || d.Hostname != "web?[31m1" || d.Class != "PXEClient:Arch:00007" || d.Arch != 7 || d.IPXE {
		t.Errorf("ask: %+v %v", d, ok)
	}
	if d, _ = frame.FrameDHCP(parse(t, ft.Asks(ft.Option{Code: 175, Value: []byte{1}}))); !d.IPXE || d.Arch != frame.NoArch {
		t.Errorf("iPXE: %+v", d)
	}
	// An option longer than the message ends the options, not the message.
	cut := ft.Asks(ft.Option{Code: 12, Value: []byte("name")})
	if d, ok = frame.FrameDHCP(parse(t, cut)); !ok || d.Hostname != "name" {
		t.Errorf("name: %+v %v", d, ok)
	}
}

func TestBuilders(t *testing.T) {
	target := netip.MustParseAddr("192.168.1.1")
	a, ok := frame.ParseARP(parse(t, frame.ARPProbe(ft.Machine, target)).Payload)
	if !ok || a.Reply || a.SenderMAC != ft.Machine || a.TargetIP != target || !a.SenderIP.IsUnspecified() {
		t.Errorf("ARP probe: %+v %v", a, ok)
	}

	d, ok := frame.FrameDHCP(parse(t, frame.Discover(ft.Machine, 0xabcdef01)))
	if !ok || d.Reply || d.Type != frame.DHCPDiscover || d.XID != 0xabcdef01 || d.ClientMAC != ft.Machine {
		t.Errorf("discover: %+v %v", d, ok)
	}

	ip, ok := frame.ParseIP(parse(t, frame.PingAllNodes(ft.Machine)))
	if !ok || ip.Protocol != frame.ProtoICMPv6 || ip.Dst != netip.MustParseAddr("ff02::1") ||
		ip.Src != netip.MustParseAddr("fe80::ff:fe00:53") {
		t.Errorf("ping: %+v %v", ip, ok)
	}
}

func TestText(t *testing.T) {
	name := strings.Repeat("é", 200) + "\x1b]0;title\a"
	n, ok := frame.ParseNeighbor(parse(t, ft.LLDP(ft.LLDPOptions{Name: name})))
	if !ok || n.Name != strings.Repeat("é", 80) {
		t.Errorf("got %q %v", n.Name, ok)
	}
	n, _ = frame.ParseNeighbor(parse(t, ft.LLDP(ft.LLDPOptions{Name: "a\n\tb\x00\x1b[2Jc\xff"})))
	if n.Name != "a b?[2Jc?" {
		t.Errorf("got %q", n.Name)
	}
}

// FuzzDecode runs every parser on every input: none may panic, and names must
// come out printable.
func FuzzDecode(f *testing.F) {
	for _, b := range [][]byte{
		ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 4, VLAN: 2, VLANName: "x", Name: "y"}), ft.CDP(8, 1),
		ft.BPDU(), ft.PVST(), ft.Offer(1, ft.Machine), ft.Asks(ft.Option{Code: 12, Value: []byte("h")}),
		ft.ARP(true, frame.Broadcast, ft.Machine, "192.0.2.5", "192.0.2.1"),
		frame.PingAllNodes(ft.Machine), ft.Tagged(3, ft.CDP(1, 1)),
	} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, ok := frame.Parse(b)
		if !ok {
			return
		}
		frame.IsBPDU(fr)
		frame.ParseARP(fr.Payload)
		n, _ := frame.ParseNeighbor(fr)
		if ip, ok := frame.ParseIP(fr); ok {
			frame.ParseUDP(ip)
			frame.SolicitedAddr(ip)
		}
		d, _ := frame.FrameDHCP(fr)
		d.Subnet()
		// The payload parsers also get inputs no frame would lead them to.
		frame.ParseDHCP(b)
		for _, s := range []string{n.Name, n.Port, n.PortNote, n.Description, n.VLANName, d.Hostname, d.Class} {
			for _, r := range s {
				if r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 {
					t.Fatalf("control character in %q", s)
				}
			}
		}
	})
}

func TestHold(t *testing.T) {
	for _, ready := range []bool{false, true} {
		f, ok := frame.Parse(frame.Hold(ft.Machine, ft.Server, ready))
		if !ok || f.Dst != ft.Machine || frame.IsEAPRequest(f) == ready {
			t.Errorf("ready %v: %+v", ready, f)
		}
	}
}
