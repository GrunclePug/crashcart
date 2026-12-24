package guard

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/grunclepug/crashcart/internal/frame"
	ft "github.com/grunclepug/crashcart/internal/frametest"
)

func TestCheck(t *testing.T) {
	gatewayMAC := frame.MAC{2, 0, 0, 0, 0, 0x99}
	g := Guard{
		Subnets:  []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		Gateways: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
		MACs:     []frame.MAC{gatewayMAC},
	}
	datagram := func(from string) []byte {
		return ft.UDP(frame.Broadcast, ft.Machine, netip.MustParseAddrPort(from), netip.MustParseAddrPort("255.255.255.255:9"), []byte("x"))
	}
	tests := []struct {
		name string
		in   []byte
		want string // in the reason; empty if the frame is fine
	}{
		{"dhcp offer", ft.Offer(1, ft.Machine), "a DHCP server already answers on this cable: 192.0.2.1"},
		{"dhcp client", ft.Asks(), ""},
		{"spanning tree", ft.BPDU(), "spanning tree"},
		{"cisco spanning tree", ft.PVST(), "spanning tree"},
		{"tagged spanning tree", ft.Tagged(5, ft.BPDU()), "spanning tree"},
		{"lldp switch", ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 2, Name: "sw1"}), "sw1 announces itself over LLDP"},
		{"lldp host with a Wi-Fi card", ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1<<3 | 1<<7}), ""},
		{"lldp without roles", ft.LLDP(ft.LLDPOptions{Name: "sw1"}), "without saying what it is"},
		{"lldp host", ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 7}), ""},
		{"network card", frame.Announce(ft.Machine), ""},
		{"bare lldp with an empty list of roles", ft.LLDP(ft.LLDPOptions{Bare: true, Roles: true}), "without saying what it is"},
		{"bare lldp", ft.LLDP(ft.LLDPOptions{Bare: true}), ""},
		{"lldp switch that gives only its MAC and a VLAN", ft.LLDP(ft.LLDPOptions{Bare: true, VLAN: 20}), "without saying what it is"},
		{"lldp switch that enabled no role", ft.LLDP(ft.LLDPOptions{Roles: true, Name: "sw1"}), "without saying what it is"},
		{"lldp phone", ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 5}), "a switch"},
		{"cdp phone", ft.CDP(0x490, 1), "a switch"},
		{"cdp switch", ft.CDP(8, 1), "sw-cdp announces itself over CDP"},
		{"cdp host", ft.CDP(0x10, 1), ""},
		{"arp from the gateway", ft.ARP(false, frame.Broadcast, ft.Machine, "192.168.1.1", "192.168.1.7"), "192.168.1.1, the gateway"},
		{"arp from the subnet", ft.ARP(true, frame.Broadcast, ft.Machine, "192.168.1.30", "192.168.1.7"), ""},
		{"arp from a second machine in it", ft.ARP(true, frame.Broadcast, ft.Server, "192.168.1.30", "192.168.1.7"), "already on their network"},
		{"arp about the gateway", ft.ARP(false, frame.Broadcast, ft.Machine, "192.0.2.5", "192.168.1.1"), ""},
		{"arp probe", ft.ARP(false, frame.Broadcast, ft.Machine, "0.0.0.0", "192.168.1.1"), ""},
		{"arp from elsewhere", ft.ARP(false, frame.Broadcast, ft.Machine, "192.0.2.5", "192.0.2.1"), ""},
		{"ipv4 from a second machine in it", datagram("192.168.1.30:5000"), "already on their network"},
		{"router advertisement", ft.RouterAdvert(), "a router is on this cable"},
		{"login request", ft.EAP(1), "802.1X"},
		{"login answer", ft.EAP(2), ""},
		{"ipv4 from elsewhere", datagram("192.0.2.30:5000"), ""},
		{"gateway's card", ft.ARP(false, frame.Broadcast, gatewayMAC, "192.0.2.5", "192.0.2.1"), "the gateway this laptop already uses"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := g
			if strings.Contains(tt.name, "second machine") {
				g.insiders = []frame.MAC{ft.Switch}
			}
			f, ok := frame.Parse(tt.in)
			if !ok {
				t.Fatal("bad test frame")
			}
			got := g.Check(f)
			if tt.want == "" && got != "" || !strings.Contains(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProbes(t *testing.T) {
	g := Guard{Gateways: []netip.Addr{netip.MustParseAddr("192.168.1.1")}}
	probes := g.Probes(ft.Machine, 5)
	if len(probes) != 4 {
		t.Fatalf("%d probes", len(probes))
	}
	f, _ := frame.Parse(probes[0])
	if d, ok := frame.FrameDHCP(f); !ok || d.Type != frame.DHCPDiscover {
		t.Errorf("first probe: %+v", d)
	}
	f, _ = frame.Parse(probes[1])
	if n, ok := frame.ParseNeighbor(f); !ok || n.HasRoles || n.Port != ft.Machine.String() {
		t.Errorf("second probe: %+v", n)
	}
	f, _ = frame.Parse(probes[2])
	if ip, ok := frame.ParseIP(f); !ok || !frame.IsRouterSolicit(ip) || !ip.Src.IsUnspecified() || ip.Dst != netip.MustParseAddr("ff02::2") {
		t.Errorf("third probe: %+v", ip)
	}
	f, _ = frame.Parse(probes[3])
	if a, ok := frame.ParseARP(f.Payload); !ok || a.TargetIP != g.Gateways[0] {
		t.Errorf("fourth probe: %+v", a)
	}
}
