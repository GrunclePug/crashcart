// Package guard decides whether a cable leads to a real network, where
// answering DHCP would break it for everyone.
package guard

import (
	"fmt"
	"net/netip"

	"github.com/grunclepug/crashcart/internal/frame"
)

// Guard knows the networks the laptop is on already.
type Guard struct {
	Subnets  []netip.Prefix
	Gateways []netip.Addr
	MACs     []frame.MAC // of the gateways
}

// Check returns why the frame, which came in from the cable, means that
// crashcart must not serve there, or "" if it doesn't.
func (g Guard) Check(f frame.Frame) string {
	for _, m := range g.MACs {
		if f.Src == m {
			return fmt.Sprintf("the gateway this laptop already uses (%s) is on this cable", m)
		}
	}
	if frame.IsBPDU(f) {
		return fmt.Sprintf("a switch is on this cable: %s sends spanning tree frames", f.Src)
	}
	if n, ok := frame.ParseNeighbor(f); ok {
		who := n.Name
		if who == "" {
			who = n.MAC.String()
		}
		switch {
		case n.Bridge:
			return fmt.Sprintf("a switch is on this cable: %s announces itself over %s", who, n.Protocol)
		case !n.HasRoles:
			// Plenty of switches leave this out by default.
			return fmt.Sprintf("%s announces itself over %s without saying what it is, as many switches do", who, n.Protocol)
		}
		return ""
	}
	if d, ok := frame.FrameDHCP(f); ok && d.Reply {
		server := d.Server
		if !server.IsValid() {
			if ip, ok := frame.ParseIP(f); ok {
				server = ip.Src
			}
		}
		return fmt.Sprintf("a DHCP server already answers on this cable: %s (%s)", server, f.Src)
	}
	return g.checkSource(f)
}

// checkSource looks for a sender from a network the laptop is on.
func (g Guard) checkSource(f frame.Frame) string {
	var src netip.Addr
	if f.Type == frame.TypeARP {
		a, ok := frame.ParseARP(f.Payload)
		if !ok {
			return ""
		}
		src = a.SenderIP
	} else if f.Type == frame.TypeIPv4 {
		ip, ok := frame.ParseIP(f)
		if !ok {
			return ""
		}
		src = ip.Src
	} else {
		return ""
	}
	for _, a := range g.Gateways {
		if src == a {
			return fmt.Sprintf("%s, the gateway this laptop already uses, is on this cable", a)
		}
	}
	for _, p := range g.Subnets {
		if p.Contains(src) {
			return fmt.Sprintf("%s is on this cable, and this laptop is already on its network (%s)", src, p)
		}
	}
	return ""
}

// Probes returns the frames that bring out what Check looks for: a DHCP
// discover, and a question for each gateway the laptop uses elsewhere.
func (g Guard) Probes(own frame.MAC, xid uint32) [][]byte {
	probes := [][]byte{frame.Discover(own, xid)}
	for _, a := range g.Gateways {
		probes = append(probes, frame.ARPProbe(own, a))
	}
	return probes
}
