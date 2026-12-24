// Package find looks for a device on the cable whose address is unknown.
package find

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"math/rand/v2"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/packet"
)

// The search first listens, then asks for one address after another. The rate
// is bounded: every question is a broadcast the device has to look at.
const (
	listenFor = 3 * time.Second
	burst     = 20
	interval  = 10 * time.Millisecond
	perSecond = burst * int(time.Second/interval)
	settle    = time.Second // for more devices after the first
)

// Device is a machine on the cable.
type Device struct {
	MAC  frame.MAC
	Addr netip.Addr // IPv4, invalid if none was found
	Bits int        // the length of its subnet, if a DHCP server said so
	Link netip.Addr // its IPv6 link-local address, if it was heard
}

// Search is a search on one cable.
type Search struct {
	Conn *packet.Conn
	Own  frame.MAC
	// AsksDHCP is called once for each machine that asks for an address over
	// DHCP, so has none yet.
	AsksDHCP func(m frame.MAC, hostname string)
	// Tagged is called once for each machine heard on a tagged VLAN, where the
	// laptop can't reach it.
	Tagged func(m frame.MAC, vlan int)
	// Progress says what is being tried, about every second.
	Progress func(string)
	Up       func() (bool, error)

	devices map[frame.MAC]*Device
	order   []frame.MAC
	asked   map[frame.MAC]bool
	tagged  map[frame.MAC]bool
	bits    map[netip.Addr]int
	hints   []netip.Addr
	hinted  map[netip.Addr]bool
}

// Run searches until it has found a device with an IPv4 address, and returns
// what is on the cable, that device first. If it finds none anywhere, the
// result may still hold devices with only an IPv6 address. onlyLink is called
// once, after the likeliest addresses were tried, if that is how it looks.
func (s *Search) Run(ctx context.Context, onlyLink func(Device)) ([]Device, error) {
	s.devices, s.asked, s.tagged = map[frame.MAC]*Device{}, map[frame.MAC]bool{}, map[frame.MAC]bool{}
	s.bits, s.hinted = map[netip.Addr]int{}, map[netip.Addr]bool{}
	if err := s.Conn.Drain(); err != nil {
		return nil, err
	}
	frames, stopFrames := s.Conn.Frames()
	defer stopFrames()

	next, stop := iter.Pull(Candidates())
	defer stop()
	send := time.NewTicker(interval)
	defer send.Stop()
	second := time.NewTicker(time.Second)
	defer second.Stop()
	var found <-chan time.Time
	start := time.Now()
	label, greetings := "", 0
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()

		case <-found:
			return s.result(), nil

		case <-second.C:
			ok, err := s.Up()
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, packet.ErrDown
			}
			if greetings < 3 {
				greetings++
				// A device that hands out addresses itself, such as a router,
				// says its own in the answer.
				for _, b := range [][]byte{frame.Discover(s.Own, rand.Uint32()), frame.PingAllNodes(s.Own)} {
					if err := s.Conn.Write(b); err != nil {
						return nil, err
					}
				}
			}
			if label == "" {
				s.Progress("listening")
			} else {
				s.Progress(label)
			}

		case <-send.C:
			if found != nil {
				continue
			}
			for range burst {
				var a netip.Addr
				if len(s.hints) > 0 {
					a, s.hints = s.hints[0], s.hints[1:]
				} else if time.Since(start) < listenFor {
					break
				} else {
					c, ok := next()
					if !ok {
						return s.result(), nil
					}
					if c.Unlikely && onlyLink != nil {
						if r := s.result(); len(r) > 0 {
							onlyLink(r[0])
						}
						onlyLink = nil
					}
					a, label = c.Addr, c.Label
				}
				err := s.Conn.Write(frame.ARPProbe(s.Own, a))
				if errors.Is(err, syscall.ENOBUFS) { // the send queue is full
					s.hints = append(s.hints, a)
					break
				}
				if err != nil {
					return nil, err
				}
			}

		case f := <-frames:
			if f.Err != nil {
				return nil, f.Err
			}
			if !f.Sent && f.Src != s.Own && s.hear(f.Frame) && found == nil {
				found = time.After(settle)
			}
		}
	}
}

func (s *Search) device(m frame.MAC) *Device {
	d := s.devices[m]
	if d == nil {
		d = &Device{MAC: m}
		s.devices[m] = d
		s.order = append(s.order, m)
	}
	return d
}

func (s *Search) hint(a netip.Addr) {
	if a.Is4() && (a.IsGlobalUnicast() || a.IsLinkLocalUnicast()) && !s.hinted[a] && len(s.hinted) < 1024 {
		s.hinted[a] = true
		s.hints = append(s.hints, a)
	}
}

// maxDevices bounds what a cable to a big network can fill memory with.
const maxDevices = 256

// hear takes in a frame, and reports whether it gave a device's IPv4 address.
// Only ARP proves one: the source of an IP packet may be anywhere behind the
// device, so it is just worth asking for.
func (s *Search) hear(f frame.Frame) bool {
	if len(s.devices) >= maxDevices {
		return false
	}
	if f.VLAN != 0 {
		if !s.tagged[f.Src] && len(s.tagged) < maxDevices {
			s.tagged[f.Src] = true
			s.Tagged(f.Src, f.VLAN)
		}
		return false
	}
	if n, ok := frame.ParseNeighbor(f); ok {
		s.hint(n.Address)
		return false
	}
	switch f.Type {
	case frame.TypeARP:
		a, ok := frame.ParseARP(f.Payload)
		if !ok || !a.SenderIP.IsGlobalUnicast() && !a.SenderIP.IsLinkLocalUnicast() {
			return false
		}
		d := s.device(a.SenderMAC)
		if !d.Addr.IsValid() {
			d.Addr = a.SenderIP
		}
		return true
	case frame.TypeIPv4:
		if d, ok := frame.FrameDHCP(f); ok {
			if d.Reply {
				if p, ok := d.Subnet(); ok && p.Contains(d.Server) && len(s.bits) < maxDevices {
					s.bits[d.Server] = d.Bits
				}
				s.hint(d.Server)
			} else if !s.asked[f.Src] && len(s.asked) < maxDevices {
				s.asked[f.Src] = true
				s.AsksDHCP(f.Src, d.Hostname)
			}
			return false
		}
		if ip, ok := frame.ParseIP(f); ok {
			s.hint(ip.Src)
		}
	case frame.TypeIPv6:
		ip, ok := frame.ParseIP(f)
		if !ok {
			return false
		}
		link := ip.Src
		if target, ok := frame.SolicitedAddr(ip); ok && link.IsUnspecified() {
			link = target
		}
		if link.IsLinkLocalUnicast() {
			s.device(f.Src).Link = link
		}
	}
	return false
}

// result returns the devices, those with an IPv4 address first.
func (s *Search) result() []Device {
	var out []Device
	for _, m := range s.order {
		d := *s.devices[m]
		d.Bits = s.bits[d.Addr]
		out = append(out, d)
	}
	slices.SortStableFunc(out, func(a, b Device) int {
		switch {
		case a.Addr.IsValid() == b.Addr.IsValid():
			return 0
		case a.Addr.IsValid():
			return -1
		}
		return 1
	})
	return out
}

// Free returns the first of candidates that nobody on the cable answers for.
func Free(ctx context.Context, conn *packet.Conn, own frame.MAC, candidates []netip.Addr) (netip.Addr, error) {
	for len(candidates) > 0 {
		batch := candidates[:min(len(candidates), 4)]
		candidates = candidates[len(batch):]
		taken := map[netip.Addr]bool{}
		for range 2 {
			for _, a := range batch {
				if err := conn.Write(frame.ARPProbe(own, a)); err != nil {
					return netip.Addr{}, err
				}
			}
			if err := conn.Until(ctx, time.Now().Add(500*time.Millisecond), func(p packet.Packet) {
				if a, ok := frame.ParseARP(p.Payload); ok && !p.Sent && p.Type == frame.TypeARP {
					taken[a.SenderIP] = true
				}
			}); err != nil {
				return netip.Addr{}, err
			}
		}
		for _, a := range batch {
			if !taken[a] {
				return a, nil
			}
		}
	}
	return netip.Addr{}, errors.New("no free address in the device's subnet")
}

// Candidate is an address to try.
type Candidate struct {
	Addr  netip.Addr
	Label string // the group it is in, with how long that takes
	// Unlikely is set once the common ranges are done.
	Unlikely bool
}

// defaults are addresses devices come with from the factory.
var defaults = []string{
	"192.168.1.1", "192.168.0.1", "192.168.1.254", "192.168.0.254", "192.168.2.1", "192.168.88.1", // routers, switches
	"10.0.0.1", "10.0.1.1", "10.1.1.1", "10.10.10.1", "10.0.0.138", "10.90.90.90", "172.16.0.1", "192.168.10.1",
	"192.168.100.1", "192.168.8.1", "192.168.178.1", "192.168.50.1", "192.168.123.254", "192.168.254.254",
	"192.168.0.50", "192.168.0.239", "192.168.0.2", "192.168.1.2", "192.168.0.10", "192.168.1.10", "192.168.1.20",
	"192.168.0.100", "192.168.1.100", "192.168.0.120", "192.168.70.125", "192.168.1.64", "192.168.1.108", // servers, cameras
	"192.168.0.200", "192.168.1.200", "192.168.127.254", "192.168.1.245", "169.254.100.100", "192.168.11.1",
}

// Candidates returns the addresses to try, likeliest first.
func Candidates() iter.Seq[Candidate] {
	return func(yield func(Candidate) bool) {
		// Twice, as a frame can get lost.
		for range 2 {
			for _, a := range defaults {
				if !yield(Candidate{netip.MustParseAddr(a), "trying the usual factory addresses", false}) {
					return
				}
			}
		}
		for _, sweep := range []struct {
			unlikely bool
			block    string
			hosts    []byte // the last byte of the addresses to try; all if empty
		}{
			{false, "192.168.0.0/16", nil},
			{true, "169.254.0.0/16", nil},
			{true, "172.16.0.0/12", []byte{1, 254}},
			{true, "10.0.0.0/8", []byte{1, 254}},
			{true, "192.168.0.0/16", nil}, // again, as a frame can get lost
			{true, "172.16.0.0/12", nil},
			{true, "10.0.0.0/8", nil},
		} {
			if !trySweep(sweep.unlikely, netip.MustParsePrefix(sweep.block), sweep.hosts, yield) {
				return
			}
		}
	}
}

func trySweep(unlikely bool, block netip.Prefix, hosts []byte, yield func(Candidate) bool) bool {
	first := block.Addr().As4()
	subnets := 1 << (24 - block.Bits())
	perSubnet, what := len(hosts), "gateways in "
	if perSubnet == 0 {
		perSubnet, what = 256, "" // .0 and .255 too: in a larger subnet they are addresses like any other
	}
	whole := time.Duration(subnets*perSubnet/perSecond) * time.Second
	label := fmt.Sprintf("trying %s%s, which takes about %v", what, block, whole)
	base := int(first[1])<<8 | int(first[2])
	for i := range subnets {
		a := first
		a[1], a[2] = byte((base+i)>>8), byte(base+i)
		for h := range perSubnet {
			a[3] = byte(h)
			if len(hosts) > 0 {
				a[3] = hosts[h]
			}
			if !yield(Candidate{netip.AddrFrom4(a), label, unlikely}) {
				return false
			}
		}
	}
	return true
}
