package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/grunclepug/crashcart/internal/find"
	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/nm"
	"github.com/grunclepug/crashcart/internal/packet"
	"github.com/grunclepug/crashcart/internal/port"
	"github.com/grunclepug/crashcart/internal/rootside"
	"github.com/grunclepug/crashcart/internal/route"
)

// findDevice is 'crashcart find'.
func findDevice(ctx context.Context, u *ui, iface string, _ []string) (err error) {
	if err := needs(sudo, nmcli, ip); err != nil {
		return err
	}
	p, err := port.Pick(iface)
	if err != nil {
		return err
	}
	s, err := begin(ctx, u, p)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.end(ctx)) }()
	routes, err := route.Load(ctx)
	if err != nil {
		return err
	}
	if _, elsewhere := routes.Internet(p.Name); !elsewhere && routes.Default(p.Name) {
		u.say("%s is what connects this laptop to the internet, so it is offline while this runs.", p.Name)
	}
	sayRoot(u, p, "")
	sock, err := rootside.Socket(ctx, p.Name)
	if err != nil {
		return err
	}
	conn, err := newConn(u, p, sock)
	if err != nil {
		return err
	}
	defer conn.Close()
	for {
		if err := waitForLink(ctx, u, p); err != nil {
			return err
		}
		u.say("%s", linkName(p))
		if err := findOnce(ctx, u, p, conn); !errors.Is(err, packet.ErrDown) {
			return err
		}
		// Such as when the device restarts, maybe with another address.
		u.say("The link was lost. The next one is searched again.")
		if _, err := nm.Remove(ctx); err != nil {
			return err
		}
	}
}

// findOnce finds a device, puts the laptop on its network, and stays there
// until the link is lost, which is packet.ErrDown. It returns nil if there is
// nothing to find.
func findOnce(ctx context.Context, u *ui, p port.Port, conn *packet.Conn) error {
	search := &find.Search{
		Conn: conn, Own: p.MAC, Up: linkUp(p),
		AsksDHCP: func(m frame.MAC, hostname string) {
			if hostname != "" {
				hostname = ", " + hostname
			}
			u.say("%s%s asks for an address, so it has none yet: 'crashcart share' gives it one.", machine(m), hostname)
		},
		Tagged: func(m frame.MAC, vlan int) {
			u.say("%s is on VLAN %d of this cable, which is out of reach.", machine(m), vlan)
		},
		Progress: func(s string) { u.doing("Looking for a device: %s.", s) },
	}
	overIPv6, drops := false, 0
	devices, err := search.Run(ctx, func(d find.Device) {
		u.say("Found %s, so far with only an IPv6 address.", machine(d.MAC))
		link, err := p.Link()
		if err != nil {
			return
		}
		drops = link.Drops
		if err := nm.Manual(ctx, p.Name, netip.Prefix{}, netip.Addr{}); err != nil {
			u.say("Can't reach it over IPv6: %v", err)
			return
		}
		overIPv6 = true
		reach(ctx, u, d.Link.WithZone(p.Name))
	})
	u.doing("")
	if err != nil {
		return err
	}
	if len(devices) == 0 || !devices[0].Addr.IsValid() {
		u.say("Nothing on this cable has an IPv4 address, or it doesn't answer.")
		if overIPv6 {
			u.say("Ctrl-C puts %s back.", p.Name)
			return untilLost(ctx, p, drops)
		}
		return nil
	}
	link, err := p.Link()
	if err != nil {
		return err
	}
	d := devices[0]
	u.say("Found %s at %s.", machine(d.MAC), d.Addr)
	for _, other := range devices[1:min(len(devices), 10)] {
		if other.Addr.IsValid() {
			u.say("Also there: %s at %s.", machine(other.MAC), other.Addr)
		}
	}
	if err := join(ctx, u, p, conn, d); err != nil {
		return err
	}
	reach(ctx, u, d.Addr)
	u.say("Ctrl-C puts %s back.", p.Name)
	return untilLost(ctx, p, link.Drops)
}

// untilLost returns packet.ErrDown once the link went down, however briefly;
// drops is how often it had.
func untilLost(ctx context.Context, p port.Port, drops int) error {
	for {
		if link, err := p.Link(); err != nil {
			return err
		} else if !link.Up || link.Drops != drops {
			return packet.ErrDown
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// join gives the laptop an address next to the device's.
func join(ctx context.Context, u *ui, p port.Port, conn *packet.Conn, d find.Device) error {
	routes, err := route.Load(ctx)
	if err != nil {
		return err
	}
	bits := 24 // a guess, unless the device's DHCP server said
	switch {
	case d.Bits >= 8 && d.Bits <= 30:
		bits = d.Bits
	case d.Addr.IsLinkLocalUnicast(), d.Addr.As4()[3] == 0, d.Addr.As4()[3] == 255:
		bits = 16
	}
	subnet := netip.PrefixFrom(d.Addr, bits).Masked()
	candidates := slices.DeleteFunc(route.Near(d.Addr), func(a netip.Addr) bool { return !subnet.Contains(a) })

	vital := vitals(routes, p.Name)
	if why := vital[d.Addr]; why != "" {
		return fmt.Errorf("the device's address %s is also %s, so %s can't lead there without cutting that off: "+
			"connect this laptop to another network (or none) and try again", d.Addr, why, p.Name)
	}
	candidates = slices.DeleteFunc(candidates, func(a netip.Addr) bool { return vital[a] != "" })

	// Only the way to the device itself may change if its network is one the
	// laptop reaches elsewhere. The device chose that network, so this mustn't
	// give it the way to anything the laptop uses.
	var only netip.Addr
	if why := usedElsewhere(routes, vital, subnet, p.Name); why != "" {
		only = d.Addr
		bits = 32
		candidates = unusedElsewhere(ctx, candidates[:min(len(candidates), 16)], p.Name)
		u.say("%s, so only %s goes over the cable.", why, d.Addr)
	}
	own, err := find.Free(ctx, conn, p.MAC, candidates)
	if err != nil {
		return err
	}
	if err := nm.Manual(ctx, p.Name, netip.PrefixFrom(own, bits), only); err != nil {
		return err
	}
	u.say("This laptop is %s on %s.", own, p.Name)
	return nil
}

// usedElsewhere returns why a device's subnet can't be the cable's alone, or
// "" if it can.
func usedElsewhere(routes route.Table, vital map[netip.Addr]string, subnet netip.Prefix, dev string) string {
	if r, overlaps := routes.Overlaps(subnet, dev); overlaps {
		return fmt.Sprintf("Its network overlaps %s on %s", r.Dst, r.Dev)
	}
	for a, why := range vital {
		if subnet.Contains(a) {
			return fmt.Sprintf("Its network has %s in it, %s", a, why)
		}
	}
	if !route.Private(subnet) {
		return "Its address isn't a private one"
	}
	return ""
}

// vitals returns the addresses the laptop's other connections need, and what
// for: taking one over the cable would break them.
func vitals(routes route.Table, dev string) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, file := range []string{"/etc/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		b, _ := os.ReadFile(file)
		for _, a := range nameservers(string(b)) {
			if !routes.OnlyOver(a, dev) { // or it is what the cable leads to
				out[a] = "this laptop's DNS server"
			}
		}
	}
	for _, r := range routes {
		if r.Dev == dev {
			continue
		}
		if r.Gateway.IsValid() {
			out[r.Gateway] = "the gateway of " + r.Dev
		}
		if r.Local && r.Dst.IsSingleIP() {
			out[r.Dst.Addr()] = "this laptop's own on " + r.Dev
		}
	}
	return out
}

func nameservers(resolvConf string) []netip.Addr {
	var out []netip.Addr
	for line := range strings.Lines(resolvConf) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// unusedElsewhere keeps the addresses that no machine on another network has:
// it sends each a packet, and looks for whom the kernel found an owner.
func unusedElsewhere(ctx context.Context, candidates []netip.Addr, dev string) []netip.Addr {
	for _, a := range candidates {
		if c, err := net.Dial("udp4", netip.AddrPortFrom(a, 9).String()); err == nil {
			c.Write([]byte{0})
			c.Close()
		}
	}
	select {
	case <-ctx.Done():
	case <-time.After(1500 * time.Millisecond):
	}
	table, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(candidates, func(a netip.Addr) bool { return resolved(string(table), a, dev) })
}

// resolved looks an address up in the kernel's ARP table, except on dev.
func resolved(table string, a netip.Addr, dev string) bool {
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) == 6 && f[0] == a.String() && f[5] != dev && f[2] != "0x0" {
			return true
		}
	}
	return false
}

// services are what the device is tried for.
var services = []struct {
	port int
	how  func(a netip.Addr) string
}{
	{22, func(a netip.Addr) string { return "ssh <user>@" + a.String() }},
	{80, func(a netip.Addr) string { return web("http", a, "") }},
	{443, func(a netip.Addr) string { return web("https", a, "") }},
	{8006, func(a netip.Addr) string { return web("https", a, ":8006") + "  (Proxmox VE)" }},
	{8443, func(a netip.Addr) string { return web("https", a, ":8443") }},
}

// web returns how to open a web page. Browsers refuse IPv6 addresses that need
// a port of the laptop's.
func web(scheme string, a netip.Addr, port string) string {
	if zone := a.Zone(); zone != "" {
		return fmt.Sprintf("curl -gk '%s://[%s%%25%s]%s/'", scheme, a.WithZone(""), zone, port)
	}
	return fmt.Sprintf("%s://%s%s/", scheme, a, port)
}

// reach tries the usual ports and prints how to get in.
func reach(ctx context.Context, u *ui, a netip.Addr) {
	u.doing("Trying its web and SSH ports.")
	open := make([]bool, len(services))
	var wg sync.WaitGroup
	for i, s := range services {
		wg.Go(func() {
			d := net.Dialer{Timeout: 3 * time.Second}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), strconv.Itoa(s.port)))
			if err == nil {
				c.Close()
				open[i] = true
			}
		})
	}
	wg.Wait()
	u.doing("")
	if ctx.Err() != nil {
		return
	}
	if !slices.Contains(open, true) {
		u.say("  It has none of the ports 22, 80, 443, 8006 and 8443 open. Its address is %s.", a)
	}
	for i, s := range services {
		if open[i] {
			u.say("  %s", s.how(a))
		}
	}
}
