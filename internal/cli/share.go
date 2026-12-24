package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/guard"
	"github.com/grunclepug/crashcart/internal/nm"
	"github.com/grunclepug/crashcart/internal/packet"
	"github.com/grunclepug/crashcart/internal/port"
	"github.com/grunclepug/crashcart/internal/rootside"
	"github.com/grunclepug/crashcart/internal/route"
	"github.com/grunclepug/crashcart/internal/serve"
)

// share is 'crashcart share'.
func share(ctx context.Context, u *ui, iface string, _ []string) (err error) {
	if err := needs(sudo, nmcli, ip, dnsmasq, firewall()); err != nil {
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
	address, had, err := pickAddress(ctx, u, p)
	if err != nil {
		return err
	}
	sayRoot(u, p, ", and to put IP forwarding back at the end")
	sock, root, err := rootside.StartShare(ctx, p.Name)
	if err != nil {
		return err
	}
	defer root.Close()
	conn, err := newConn(sock)
	if err != nil {
		return err
	}
	defer conn.Close()

	return serving(u, p, conn, address, had, newClients(u, address), func(ctx context.Context) error {
		if err := shareWith(ctx, p, address); err != nil {
			return err
		}
		return waitForServer(ctx, address.Addr(), dnsPort)
	}).Run(ctx)
}

// pickAddress picks the laptop's address on the cable, in a subnet of its own.
// It also returns the networks the port was set up for until now.
func pickAddress(ctx context.Context, u *ui, p port.Port) (address netip.Prefix, had []netip.Prefix, err error) {
	routes, err := route.Load(ctx)
	if err != nil {
		return address, nil, err
	}
	_, online := routes.Internet(p.Name)
	if !online {
		if routes.Default(p.Name) {
			return address, nil, fmt.Errorf("%s is what connects this laptop to the internet", p.Name)
		}
		u.say("This laptop has no internet connection to share: the machine will get an address, and nothing else.")
	}
	subnet, err := routes.FreeSubnet(p.Name)
	if err != nil {
		return address, nil, err
	}
	sayFirewall(u, p, subnet, online)
	return netip.PrefixFrom(subnet.Addr().Next(), subnet.Bits()), routes.On(p.Name), nil
}

// shareWith starts sharing, unless the subnet picked earlier has been taken
// since, by a VPN for example.
func shareWith(ctx context.Context, p port.Port, address netip.Prefix) error {
	routes, err := route.Load(ctx)
	if err != nil {
		return err
	}
	if r, overlaps := routes.Overlaps(address.Masked(), p.Name); overlaps {
		return fmt.Errorf("%s now leads to %s, which this used: start again to use another network", r.Dev, r.Dst)
	}
	return nm.Shared(ctx, p.Name, address)
}

// serving returns a session that tells the user what it does.
func serving(u *ui, p port.Port, conn *packet.Conn, address netip.Prefix, had []netip.Prefix, seen *clients, up func(context.Context) error) *serve.Session {
	return &serve.Session{
		Conn: conn, Own: p.MAC, Window: serve.Window, Link: p.Link,
		Guard: func(ctx context.Context) (guard.Guard, error) { return newGuard(ctx, p, had) },
		Up:    up,
		Down: func(ctx context.Context) error {
			_, err := nm.Remove(ctx)
			return err
		},
		Packet: seen.packet,
		State: func(s serve.State) {
			switch s {
			case serve.Waiting:
				u.doing("Waiting for a link on %s.", p.Name)
			case serve.Checking:
				u.say("%s", linkName(p))
				u.doing("Checking for %v that this isn't a real network.", serve.Window)
			case serve.Starting:
				clear(seen.known) // report the machine again, maybe it is another one
				u.doing("Setting up %s.", p.Name)
			case serve.Serving:
				u.say("Nothing else is on this cable, so %s now gives out addresses in %s. Ctrl-C ends that.", p.Name, address.Masked())
				if len(seen.known) == 0 { // or it was quicker than this
					u.doing("Waiting for the machine to ask for an address.")
				}
			case serve.Lost:
				u.say("The link was lost, so %s stopped giving out addresses. The next link is checked again.", p.Name)
			}
		},
	}
}

// newGuard learns which networks the laptop is on now. had are those the port
// itself was set up for.
func newGuard(ctx context.Context, p port.Port, had []netip.Prefix) (guard.Guard, error) {
	routes, err := route.Load(ctx)
	if err != nil {
		return guard.Guard{}, err
	}
	var g guard.Guard
	g.Subnets, g.Gateways = routes.Networks(p.Name)
	g.Subnets = append(g.Subnets, had...)
	g.MACs, err = route.GatewayMACs(ctx, g.Gateways, p.Name)
	return g, err
}

// Ports of the server NetworkManager starts.
const (
	dnsPort  = 53
	tftpPort = 69
)

// waitForServer waits until NetworkManager's dnsmasq has a UDP port open on
// the cable's address. NetworkManager itself doesn't notice if it fails.
func waitForServer(ctx context.Context, address netip.Addr, number int) error {
	for range 50 {
		b, err := os.ReadFile("/proc/net/udp")
		if err != nil {
			return err
		}
		if udpOpen(string(b), address, number) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("NetworkManager's address server (dnsmasq) didn't start: 'journalctl -u NetworkManager' says why")
}

// udpOpen looks for a local address and port in the kernel's table, which has
// addresses in hexadecimal and in memory order.
func udpOpen(table string, address netip.Addr, number int) bool {
	a := address.As4()
	want := fmt.Sprintf("%02X%02X%02X%02X:%04X", a[3], a[2], a[1], a[0], number)
	for line := range strings.Lines(table) {
		if f := strings.Fields(line); len(f) > 2 && f[1] == want {
			return true
		}
	}
	return false
}

// clients reports the machines that appear.
type clients struct {
	u       *ui
	subnet  netip.Prefix
	names   map[frame.MAC]string
	known   map[frame.MAC]netip.Addr
	strange map[frame.MAC]bool // has an address from elsewhere
}

// maxClients bounds the memory a device making up addresses can use.
const maxClients = 1024

func newClients(u *ui, address netip.Prefix) *clients {
	return &clients{u: u, subnet: address.Masked(), names: map[frame.MAC]string{},
		known: map[frame.MAC]netip.Addr{}, strange: map[frame.MAC]bool{}}
}

func (c *clients) packet(p packet.Packet) {
	if len(c.names)+len(c.strange) > maxClients {
		return
	}
	if d, ok := frame.FrameDHCP(p.Frame); ok {
		switch {
		case p.Sent && d.Reply && d.Type == frame.DHCPAck && c.subnet.Contains(d.YourIP):
			if c.known[d.ClientMAC] == d.YourIP {
				return // renewed
			}
			c.known[d.ClientMAC] = d.YourIP
			name := ""
			if n := c.names[d.ClientMAC]; n != "" {
				name = ", " + n
			}
			c.u.doing("")
			c.u.say("%-15s  %s%s", d.YourIP, machine(d.ClientMAC), name)
		case !p.Sent && !d.Reply && d.Hostname != "":
			c.names[d.ClientMAC] = d.Hostname
		}
		return
	}
	if p.Sent || p.Type != frame.TypeARP {
		return
	}
	a, ok := frame.ParseARP(p.Payload)
	if !ok || !a.SenderIP.IsGlobalUnicast() || c.subnet.Contains(a.SenderIP) || c.strange[a.SenderMAC] {
		return
	}
	c.strange[a.SenderMAC] = true
	c.u.say("%s uses the address %s, which isn't from here. If it doesn't ask for a new one, 'crashcart find' reaches it.",
		machine(a.SenderMAC), a.SenderIP)
}

// ufwConf is replaced by tests.
var ufwConf = "/etc/ufw/ufw.conf"

// sayFirewall shows how to get the machine past a firewall on the laptop.
// NetworkManager only does so itself where it uses iptables too, as on Ubuntu,
// and not for what boot adds.
func sayFirewall(u *ui, p port.Port, subnet netip.Prefix, online bool) {
	var names, rules []string
	if b, err := os.ReadFile(ufwConf); err == nil && slices.Contains(strings.Split(string(b), "\n"), "ENABLED=yes") {
		names = append(names, "ufw")
		rules = append(rules, "INPUT -i %s -p udp --dport 67", "INPUT -i %s -s "+subnet.String())
	}
	// Docker drops what it doesn't know that the laptop forwards. That
	// outlives Docker itself, as docker0 does.
	if _, err := net.InterfaceByName("docker0"); err == nil && online {
		names = append(names, "Docker")
	}
	if len(names) == 0 {
		return
	}
	if online {
		rules = append(rules, "FORWARD -i %s -s "+subnet.String(), "FORWARD -o %s -d "+subnet.String())
	}
	var commands strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&commands, "\n  sudo iptables -I "+r+" -j ACCEPT", p.Name)
	}
	u.say("The firewall of %s may block the machine. If it gets no further, this lets it through until the next reboot; with -D instead of -I it ends that:%s",
		strings.Join(names, " or "), commands.String())
}
