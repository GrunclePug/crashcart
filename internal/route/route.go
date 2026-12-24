// Package route reads the laptop's routes, and picks subnets and addresses
// that don't collide with them.
package route

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/grunclepug/crashcart/internal/frame"
)

// Route is an IPv4 route. Default routes have a zero-length Dst.
type Route struct {
	Dst     netip.Prefix
	Dev     string
	Gateway netip.Addr // invalid when the destination is on the link itself
	Local   bool       // one of the laptop's own addresses
	Link    bool       // a subnet the laptop has an address in
}

// Table is the laptop's IPv4 routes, from every routing table.
type Table []Route

// Load reads the routes with the ip command.
func Load(ctx context.Context) (Table, error) {
	out, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "show", "table", "all").Output()
	if err != nil {
		return nil, fmt.Errorf("read the routes: ip route: %w", err)
	}
	return parse(out)
}

func parse(out []byte) (Table, error) {
	var raw []struct {
		Dst, Dev, Gateway, Type, Scope, Protocol string
		Nexthops                                 []struct{ Dev, Gateway string }
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("read the routes: %w", err)
	}
	var t Table
	for _, r := range raw {
		if r.Type == "broadcast" {
			continue // inside a subnet that is listed too
		}
		route := Route{Dev: r.Dev, Local: r.Type == "local", Link: r.Scope == "link" && r.Protocol == "kernel"}
		switch {
		case r.Dst == "default":
			route.Dst = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		case strings.Contains(r.Dst, "/"):
			p, err := netip.ParsePrefix(r.Dst)
			if err != nil {
				return nil, fmt.Errorf("read the routes: %w", err)
			}
			route.Dst = p
		default:
			a, err := netip.ParseAddr(r.Dst)
			if err != nil {
				return nil, fmt.Errorf("read the routes: %w", err)
			}
			route.Dst = netip.PrefixFrom(a, 32)
		}
		route.Gateway, _ = netip.ParseAddr(r.Gateway)
		if len(r.Nexthops) == 0 {
			t = append(t, route)
		}
		for _, hop := range r.Nexthops {
			route.Dev = hop.Dev
			route.Gateway, _ = netip.ParseAddr(hop.Gateway)
			t = append(t, route)
		}
	}
	return t, nil
}

// catchAll is the length up to which a route counts as a default route: VPNs
// split theirs in two or more.
const catchAll = 7

// Overlaps returns a route to somewhere in p that isn't over dev, not counting
// default routes.
func (t Table) Overlaps(p netip.Prefix, dev string) (Route, bool) {
	for _, r := range t {
		if r.Dev != dev && r.Dst.Bits() > catchAll && r.Dst.Overlaps(p) {
			return r, true
		}
	}
	return Route{}, false
}

// OnlyOver reports whether there is a route to a over dev and none elsewhere,
// not counting default routes.
func (t Table) OnlyOver(a netip.Addr, dev string) bool {
	found := false
	for _, r := range t {
		if r.Dst.Bits() > catchAll && r.Dst.Contains(a) {
			if r.Dev != dev {
				return false
			}
			found = true
		}
	}
	return found
}

// Internet returns the interface of a default route that isn't dev.
func (t Table) Internet(dev string) (string, bool) {
	for _, r := range t {
		if r.Dst.Bits() == 0 && r.Dev != "" && r.Dev != dev {
			return r.Dev, true
		}
	}
	return "", false
}

// FreeSubnet picks a private /24 that no route touches.
func (t Table) FreeSubnet(dev string) (netip.Prefix, error) {
	for _, pool := range []string{"10.42.0.0/16", "172.29.0.0/16", "192.168.0.0/16"} {
		base := netip.MustParsePrefix(pool).Addr().As4()
		for i := range 256 {
			base[2] = byte(i)
			p := netip.PrefixFrom(netip.AddrFrom4(base), 24)
			if _, taken := t.Overlaps(p, dev); !taken {
				return p, nil
			}
		}
	}
	return netip.Prefix{}, errors.New("every private subnet is already routed somewhere (is a VPN taking them all?)")
}

// Networks returns the networks the laptop is on through its other physical
// ports, Wi-Fi above all: their subnets, and the gateways it uses there.
func (t Table) Networks(dev string) (subnets []netip.Prefix, gateways []netip.Addr) {
	for _, r := range t {
		if r.Dev == dev || !physical(r.Dev) {
			continue
		}
		if r.Link && r.Dst.Bits() > catchAll {
			subnets = append(subnets, r.Dst)
		}
		if r.Gateway.IsValid() && !slices.Contains(gateways, r.Gateway) {
			gateways = append(gateways, r.Gateway)
		}
	}
	return subnets, gateways
}

// On returns the subnets the laptop has an address in over dev.
func (t Table) On(dev string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range t {
		if r.Dev == dev && r.Link && r.Dst.Bits() > catchAll {
			out = append(out, r.Dst)
		}
	}
	return out
}

// physical is replaced by tests.
var physical = func(dev string) bool {
	if dev == "" || strings.Contains(dev, "/") {
		return false
	}
	_, err := os.Stat(filepath.Join("/sys/class/net", dev, "device"))
	return err == nil
}

// GatewayMACs returns the Ethernet addresses of the laptop's gateways on other
// ports, as far as the kernel knows them.
func GatewayMACs(ctx context.Context, gateways []netip.Addr, dev string) ([]frame.MAC, error) {
	out, err := exec.CommandContext(ctx, "ip", "-j", "-4", "neigh", "show").Output()
	if err != nil {
		return nil, fmt.Errorf("read the neighbours: ip neigh: %w", err)
	}
	return parseNeighbors(out, gateways, dev)
}

func parseNeighbors(out []byte, gateways []netip.Addr, dev string) ([]frame.MAC, error) {
	var raw []struct{ Dst, Dev, Lladdr string }
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("read the neighbours: %w", err)
	}
	var macs []frame.MAC
	for _, n := range raw {
		a, err := netip.ParseAddr(n.Dst)
		if err != nil || n.Dev == dev || !slices.Contains(gateways, a) {
			continue
		}
		var m frame.MAC
		if _, err := fmt.Sscanf(n.Lladdr, "%02x:%02x:%02x:%02x:%02x:%02x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]); err == nil {
			macs = append(macs, m)
		}
	}
	return macs, nil
}

// Near returns addresses for the laptop next to a device's, best first. The
// device's netmask is unknown, so they come from the smallest subnet around it
// that has room: they are then in its subnet whatever the mask is. The search
// ends at /24. .1 and .254 come last: the device may use one as its gateway.
func Near(device netip.Addr) []netip.Addr {
	d := device.As4()
	var out []netip.Addr
	for size := 4; size <= 256; size *= 2 {
		host := int(d[3])
		first := host &^ (size - 1)
		last := first + size - 1
		if host == first || host == last {
			continue // that would make it a network or broadcast address
		}
		for h := first + 1; h < last; h++ {
			a := d
			a[3] = byte(h)
			if c := netip.AddrFrom4(a); h != host && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	if out == nil { // .0 or .255, so the subnet is larger than that
		for h := 1; h < 255; h++ {
			a := d
			a[3] = byte(h)
			out = append(out, netip.AddrFrom4(a))
		}
	}
	slices.SortStableFunc(out, func(a, b netip.Addr) int { return cmp.Compare(gatewayLike(a), gatewayLike(b)) })
	return out
}

func gatewayLike(a netip.Addr) int {
	if last := a.As4()[3]; last == 1 || last == 254 {
		return 1
	}
	return 0
}

// private are the ranges that networks number themselves from.
var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
}

// Private reports whether all of p is outside the public internet.
func Private(p netip.Prefix) bool {
	return slices.ContainsFunc(private, func(b netip.Prefix) bool {
		return b.Bits() <= p.Bits() && b.Contains(p.Addr())
	})
}

// Default reports whether a default route goes over dev.
func (t Table) Default(dev string) bool {
	for _, r := range t {
		if r.Dst.Bits() == 0 && r.Dev == dev {
			return true
		}
	}
	return false
}
