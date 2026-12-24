package route

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/grunclepug/crashcart/internal/frame"
)

const sample = `[
{"dst":"default","gateway":"192.168.1.1","dev":"wlan0","protocol":"dhcp","metric":600,"flags":[]},
{"dst":"0.0.0.0/1","dev":"tun0","scope":"link","flags":[]},
{"dst":"10.0.0.0/8","dev":"tun0","scope":"link","flags":[]},
{"dst":"172.17.0.0/16","dev":"docker0","protocol":"kernel","scope":"link","prefsrc":"172.17.0.1","flags":["linkdown"]},
{"dst":"192.168.1.0/24","dev":"wlan0","protocol":"kernel","scope":"link","prefsrc":"192.168.1.5","metric":600,"flags":[]},
{"dst":"10.42.3.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"10.42.3.1","flags":[]},
{"type":"local","dst":"192.168.1.5","dev":"wlan0","table":"local","protocol":"kernel","scope":"host","flags":[]},
{"type":"broadcast","dst":"192.168.1.255","dev":"wlan0","table":"local","protocol":"kernel","scope":"link","flags":[]}]`

func table(t *testing.T, s string) Table {
	t.Helper()
	routes, err := parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return routes
}

func TestFreeSubnet(t *testing.T) {
	tests := []struct{ name, routes, want string }{
		{"no routes", `[]`, "10.42.0.0/24"},
		{"default route only", `[{"dst":"default","gateway":"192.168.1.1","dev":"wlan0"}]`, "10.42.0.0/24"},
		{"wifi in the first choice", `[{"dst":"10.42.0.0/23","dev":"wlan0"}]`, "10.42.2.0/24"},
		{"vpn over all of 10", sample, "172.29.0.0/24"},
		{"the port's own route doesn't count", `[{"dst":"10.42.0.0/24","dev":"eth0"}]`, "10.42.0.0/24"},
		{"one address in the way", `[{"type":"local","dst":"10.42.0.9","dev":"tun0"}]`, "10.42.1.0/24"},
		{"vpn over 10 and 172", `[{"dst":"10.0.0.0/8","dev":"t"},{"dst":"172.16.0.0/12","dev":"t"},{"dst":"192.168.0.0/24","dev":"w"}]`, "192.168.1.0/24"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := table(t, tt.routes).FreeSubnet("eth0")
			if err != nil || got.String() != tt.want {
				t.Errorf("got %v, %v; want %s", got, err, tt.want)
			}
		})
	}
	full := `[{"dst":"10.0.0.0/8","dev":"t"},{"dst":"172.16.0.0/12","dev":"t"},{"dst":"192.168.0.0/16","dev":"t"}]`
	if got, err := table(t, full).FreeSubnet("eth0"); err == nil {
		t.Errorf("got %v from a full table", got)
	}
}

func TestNetworks(t *testing.T) {
	old := physical
	physical = func(dev string) bool { return dev == "wlan0" || dev == "eth0" }
	defer func() { physical = old }()

	routes := table(t, sample)
	subnets, gateways := routes.Networks("eth0")
	if !slices.Equal(subnets, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}) ||
		!slices.Equal(gateways, []netip.Addr{netip.MustParseAddr("192.168.1.1")}) {
		t.Errorf("got %v, %v", subnets, gateways)
	}
	if got := routes.On("eth0"); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("10.42.3.0/24")}) {
		t.Errorf("on eth0: %v", got)
	}
	if dev, ok := routes.Internet("eth0"); !ok || dev != "wlan0" {
		t.Errorf("internet through %q, %v", dev, ok)
	}
	if dev, ok := routes.Internet("wlan0"); ok {
		t.Errorf("internet through %q", dev)
	}
}

func TestNexthops(t *testing.T) {
	routes := table(t, `[{"dst":"10.1.0.0/16","nexthops":[{"dev":"eth0","gateway":"192.0.2.1"},{"dev":"eth0","gateway":"192.0.2.2"}]}]`)
	if r, ok := routes.Overlaps(netip.MustParsePrefix("10.1.0.0/24"), "eth0"); ok || len(routes) != 2 {
		t.Errorf("overlaps %+v, routes %+v", r, routes)
	}
}

func TestOverlaps(t *testing.T) {
	routes := table(t, sample)
	if r, ok := routes.Overlaps(netip.MustParsePrefix("192.168.1.77/32"), "eth0"); !ok || r.Dev != "wlan0" {
		t.Errorf("got %+v, %v", r, ok)
	}
	if r, ok := routes.Overlaps(netip.MustParsePrefix("192.168.7.0/24"), "eth0"); ok {
		t.Errorf("got %+v", r)
	}
}

func TestOnlyOver(t *testing.T) {
	routes := table(t, sample)
	for a, want := range map[string]string{"10.42.3.53": "", "10.9.9.9": "tun0", "192.168.1.1": "wlan0", "192.0.2.53": ""} {
		for _, dev := range []string{"eth0", "tun0", "wlan0"} {
			if got := routes.OnlyOver(netip.MustParseAddr(a), dev); got != (dev == want) {
				t.Errorf("%s over %s: %v", a, dev, got)
			}
		}
	}
}

func TestParseNeighbors(t *testing.T) {
	out := `[{"dst":"192.168.1.1","dev":"wlan0","lladdr":"02:00:00:00:00:0a","state":["REACHABLE"]},
{"dst":"192.168.1.1","dev":"eth0","lladdr":"02:00:00:00:00:0b","state":["STALE"]},
{"dst":"192.168.1.9","dev":"wlan0","lladdr":"02:00:00:00:00:0c","state":["STALE"]},
{"dst":"192.168.1.1","dev":"wlan0","state":["FAILED"]}]`
	got, err := parseNeighbors([]byte(out), []netip.Addr{netip.MustParseAddr("192.168.1.1")}, "eth0")
	if err != nil || !slices.Equal(got, []frame.MAC{{2, 0, 0, 0, 0, 0x0a}}) {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestPrivate(t *testing.T) {
	for p, want := range map[string]bool{"10.0.0.0/8": true, "10.1.2.0/24": true, "172.31.0.0/24": true, "172.32.0.0/24": false,
		"192.168.0.0/16": true, "192.160.0.0/12": false, "169.254.0.0/16": true, "1.1.1.0/24": false} {
		if got := Private(netip.MustParsePrefix(p)); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

func TestNear(t *testing.T) {
	for device, want := range map[string]string{
		"192.168.1.1":   "192.168.1.2",   // a /30
		"192.168.1.2":   "192.168.1.3",   // .1 may be its gateway
		"192.168.1.20":  "192.168.1.17",  // first of a /30, so the /29 around it
		"192.168.1.254": "192.168.1.253", //
		"10.0.0.128":    "10.0.0.2",      // only a /24 has it in the middle
		"10.0.1.0":      "10.0.1.2",      // in a /23 or larger
		"10.0.0.255":    "10.0.0.2",
	} {
		got := Near(netip.MustParseAddr(device))
		n := 253
		if last := netip.MustParseAddr(device).As4()[3]; last == 0 || last == 255 {
			n = 254
		}
		if len(got) != n || got[0].String() != want {
			t.Errorf("%s: %d addresses, first %v, want %s", device, len(got), got[0], want)
		}
		if slices.Contains(got, netip.MustParseAddr(device)) {
			t.Errorf("%s: its own address is in the list", device)
		}
	}
}
