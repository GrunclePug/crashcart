package where

import (
	"testing"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
	ft "github.com/grunclepug/crashcart/internal/frametest"
)

func report(t *testing.T, frames ...[]byte) Report {
	t.Helper()
	var r Report
	for _, b := range frames {
		f, ok := frame.Parse(b)
		if !ok {
			t.Fatal("bad test frame")
		}
		r.add(f, 7)
	}
	return r
}

func TestReport(t *testing.T) {
	lldp := ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 2, Name: "sw1"})
	r := report(t, lldp, ft.CDP(8, 30), lldp, ft.Tagged(40, ft.Asks()), ft.Tagged(9, ft.Asks()), ft.BPDU(),
		ft.Offer(7, ft.Machine), ft.Offer(7, ft.Machine), ft.Offer(8, ft.Machine))
	if len(r.Neighbors) != 1 || r.Neighbors[0].Name != "sw1" || r.Neighbors[0].VLAN != 30 || r.Neighbors[0].Port != "ge-0/0/7" {
		t.Errorf("neighbors: %+v", r.Neighbors)
	}
	if len(r.Tagged) != 2 || r.Tagged[0] != 9 || r.Tagged[1] != 40 || r.SpanningTree != ft.Switch {
		t.Errorf("tagged %v, spanning tree %v", r.Tagged, r.SpanningTree)
	}
	if len(r.Servers) != 1 {
		t.Errorf("servers: %+v", r.Servers)
	}
}

// TestMerge takes a device that says its MAC over LLDP, and more over CDP, for
// what the second says.
func TestMerge(t *testing.T) {
	r := report(t, ft.LLDP(ft.LLDPOptions{Bare: true}), ft.CDP(0, 1))
	if len(r.Neighbors) != 1 || !Switch(r.Neighbors[0]) {
		t.Errorf("got %+v", r.Neighbors)
	}
}

func TestRemaining(t *testing.T) {
	full := ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 2, VLAN: 20})
	noVLAN := ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 2})
	host := ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 7, VLAN: 20})
	offer := ft.Offer(7, ft.Machine)
	const s = time.Second
	tests := []struct {
		name           string
		frames         [][]byte
		elapsed, since time.Duration
		want           time.Duration
	}{
		{"silence", nil, 10 * s, 10 * s, 55 * s},
		{"silence to the end", nil, 65 * s, 65 * s, 0},
		{"everything known", [][]byte{full, offer}, 5 * s, s, 0},
		{"everything known just now", [][]byte{full, offer}, 5 * s, 0, s},
		{"no DHCP answer yet", [][]byte{full}, 5 * s, 2 * s, 3 * s},
		{"no DHCP answer", [][]byte{full}, 8 * s, 2 * s, 0},
		{"switch without VLAN", [][]byte{noVLAN, offer}, 5 * s, 2 * s, 30 * s},
		{"only a host", [][]byte{host, offer}, 5 * s, 2 * s, 60 * s},
	}
	for _, tt := range tests {
		r := report(t, tt.frames...)
		if got := r.remaining(tt.elapsed, tt.since); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}
