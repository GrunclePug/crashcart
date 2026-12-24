// Package where finds out what a cable leads to, without changing anything.
package where

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/packet"
)

// How long to wait. Switches announce themselves over LLDP every 30 seconds,
// and over CDP, the only one Cisco turns on by default, every 60.
const (
	dhcpWait = 8 * time.Second
	lldpWait = 35 * time.Second
	cdpWait  = 65 * time.Second
	settle   = time.Second // for a second announcement right after the first
)

// Report is what the cable gave away.
type Report struct {
	Neighbors    []frame.Neighbor // one per device
	SpanningTree frame.MAC        // who sends spanning tree frames, if anyone
	Tagged       []int            // VLANs with tagged frames on the cable
	Servers      []frame.DHCP     // one offer per DHCP server
}

// maxNeighbors bounds what a device that makes them up can print.
const maxNeighbors = 16

// Switch reports whether n may be a switch: it says so, or doesn't say.
func Switch(n frame.Neighbor) bool { return n.Bridge || !n.HasRoles && !n.Card }

// add takes in a frame and reports whether it told anything new.
func (r *Report) add(f frame.Frame, xid uint32) bool {
	news := false
	if f.VLAN != 0 && !slices.Contains(r.Tagged, f.VLAN) {
		r.Tagged = append(r.Tagged, f.VLAN)
		slices.Sort(r.Tagged)
		news = true
	}
	if frame.IsBPDU(f) && r.SpanningTree == (frame.MAC{}) {
		r.SpanningTree = f.Src
		news = true
	}
	if n, ok := frame.ParseNeighbor(f); ok {
		i := slices.IndexFunc(r.Neighbors, func(o frame.Neighbor) bool { return o.MAC == n.MAC })
		if i < 0 {
			if len(r.Neighbors) == maxNeighbors {
				return news
			}
			r.Neighbors = append(r.Neighbors, n)
			return true
		}
		merged := merge(r.Neighbors[i], n)
		news = news || merged != r.Neighbors[i]
		r.Neighbors[i] = merged
	}
	if d, ok := frame.FrameDHCP(f); ok && d.Reply && d.Type == frame.DHCPOffer && d.XID == xid && len(r.Servers) < maxNeighbors {
		if ip, ok := frame.ParseIP(f); ok && !d.Server.IsValid() {
			d.Server = ip.Src
		}
		if !slices.ContainsFunc(r.Servers, func(o frame.DHCP) bool { return o.Server == d.Server }) {
			r.Servers = append(r.Servers, d)
			news = true
		}
	}
	return news
}

// merge fills the gaps in a with what the same port says in b, which may be
// the other protocol.
func merge(a, b frame.Neighbor) frame.Neighbor {
	fill := func(to *string, from string) {
		if *to == "" {
			*to = from
		}
	}
	fill(&a.Name, b.Name)
	fill(&a.Description, b.Description)
	fill(&a.Port, b.Port)
	fill(&a.PortNote, b.PortNote)
	if a.VLAN == 0 {
		a.VLAN, a.VLANName = b.VLAN, b.VLANName
	}
	if !a.Address.IsValid() {
		a.Address = b.Address
	}
	a.HasRoles = a.HasRoles || b.HasRoles
	a.Bridge = a.Bridge || b.Bridge
	a.Card = a.Card && b.Card
	return a
}

// remaining returns how much longer it is worth waiting. since is the time
// since the report last changed.
func (r *Report) remaining(elapsed, since time.Duration) time.Duration {
	wait := cdpWait
	for _, n := range r.Neighbors {
		if !Switch(n) {
			continue
		}
		wait = min(wait, lldpWait)
		if n.Port != "" && n.VLAN != 0 {
			wait = min(wait, elapsed+settle-since)
		}
	}
	if len(r.Servers) == 0 {
		wait = max(wait, dhcpWait)
	}
	return max(0, wait-elapsed)
}

// Watch listens on conn, and asks for DHCP servers, until the report is
// complete or nothing more can be expected. progress is called about every
// second, and when there is news.
func Watch(ctx context.Context, conn *packet.Conn, own frame.MAC, up func() (bool, error), progress func(Report, time.Duration)) (Report, error) {
	if err := conn.Drain(); err != nil {
		return Report{}, err
	}
	frames, stop := conn.Frames()
	defer stop()

	var r Report
	xid := rand.Uint32()
	start := time.Now()
	news := start
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	discover := time.After(0)
	for tries := 0; ; {
		left := r.remaining(time.Since(start), time.Since(news))
		if left == 0 {
			return r, nil
		}
		select {
		case <-ctx.Done():
			return r, ctx.Err()
		case <-time.After(left):
		case <-discover:
			for _, b := range [][]byte{frame.Discover(own, xid), frame.Announce(own)} {
				if err := conn.Write(b); err != nil {
					return r, fmt.Errorf("ask for DHCP servers and switches: %w", err)
				}
			}
			if tries++; tries < 3 {
				discover = time.After(2 * time.Second)
			}
		case <-tick.C:
			ok, err := up()
			if err != nil {
				return r, err
			}
			if !ok {
				return r, packet.ErrDown
			}
			progress(r, time.Since(start))
		case f := <-frames:
			if f.Err != nil {
				return r, f.Err
			}
			if !f.Sent && r.add(f.Frame, xid) {
				news = time.Now()
				progress(r, time.Since(start))
			}
		}
	}
}
