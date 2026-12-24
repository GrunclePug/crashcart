package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/port"
	"github.com/grunclepug/crashcart/internal/rootside"
	"github.com/grunclepug/crashcart/internal/where"
)

// whereAmI is 'crashcart where'.
func whereAmI(ctx context.Context, u *ui, iface string, _ []string) error {
	if err := needs(sudo); err != nil {
		return err
	}
	p, err := port.Pick(iface)
	if err != nil {
		return err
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
	if err := waitForLink(ctx, u, p); err != nil {
		return err
	}
	u.say("%s", linkName(p))

	r, err := where.Watch(ctx, conn, p.MAC, linkUp(p), func(r where.Report, elapsed time.Duration) {
		u.doing("%s", listening(r, elapsed))
	})
	u.doing("")
	if err != nil && ctx.Err() == nil {
		return err
	}
	for _, line := range describe(r) { // Ctrl-C shows what there is so far
		u.say("%s", line)
	}
	return nil
}

// listening is the status line: how long it has been, and what is known.
func listening(r where.Report, elapsed time.Duration) string {
	s := fmt.Sprintf("Listening, %v", elapsed.Round(time.Second))
	for _, n := range r.Neighbors {
		s += fmt.Sprintf("; heard %s", n.Name)
	}
	if len(r.Neighbors) == 0 {
		s += "; switches announce themselves every 30 to 60 s"
	}
	return s + "."
}

// describe turns a report into lines.
func describe(r where.Report) []string {
	var out []string
	add := func(label, format string, args ...any) {
		if v := strings.TrimSpace(fmt.Sprintf(format, args...)); v != "" {
			out = append(out, fmt.Sprintf("%-9s %s", label, v))
		}
	}
	optional := func(s string) string {
		if s == "" {
			return ""
		}
		return " (" + s + ")"
	}

	switches := 0
	for _, n := range r.Neighbors {
		label := "Device"
		if where.Switch(n) {
			label = "Switch"
			switches++
		}
		add(label, "%s%s", n.Name, optional(n.Description))
		add("Port", "%s%s", n.Port, optional(n.PortNote))
		add("VLAN", "%s", n.VLANLabel())
		if n.Address.IsValid() {
			add("Managed", "%s", n.Address)
		}
	}
	if switches == 0 {
		if r.SpanningTree != (frame.MAC{}) {
			add("Switch", "%s sends spanning tree frames, but doesn't announce its name or port", machine(r.SpanningTree))
		} else {
			add("Switch", "none announced itself: it may not be a managed one, or not a switch at all")
		}
	}
	if len(r.Tagged) > 0 {
		add("Tagged", "VLAN %s", strings.Trim(strings.ReplaceAll(fmt.Sprint(r.Tagged), " ", ", "), "[]"))
	}
	for _, d := range r.Servers {
		s := d.Server.String()
		if subnet, ok := d.Subnet(); ok {
			s += fmt.Sprintf(" gives out addresses in %s", subnet)
		}
		if d.Router.IsValid() {
			s += fmt.Sprintf(", gateway %s", d.Router)
		}
		if d.DNS.IsValid() {
			s += fmt.Sprintf(", DNS %s", d.DNS)
		}
		add("DHCP", "%s", s)
	}
	if len(r.Servers) == 0 {
		add("DHCP", "no server answered")
	}
	return out
}
