//go:build itest

// Package itest sends real packets over veth pairs, in a network namespace of
// its own. 'make itest' sets that up; the tests refuse to run anywhere else.
package itest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grunclepug/crashcart/internal/find"
	"github.com/grunclepug/crashcart/internal/frame"
	ft "github.com/grunclepug/crashcart/internal/frametest"
	"github.com/grunclepug/crashcart/internal/guard"
	"github.com/grunclepug/crashcart/internal/packet"
	"github.com/grunclepug/crashcart/internal/port"
	"github.com/grunclepug/crashcart/internal/serve"
	"github.com/grunclepug/crashcart/internal/where"
)

func TestMain(m *testing.M) {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		fmt.Fprintln(os.Stderr, "itest: not in a network namespace of its own; run it with 'make itest'")
		os.Exit(1)
	}
	for _, args := range [][]string{
		{"mount", "-t", "sysfs", "sysfs", "/sys"}, // this namespace's interfaces, not the machine's
		{"mount", "-t", "tmpfs", "tmpfs", "/run"}, // for ip netns
		{"ip", "link", "set", "lo", "up"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "itest: %v: %v\n%s", args, err, out)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func sh(t *testing.T, command string) {
	t.Helper()
	if out, err := exec.Command("sh", "-ec", command).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", command, err, out)
	}
}

func open(t *testing.T, name string) (*packet.Conn, port.Port) {
	t.Helper()
	p, err := port.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	f, err := packet.Open(p.Index)
	if err != nil {
		t.Fatal(err)
	}
	c, err := packet.New(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, p
}

var pairs atomic.Int32

// cable makes a veth pair and opens both ends: the laptop's port, and the far
// end the test plays a device on.
func cable(t *testing.T) (laptop *packet.Conn, p port.Port, far *packet.Conn, farName string) {
	t.Helper()
	n := pairs.Add(1)
	near, farName := fmt.Sprintf("port%d", n), fmt.Sprintf("far%d", n)
	sh(t, fmt.Sprintf("ip link add %s type veth peer name %s; ip link set %s up; ip link set %s up", near, farName, near, farName))
	t.Cleanup(func() { exec.Command("ip", "link", "del", near).Run() })
	far, _ = open(t, farName)
	laptop, p = open(t, near)
	return laptop, p, far, farName
}

// play answers frames that reach the far end, until the test ends.
func play(t *testing.T, far *packet.Conn, answer func(packet.Packet) []byte) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		far.Until(ctx, time.Now().Add(time.Minute), func(p packet.Packet) {
			if b := answer(p); !p.Sent && b != nil {
				far.Write(b)
			}
		})
	}()
	t.Cleanup(func() { cancel(); <-done })
}

// repeat sends a frame from the far end every 300 ms, until the test ends.
func repeat(t *testing.T, far *packet.Conn, b []byte) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			far.Write(b)
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
}

// log records what a session did, in order.
type log struct {
	mu     sync.Mutex
	events []string
	each   chan string
}

func (l *log) add(s string) {
	l.mu.Lock()
	l.events = append(l.events, s)
	l.mu.Unlock()
	l.each <- s
}

func (l *log) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

func (l *log) wait(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case got := <-l.each:
			if got == want {
				return
			}
		case <-timeout:
			t.Fatalf("no %q; got %v", want, l.all())
		}
	}
}

const (
	window  = 1500 * time.Millisecond
	recheck = 700 * time.Millisecond
)

func session(conn *packet.Conn, p port.Port) (*serve.Session, *log) {
	l := &log{each: make(chan string, 100)}
	names := map[serve.State]string{serve.Waiting: "waiting", serve.Checking: "checking", serve.Starting: "starting",
		serve.Serving: "serving", serve.Lost: "lost"}
	return &serve.Session{
		Conn: conn, Own: p.MAC, Window: window, Recheck: recheck, Link: p.Link,
		Guard: func(context.Context) (guard.Guard, error) {
			return guard.Guard{
				Subnets:  []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
				Gateways: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
			}, nil
		},
		Up:     func(context.Context) error { l.add("up"); return nil },
		Down:   func(context.Context) error { l.add("down"); return nil },
		Packet: func(packet.Packet) {},
		State:  func(s serve.State) { l.add(names[s]) },
	}, l
}

func offerAnswer(p packet.Packet) []byte {
	if d, ok := frame.FrameDHCP(p.Frame); ok && d.Type == frame.DHCPDiscover {
		return ft.Offer(d.XID, d.ClientMAC)
	}
	return nil
}

func TestGuardRefuses(t *testing.T) {
	send := func(b []byte) func(*testing.T, *packet.Conn) {
		return func(t *testing.T, far *packet.Conn) { repeat(t, far, b) }
	}
	tests := []struct {
		name string
		far  func(*testing.T, *packet.Conn)
		want string
	}{
		{"dhcp server", func(t *testing.T, far *packet.Conn) { play(t, far, offerAnswer) }, "DHCP server already answers"},
		{"lldp switch", send(ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 4, Name: "sw1"})), "sw1 announces itself over LLDP"},
		{"cdp switch", send(ft.CDP(8, 1)), "announces itself over CDP"},
		{"spanning tree", send(ft.BPDU()), "spanning tree"},
		{"tagged spanning tree", send(ft.Tagged(12, ft.BPDU())), "spanning tree"},
		{"wifi subnet", func(t *testing.T, far *packet.Conn) {
			repeat(t, far, ft.ARP(false, frame.Broadcast, ft.Machine, "192.168.1.40", "192.168.1.41"))
			repeat(t, far, ft.ARP(false, frame.Broadcast, ft.Server, "192.168.1.42", "192.168.1.41"))
		}, "already on their network"},
		{"silent wifi gateway", func(t *testing.T, far *packet.Conn) {
			play(t, far, func(p packet.Packet) []byte {
				if a, ok := frame.ParseARP(p.Payload); ok && a.TargetIP == netip.MustParseAddr("192.168.1.1") {
					return ft.ARP(true, a.SenderMAC, ft.Server, "192.168.1.1", "0.0.0.0")
				}
				return nil
			})
		}, "192.168.1.1, the gateway"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conn, p, far, _ := cable(t)
			tt.far(t, far)
			s, l := session(conn, p)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := s.Run(ctx)
			var refusal *serve.Refusal
			if !errors.As(err, &refusal) || !strings.Contains(refusal.Reason, tt.want) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
			if slices.Contains(l.all(), "up") {
				t.Errorf("it served: %v", l.all())
			}
		})
	}
}

// run starts a session and returns a function that waits for its end.
func run(t *testing.T, s *serve.Session) (stop context.CancelFunc, wait func() error) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	end := make(chan error, 1)
	go func() { end <- s.Run(ctx) }()
	return cancel, func() error {
		select {
		case err := <-end:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("the session didn't end")
			return nil
		}
	}
}

func TestServesQuietCable(t *testing.T) {
	t.Parallel()
	conn, p, far, _ := cable(t)
	repeat(t, far, ft.Asks()) // a machine waiting for an address isn't a reason to refuse
	s, l := session(conn, p)
	start := time.Now()
	stop, wait := run(t, s)
	l.wait(t, "serving")
	if d := time.Since(start); d < window {
		t.Errorf("served after %v, before the check was over", d)
	}
	stop()
	if err := wait(); !errors.Is(err, context.Canceled) {
		t.Errorf("ended with %v", err)
	}
	if want := []string{"waiting", "checking", "starting", "up", "serving", "down"}; !slices.Equal(l.all(), want) {
		t.Errorf("got %v, want %v", l.all(), want)
	}
}

func TestSignWhileServing(t *testing.T) {
	t.Parallel()
	conn, p, far, _ := cable(t)
	s, l := session(conn, p)
	_, wait := run(t, s)
	l.wait(t, "serving")
	far.Write(ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 4}))
	var refusal *serve.Refusal
	if err := wait(); !errors.As(err, &refusal) {
		t.Errorf("ended with %v", err)
	}
	if got := l.all(); got[len(got)-1] != "down" {
		t.Errorf("still serving: %v", got)
	}
}

func TestLinkLost(t *testing.T) {
	t.Parallel()
	conn, p, _, far := cable(t)
	sh(t, "echo 1 > /proc/sys/net/ipv6/conf/"+far+"/disable_ipv6") // silent, so never a known machine
	s, l := session(conn, p)
	stop, wait := run(t, s)
	l.wait(t, "serving")

	sh(t, "ip link set "+far+" down")
	cut := time.Now()
	l.wait(t, "down")
	if d := time.Since(cut); d > 500*time.Millisecond {
		t.Errorf("served for %v without a link", d)
	}
	l.wait(t, "waiting")
	sh(t, "ip link set "+far+" up")
	up := time.Now()
	l.wait(t, "serving")
	if d := time.Since(up); d < window {
		t.Errorf("served %v after the new link, without checking it", d)
	}

	// Too short to see by looking at the link alone.
	sh(t, "ip link set "+far+" down; ip link set "+far+" up")
	l.wait(t, "down")
	l.wait(t, "checking")

	stop()
	wait()
}

// TestKnownMachine loses the link to a machine that was served, which is
// checked for a shorter time, and then hears another one too.
func TestKnownMachine(t *testing.T) {
	t.Parallel()
	conn, p, distant, far := cable(t)
	sh(t, "echo 1 > /proc/sys/net/ipv6/conf/"+far+"/disable_ipv6")
	s, l := session(conn, p)
	stop, wait := run(t, s)
	l.wait(t, "serving")
	repeat(t, distant, ft.ARP(false, frame.Broadcast, ft.Machine, "10.42.0.9", "10.42.0.1"))
	time.Sleep(400 * time.Millisecond)

	relink := func(whileDown func()) time.Duration {
		sh(t, "ip link set "+far+" down")
		l.wait(t, "waiting")
		whileDown()
		sh(t, "ip link set "+far+" up")
		up := time.Now()
		l.wait(t, "serving")
		return time.Since(up)
	}
	if d := relink(func() {}); d < recheck-100*time.Millisecond || d > window-200*time.Millisecond {
		t.Errorf("a known machine was checked for %v", d)
	}
	if d := relink(func() {
		repeat(t, distant, ft.ARP(false, frame.Broadcast, ft.Server, "10.42.0.8", "10.42.0.1"))
	}); d < window {
		t.Errorf("a known machine and another one were checked for %v", d)
	}
	stop()
	wait()
}

// TestCannotStop fails to end serving when the link is lost: the session must
// end instead of meeting the next cable while it still serves.
func TestCannotStop(t *testing.T) {
	t.Parallel()
	conn, p, _, far := cable(t)
	s, l := session(conn, p)
	broken := errors.New("broken")
	s.Down = func(context.Context) error { l.add("down"); return broken }
	_, wait := run(t, s)
	l.wait(t, "serving")
	sh(t, "ip link set "+far+" down")
	if err := wait(); !errors.Is(err, broken) {
		t.Errorf("ended with %v", err)
	}
}

// TestFirstFrame hears a switch only once, right when the link is there.
func TestFirstFrame(t *testing.T) {
	t.Parallel()
	conn, p, distant, far := cable(t)
	sh(t, "ip link set "+far+" down")
	s, l := session(conn, p)
	_, wait := run(t, s)
	l.wait(t, "waiting")
	sh(t, "ip link set "+far+" up")
	for distant.Write(ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 1 << 2, Name: "sw1"})) != nil {
		time.Sleep(time.Millisecond) // not up yet
	}
	var refusal *serve.Refusal
	if err := wait(); !errors.As(err, &refusal) {
		t.Errorf("ended with %v", err)
	}
}

func TestStopWhileStarting(t *testing.T) {
	t.Parallel()
	conn, p, _, _ := cable(t)
	s, l := session(conn, p)
	s.Up = func(ctx context.Context) error {
		l.add("up")
		<-ctx.Done()
		return ctx.Err()
	}
	stop, wait := run(t, s)
	l.wait(t, "up")
	stop()
	if err := wait(); !errors.Is(err, context.Canceled) {
		t.Errorf("ended with %v", err)
	}
	if got := l.all(); got[len(got)-1] != "down" {
		t.Errorf("not cleaned up: %v", got)
	}
}

func TestProbeCannotRun(t *testing.T) {
	t.Parallel()
	conn, p, _, _ := cable(t)
	s, l := session(conn, p)
	s.Guard = func(context.Context) (guard.Guard, error) { return guard.Guard{}, errors.New("no routes") }
	_, wait := run(t, s)
	if err := wait(); err == nil || !strings.Contains(err.Error(), "nothing is served") {
		t.Errorf("ended with %v", err)
	}
	if slices.Contains(l.all(), "up") {
		t.Errorf("it served: %v", l.all())
	}
}

func collect(t *testing.T, c *packet.Conn, send func()) []packet.Packet {
	t.Helper()
	send()
	var got []packet.Packet
	if err := c.Until(context.Background(), time.Now().Add(300*time.Millisecond), func(p packet.Packet) {
		if !p.Sent && (p.Src == ft.Machine || p.Src == ft.Server || p.Src == ft.Switch) {
			got = append(got, p)
		}
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestFilter(t *testing.T) {
	t.Parallel()
	conn, p, far, _ := cable(t)
	datagram := func(from, to string) []byte {
		return ft.UDP(p.MAC, ft.Machine, netip.MustParseAddrPort(from), netip.MustParseAddrPort(to), []byte("x"))
	}
	keep := [][]byte{
		ft.LLDP(ft.LLDPOptions{}), ft.BPDU(), ft.CDP(8, 1), ft.Asks(), ft.Offer(1, p.MAC),
		ft.ARP(true, p.MAC, ft.Machine, "10.42.0.9", "10.42.0.1"),
		datagram("10.42.0.9:2070", "10.42.0.1:69"), datagram("10.42.0.1:67", "10.42.0.9:68"),
		datagram("192.168.1.4:999", "10.42.0.1:999"),
	}
	drop := [][]byte{
		datagram("10.42.0.9:4000", "10.42.0.1:443"), datagram("10.42.0.9:66", "10.42.0.1:70"),
		datagram("192.168.2.4:999", "10.42.0.1:999"), frame.PingAllNodes(ft.Machine)[:0],
	}
	send := func() {
		for i, b := range slices.Concat(keep, drop) {
			if len(b) == 0 {
				continue
			}
			if err := far.Write(b); err != nil {
				t.Fatalf("frame %d: %v", i, err)
			}
		}
	}
	if got := collect(t, conn, send); len(got) != len(keep)+3 {
		t.Errorf("without the filter: %d frames", len(got))
	}
	if err := conn.FilterServing([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}); err != nil {
		t.Fatal(err)
	}
	got := collect(t, conn, send)
	if len(got) != len(keep) {
		t.Errorf("with the filter: %d frames, want %d", len(got), len(keep))
	}
	if err := conn.Unfilter(); err != nil {
		t.Fatal(err)
	}
	if got := collect(t, conn, send); len(got) != len(keep)+3 {
		t.Errorf("after the filter: %d frames", len(got))
	}
}

func TestVLANTag(t *testing.T) {
	t.Parallel()
	conn, _, far, _ := cable(t)
	got := collect(t, conn, func() { far.Write(ft.Tagged(42, ft.Asks())) })
	if len(got) != 1 || got[0].VLAN != 42 || got[0].Type != frame.TypeIPv4 {
		t.Errorf("got %+v", got)
	}
}

func alwaysUp() (bool, error) { return true, nil }

func TestWhere(t *testing.T) {
	t.Parallel()
	conn, p, far, _ := cable(t)
	play(t, far, offerAnswer)
	repeat(t, far, ft.LLDP(ft.LLDPOptions{Roles: true, Enabled: 4, VLAN: 20, VLANName: "office", Name: "sw1"}))
	repeat(t, far, ft.Tagged(30, ft.Asks()))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	r, err := where.Watch(ctx, conn, p.MAC, alwaysUp, func(where.Report, time.Duration) {})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v with everything known", d)
	}
	if len(r.Neighbors) != 1 || r.Neighbors[0].VLANLabel() != "20 (office)" || !slices.Equal(r.Tagged, []int{30}) || len(r.Servers) != 1 {
		t.Errorf("got %+v", r)
	}
}

// device moves the far end of a new cable into a namespace of its own, with a
// real network stack, and runs setup there; $DEV is the interface.
func device(t *testing.T, setup string) (*packet.Conn, port.Port) {
	t.Helper()
	conn, p, farConn, far := cable(t)
	farConn.Close()
	ns := "ns-" + far
	sh(t, fmt.Sprintf("ip netns add %s; ip link set %s netns %s", ns, far, ns))
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
	cmd := exec.Command("ip", "netns", "exec", ns, "sh", "-ec", setup)
	cmd.Env = append(os.Environ(), "DEV="+far)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", setup, err, out)
	}
	for !func() bool { l, _ := p.Link(); return l.Up }() {
		time.Sleep(10 * time.Millisecond)
	}
	return conn, p
}

func search(t *testing.T, conn *packet.Conn, p port.Port, limit time.Duration) ([]find.Device, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	s := &find.Search{Conn: conn, Own: p.MAC, Up: alwaysUp, AsksDHCP: func(frame.MAC, string) {}, Progress: func(string) {}}
	return s.Run(ctx, nil)
}

func TestFind(t *testing.T) {
	quiet := "echo 1 > /proc/sys/net/ipv6/conf/$DEV/disable_ipv6; "
	tests := []struct {
		name, setup, want string
		atLeast, atMost   time.Duration
	}{
		{"silent, factory address", quiet + "ip addr add 192.168.88.1/24 dev $DEV; ip link set $DEV up", "192.168.88.1", 3 * time.Second, 6 * time.Second},
		{"silent, unusual address", quiet + "ip addr add 192.168.40.57/24 dev $DEV; ip link set $DEV up", "192.168.40.57", 5 * time.Second, 15 * time.Second},
		{"talkative", quiet + "ip addr add 10.77.3.9/16 dev $DEV; ip link set $DEV up; (for i in 1 2 3 4 5; do ping -c1 -W1 10.77.0.1; done >/dev/null 2>&1 &)", "10.77.3.9", 0, 4 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conn, p := device(t, tt.setup)
			start := time.Now()
			got, err := search(t, conn, p, 30*time.Second)
			took := time.Since(start)
			if err != nil || len(got) != 1 || got[0].Addr.String() != tt.want {
				t.Fatalf("got %+v, %v", got, err)
			}
			if took < tt.atLeast || took > tt.atMost {
				t.Errorf("took %v", took)
			}
			// The first choice next to it is the device's own address here.
			free, err := find.Free(context.Background(), conn, p.MAC, []netip.Addr{got[0].Addr, got[0].Addr.Next()})
			if err != nil || free != got[0].Addr.Next() {
				t.Errorf("free address %v, %v", free, err)
			}
		})
	}
}

func TestFindRouter(t *testing.T) {
	t.Parallel()
	conn, p, far, _ := cable(t)
	play(t, far, func(p packet.Packet) []byte {
		if a, ok := frame.ParseARP(p.Payload); ok && p.Type == frame.TypeARP && a.TargetIP == netip.MustParseAddr("192.0.2.1") {
			return ft.ARP(true, a.SenderMAC, ft.Server, "192.0.2.1", "0.0.0.0")
		}
		return offerAnswer(p)
	})
	got, err := search(t, conn, p, 10*time.Second)
	if err != nil || len(got) == 0 || got[0].Addr != netip.MustParseAddr("192.0.2.1") || got[0].Bits != 24 {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestFindLinkLocal(t *testing.T) {
	t.Parallel()
	conn, p := device(t, "echo 0 > /proc/sys/net/ipv6/conf/$DEV/disable_ipv6; ip link set $DEV up")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s := &find.Search{Conn: conn, Own: p.MAC, Up: alwaysUp, AsksDHCP: func(frame.MAC, string) {}, Progress: func(string) {}}
	var link find.Device
	s.Run(ctx, func(d find.Device) { link = d; cancel() })
	if !link.Link.IsLinkLocalUnicast() || link.Addr.IsValid() {
		t.Errorf("got %+v", link)
	}
}
