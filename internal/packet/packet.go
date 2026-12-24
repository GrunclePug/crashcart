// Package packet reads and writes raw Ethernet frames on one network port.
package packet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/record"
)

// Not in the syscall package.
const (
	ethPAll       = 0x0003
	packetAuxdata = 8
	vlanValid     = 1 << 4 // tpacket_auxdata.tp_status: tp_vlan_tci holds a tag
)

func hostOrder(v uint16) uint16 {
	return binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, v))
}

// Open opens a raw socket that sees every frame on one port, in both
// directions. It needs CAP_NET_RAW. Everything after this works unprivileged,
// and that includes binding the socket to another port: whoever holds it could
// listen anywhere.
func Open(ifindex int) (*os.File, error) {
	if ifindex <= 0 {
		return nil, fmt.Errorf("open raw socket: invalid interface index %d", ifindex)
	}
	// Protocol 0 receives nothing until bind picks the port, so no frame from
	// another interface ever gets in.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open raw socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "packet")
	if err := setUp(fd, ifindex); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func setUp(fd, ifindex int) error {
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetAuxdata, 1); err != nil {
		return fmt.Errorf("raw socket: ask for VLAN tags: %w", err)
	}
	// Promiscuous mode covers the multicast groups LLDP, CDP and spanning
	// tree use, and frames for a machine this cable used to lead to. It ends
	// when the socket closes. This is struct packet_mreq.
	mreq := binary.NativeEndian.AppendUint32(nil, uint32(ifindex))
	mreq = binary.NativeEndian.AppendUint16(mreq, syscall.PACKET_MR_PROMISC)
	mreq = append(mreq, make([]byte, 10)...)
	if err := syscall.SetsockoptString(fd, syscall.SOL_PACKET, syscall.PACKET_ADD_MEMBERSHIP, string(mreq)); err != nil {
		return fmt.Errorf("raw socket: listen to all frames: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: hostOrder(ethPAll), Ifindex: ifindex}); err != nil {
		return fmt.Errorf("raw socket: bind to the port: %w", err)
	}
	return nil
}

// ErrDown means the port itself went down. The socket works again once the
// port is back up.
var ErrDown = errors.New("the link was lost")

// Packet is a frame seen on the port. Sent is true for one this laptop sent.
type Packet struct {
	frame.Frame
	Sent bool
}

// Conn is a raw socket from Open.
type Conn struct {
	// Recorder records every frame, if set.
	Recorder *record.Recorder

	f   *os.File
	raw syscall.RawConn
	buf []byte
	oob []byte
}

// New wraps a socket from Open, which it then owns.
func New(f *os.File) (*Conn, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	return &Conn{f: f, raw: raw, buf: make([]byte, 1<<16), oob: make([]byte, 256)}, nil
}

// Close closes the socket and ends a Read in progress.
func (c *Conn) Close() error { return c.f.Close() }

// Read returns the next well-formed frame. The packet owns its payload.
func (c *Conn) Read() (Packet, error) {
	for {
		var n, oobn int
		var from syscall.Sockaddr
		var err error
		if werr := c.raw.Read(func(fd uintptr) bool {
			n, oobn, _, from, err = syscall.Recvmsg(int(fd), c.buf, c.oob, 0)
			return err != syscall.EAGAIN
		}); werr != nil {
			return Packet{}, werr
		}
		switch err {
		case nil:
		case syscall.EINTR:
			continue
		case syscall.ENETDOWN:
			return Packet{}, ErrDown
		default:
			return Packet{}, fmt.Errorf("read from the port: %w", err)
		}
		b := append([]byte(nil), c.buf[:n]...)
		f, ok := frame.Parse(b)
		if !ok {
			continue
		}
		if tag := vlanTag(c.oob[:oobn]); tag != 0 {
			f.VLAN = tag // the kernel or the network card took it out of the frame
			b = slices.Concat(b[:12], []byte{0x81, 0x00, byte(tag >> 8), byte(tag)}, b[12:])
		}
		ll, _ := from.(*syscall.SockaddrLinklayer)
		sent := ll != nil && ll.Pkttype == syscall.PACKET_OUTGOING
		c.Recorder.Frame(b, sent)
		return Packet{Frame: f, Sent: sent}, nil
	}
}

// Drain drops the frames received so far.
func (c *Conn) Drain() error {
	var err error
	cerr := c.raw.Control(func(fd uintptr) {
		for err == nil || err == syscall.EINTR || err == syscall.ENETDOWN {
			_, _, _, _, err = syscall.Recvmsg(int(fd), c.buf, nil, syscall.MSG_DONTWAIT)
		}
	})
	if err == syscall.EAGAIN {
		err = nil
	}
	return errors.Join(cerr, err)
}

// vlanTag finds the VLAN ID in the auxiliary data of a frame.
func vlanTag(oob []byte) int {
	messages, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range messages {
		// struct tpacket_auxdata: tp_status is the first field, tp_vlan_tci at 16.
		if m.Header.Level == syscall.SOL_PACKET && m.Header.Type == packetAuxdata && len(m.Data) >= 20 &&
			binary.NativeEndian.Uint32(m.Data)&vlanValid != 0 {
			return int(binary.NativeEndian.Uint16(m.Data[16:]) & 0x0fff)
		}
	}
	return 0
}

// Write sends one frame. It reports ErrDown when the port is down.
func (c *Conn) Write(b []byte) error {
	c.f.SetWriteDeadline(time.Now().Add(time.Second))
	_, err := c.f.Write(b)
	if errors.Is(err, syscall.ENETDOWN) {
		return ErrDown
	}
	if err != nil {
		return fmt.Errorf("send on the port: %w", err)
	}
	c.Recorder.Frame(b, true) // the socket doesn't see what it sends itself
	return nil
}

// The kernel filter for serving. Instructions are struct sock_filter.
const (
	loadWord   = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
	loadHalf   = syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS
	loadByte   = syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS
	loadHalfX  = syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND
	headerLenX = syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH
	andConst   = syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K
	ifEqual    = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
	ifBits     = syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K
	ifAtLeast  = syscall.BPF_JMP | syscall.BPF_JGE | syscall.BPF_K
	ifMore     = syscall.BPF_JMP | syscall.BPF_JGT | syscall.BPF_K
	ret        = syscall.BPF_RET | syscall.BPF_K
)

// maxFilterNets bounds the filter: its jumps reach 255 instructions at most.
const maxFilterNets = 32

// servingFilter lets through what the guard and the display need while a
// machine is served, and drops the traffic being shared, which could be a
// gigabit per second: IP unicast, except DHCP, TFTP, ICMPv6 and anything from
// nets.
func servingFilter(nets []netip.Prefix) []syscall.SockFilter {
	const accept, drop = 1 << 16, 0
	p := []syscall.SockFilter{
		{Code: loadByte, K: 0},
		{Code: ifBits, K: 1, Jf: 1}, // broadcast and multicast
		{Code: ret, K: accept},
		{Code: loadHalf, K: 12},
		{Code: ifEqual, K: frame.TypeIPv6, Jf: 4},
		{Code: loadByte, K: 20}, // the next header
		{Code: ifEqual, K: frame.ProtoICMPv6, Jf: 1},
		{Code: ret, K: accept},
		{Code: ret, K: drop},
		{Code: ifEqual, K: frame.TypeIPv4, Jt: 1},
		{Code: ret, K: accept},
	}
	for _, n := range nets[:min(len(nets), maxFilterNets)] {
		if !n.Addr().Is4() {
			continue
		}
		a := n.Masked().Addr().As4()
		p = append(p,
			syscall.SockFilter{Code: loadWord, K: 26}, // the source address
			syscall.SockFilter{Code: andConst, K: ^uint32(0) << (32 - n.Bits())},
			syscall.SockFilter{Code: ifEqual, K: binary.BigEndian.Uint32(a[:]), Jf: 1},
			syscall.SockFilter{Code: ret, K: accept})
	}
	return append(p,
		syscall.SockFilter{Code: loadByte, K: 23},
		syscall.SockFilter{Code: ifEqual, K: frame.ProtoUDP, Jf: 9},
		syscall.SockFilter{Code: loadHalf, K: 20},
		syscall.SockFilter{Code: ifBits, K: 0x1fff, Jt: 7}, // a later fragment has no ports
		syscall.SockFilter{Code: headerLenX, K: 14},
		syscall.SockFilter{Code: loadHalfX, K: 14}, // the source port
		syscall.SockFilter{Code: ifAtLeast, K: 67, Jf: 1},
		syscall.SockFilter{Code: ifMore, K: 69, Jf: 4},
		syscall.SockFilter{Code: loadHalfX, K: 16}, // the destination port
		syscall.SockFilter{Code: ifAtLeast, K: 67, Jf: 1},
		syscall.SockFilter{Code: ifMore, K: 69, Jf: 1},
		syscall.SockFilter{Code: ret, K: drop},
		syscall.SockFilter{Code: ret, K: accept})
}

// FilterServing makes the kernel drop the shared traffic itself. Frames from
// nets still come through.
func (c *Conn) FilterServing(nets []netip.Prefix) error {
	var err error
	cerr := c.raw.Control(func(fd uintptr) {
		//lint:ignore SA1019 The replacement is a third-party module, for what is one setsockopt.
		err = syscall.AttachLsf(int(fd), servingFilter(nets))
	})
	if err := errors.Join(cerr, err); err != nil {
		return fmt.Errorf("filter the port's traffic: %w", err)
	}
	return nil
}

// Unfilter lets every frame through again.
func (c *Conn) Unfilter() error {
	var err error
	cerr := c.raw.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_DETACH_FILTER, 0)
	})
	if errors.Is(err, syscall.ENOENT) { // there was no filter
		err = nil
	}
	if err := errors.Join(cerr, err); err != nil {
		return fmt.Errorf("stop filtering the port's traffic: %w", err)
	}
	return nil
}

// Event is a frame, or an error while waiting for one.
type Event struct {
	Packet
	Err error
}

// Frames passes on frames until stop is called, which returns once nothing
// reads from the socket anymore. After ErrDown it goes on; any other error is
// the last event.
func (c *Conn) Frames() (frames <-chan Event, stop func()) {
	events, done, ended := make(chan Event, 256), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			p, err := c.Read()
			select {
			case events <- Event{p, err}:
			case <-done:
				return
			}
			if err != nil && !errors.Is(err, ErrDown) {
				return
			}
		}
	}()
	return events, func() {
		close(done)
		c.f.SetReadDeadline(time.Unix(1, 0)) // ends a read in progress
		<-ended
		c.f.SetReadDeadline(time.Time{})
	}
}

// Until reads frames until the deadline, ctx or an error.
func (c *Conn) Until(ctx context.Context, deadline time.Time, each func(Packet)) error {
	c.f.SetReadDeadline(deadline)
	defer c.f.SetReadDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { c.f.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	for {
		p, err := c.Read()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err != nil {
			return err
		}
		each(p)
	}
}
