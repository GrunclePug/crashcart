// Package record keeps what a session saw and said in a file, so that a failure
// on real hardware can be understood later. The format is pcapng: Wireshark
// shows the frames, and crashcart's messages between them.
package record

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
)

// The file stays small: a session can last for hours.
const (
	maxSize    = 16 << 20
	maxFrames  = 15 << 20 // of that, so that how the session ended still fits
	maxTraffic = 1000     // frames that are only the traffic of the machines
	snapLen    = 1 << 16
)

// The blocks of a pcapng file.
const (
	blockSection   = 0x0a0d0d0a
	blockInterface = 1
	blockJournal   = 9 // an entry of a systemd journal
	blockPacket    = 6
)

// Recorder writes one file. All methods work on a nil one, and do nothing.
type Recorder struct {
	open func() (io.Writer, error)

	mu      sync.Mutex
	w       io.Writer // nil until there is a port
	early   []byte    // what was recorded before
	size    int
	traffic int
	failed  bool
}

// New starts a recording, which program makes. Everything stays in memory
// until there is a port to record: a command that fails before that leaves no
// file.
func New(program string, open func() (io.Writer, error)) *Recorder {
	r := &Recorder{open: open}
	b := binary.LittleEndian.AppendUint32(nil, 0x1a2b3c4d) // tells the byte order
	b = binary.LittleEndian.AppendUint16(b, 1)             // version 1.0
	b = binary.LittleEndian.AppendUint16(b, 0)
	b = binary.LittleEndian.AppendUint64(b, ^uint64(0)) // the section's length: unknown
	r.write(blockSection, options(b, option{4, []byte(program)}), maxSize)
	return r
}

// Port opens the file. The frames that follow are from this port.
func (r *Recorder) Port(name, description string) {
	if r == nil {
		return
	}
	b := binary.LittleEndian.AppendUint16(nil, 1) // Ethernet
	b = binary.LittleEndian.AppendUint16(b, 0)
	b = binary.LittleEndian.AppendUint32(b, snapLen)
	// Timestamps count microseconds unless an option says otherwise.
	r.write(blockInterface, options(b, option{2, []byte(name)}, option{3, []byte(description)}), maxSize)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.w != nil {
		return
	}
	w, err := r.open()
	if err == nil {
		_, err = w.Write(r.early)
	}
	r.w, r.early, r.failed = w, nil, err != nil
}

// Frame records a frame. Of one that may be part of what somebody does over
// the cable, only the headers are kept.
func (r *Recorder) Frame(b []byte, sent bool) {
	if r == nil {
		return
	}
	n, whole := headers(b)
	if !whole {
		r.mu.Lock()
		r.traffic++
		enough := r.traffic > maxTraffic
		r.mu.Unlock()
		if enough {
			return
		}
	}
	kept := b[:min(n, snapLen)]
	now := uint64(time.Now().UnixMicro())
	out := binary.LittleEndian.AppendUint32(nil, 0) // the only port
	out = binary.LittleEndian.AppendUint32(out, uint32(now>>32))
	out = binary.LittleEndian.AppendUint32(out, uint32(now))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(kept)))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(b)))
	out = pad(append(out, kept...))
	direction := uint32(1) // in
	if sent {
		direction = 2
	}
	r.write(blockPacket, options(out, option{2, binary.LittleEndian.AppendUint32(nil, direction)}), maxFrames)
}

// headers returns the length of a frame's headers, or of the whole frame if
// crashcart learns from the contents: ARP, an announcement, DHCP, TFTP, or how IPv6
// machines and routers find each other.
func headers(b []byte) (n int, whole bool) {
	f, ok := frame.Parse(b)
	if !ok {
		return len(b), true
	}
	n = len(b) - len(f.Payload)
	switch f.Type {
	case 0, frame.TypeARP, frame.TypeLLDP, frame.TypeEAP:
		return len(b), true
	case frame.TypeIPv4, frame.TypeIPv6:
	default:
		return n, false
	}
	ip, ok := frame.ParseIP(f)
	if !ok {
		return n, false
	}
	udp, _ := frame.ParseUDP(ip)
	if f.Type == frame.TypeIPv6 && isDiscovery(ip) || isBoot(udp.SrcPort) || isBoot(udp.DstPort) {
		return len(b), true
	}
	if f.Type == frame.TypeIPv6 {
		n += 40
	} else {
		n += int(f.Payload[0]&0x0f) * 4
	}
	return n + min(8, len(ip.Payload)), false // with the ports; a later fragment has none
}

const redirect = 137

// isDiscovery is false for other ICMPv6, which may quote somebody's packet.
func isDiscovery(ip frame.IP) bool {
	if ip.Protocol != frame.ProtoICMPv6 || len(ip.Payload) == 0 {
		return false
	}
	kind := ip.Payload[0]
	return kind >= 130 && kind <= 143 && kind != redirect
}

func isBoot(port uint16) bool { return port >= 67 && port <= 69 }

// Say records a message.
func (r *Recorder) Say(format string, args ...any) {
	if r == nil {
		return
	}
	for line := range strings.Lines(fmt.Sprintf(format, args...)) {
		entry := fmt.Sprintf("__REALTIME_TIMESTAMP=%d\nSYSLOG_IDENTIFIER=crashcart\nMESSAGE=%s\n",
			time.Now().UnixMicro(), strings.TrimSuffix(line, "\n"))
		r.write(blockJournal, pad([]byte(entry)), maxSize)
	}
}

// write adds a block, if the file isn't longer than limit with it. A file that
// can't be written is no reason to stop a session, so an error only ends the
// recording.
func (r *Recorder) write(kind uint32, body []byte, limit int) {
	length := uint32(len(body) + 12)
	b := binary.LittleEndian.AppendUint32(nil, kind)
	b = binary.LittleEndian.AppendUint32(b, length)
	b = append(b, body...)
	b = binary.LittleEndian.AppendUint32(b, length)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed || r.size+len(b) > limit {
		return
	}
	r.size += len(b)
	if r.w == nil {
		r.early = append(r.early, b...)
		return
	}
	if _, err := r.w.Write(b); err != nil {
		r.failed = true
	}
}

type option struct {
	code  uint16
	value []byte
}

func options(b []byte, list ...option) []byte {
	for _, o := range list {
		b = binary.LittleEndian.AppendUint16(b, o.code)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(o.value)))
		b = pad(append(b, o.value...))
	}
	return append(b, 0, 0, 0, 0) // the end of the options
}

// pad fills up to a multiple of 4 bytes.
func pad(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}
