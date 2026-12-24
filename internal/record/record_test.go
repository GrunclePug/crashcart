package record

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grunclepug/crashcart/internal/frame"
	ft "github.com/grunclepug/crashcart/internal/frametest"
)

// chat is a frame that is only what the machine does.
func chat(size int) []byte {
	return ft.UDP(ft.Server, ft.Machine, netip.MustParseAddrPort("192.0.2.5:5000"), netip.MustParseAddrPort("192.0.2.1:443"),
		bytes.Repeat([]byte("secret "), size/7))
}

func TestRecording(t *testing.T) {
	file := recording(t)
	if strings.Contains(string(file), "secret") {
		t.Error("the recording has what the machine sent")
	}
}

// TestTcpdump has another program read it.
func TestTcpdump(t *testing.T) {
	if _, err := exec.LookPath("tcpdump"); err != nil {
		t.Skip("no tcpdump")
	}
	name := filepath.Join(t.TempDir(), "x.pcapng")
	if err := os.WriteFile(name, recording(t), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("tcpdump", "-n", "-r", name).CombinedOutput()
	if err != nil || strings.Count(string(out), "BOOTP/DHCP, Request") != 1 || !strings.Contains(string(out), "EAP") {
		t.Errorf("tcpdump: %v\n%s", err, out)
	}
}

// recording makes one with all there is in it, and reads it back.
func recording(t *testing.T) []byte {
	t.Helper()
	var file bytes.Buffer
	opened := 0
	r := New("crashcart 1", func() (io.Writer, error) { opened++; return &file, nil })
	r.Say("before")
	if opened != 0 {
		t.Error("the file is there before the port is")
	}
	r.Port("eth0", "r8169")
	discover := ft.Asks()
	r.Frame(discover, false)
	r.Say("two\nlines %d", 7)
	r.Frame(ft.EAP(1), true)
	r.Frame(chat(700), false)

	got, err := ft.Recording(file.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	want := []ft.Recorded{
		{Message: "before"}, {Frame: discover}, {Message: "two"}, {Message: "lines 7"},
		{Frame: ft.EAP(1), Sent: true}, {Frame: chat(700)[:42]},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries", len(got))
	}
	for i := range want {
		if !bytes.Equal(got[i].Frame, want[i].Frame) || got[i].Sent != want[i].Sent || got[i].Message != want[i].Message {
			t.Errorf("entry %d: %+v", i, got[i])
		}
	}
	return file.Bytes()
}

func TestHeaders(t *testing.T) {
	offer := ft.Offer(7, ft.Machine)
	copy(offer, ft.Machine[:]) // to one machine
	everyone := chat(700)
	copy(everyone, frame.Broadcast[:])
	ping := ft.RouterAdvert()
	talk, quote, elsewhere := bytes.Clone(ping), bytes.Clone(ping), bytes.Clone(ping)
	talk[20] = frame.ProtoUDP
	quote[54] = 1 // unreachable
	elsewhere[54] = redirect
	fragment := chat(70)
	fragment[21] = 1
	const all = -1
	for name, tt := range map[string]struct {
		frame []byte
		want  int
	}{
		"DHCP to everyone": {ft.Asks(), all}, "DHCP to one": {offer, all}, "ARP": {ft.ARP(true, ft.Machine, ft.Server, "192.0.2.1", "192.0.2.5"), all},
		"spanning tree": {ft.BPDU(), all}, "router": {ping, all}, "ICMPv6 error": {quote, 62}, "redirect": {elsewhere, 62}, "cut off": {[]byte{1, 2}, all},
		"traffic": {chat(70), 42}, "traffic to everyone": {everyone, 42}, "tagged traffic": {ft.Tagged(7, chat(70)), 46}, "IPv6 traffic": {talk, 62},
		"no more than headers": {chat(0), 42}, "the rest of a packet": {fragment, 34},
		"PPPoE": {ft.Ethernet(ft.Machine, ft.Server, 0x8864, chat(70)), 14}, "not really IP": {ft.Ethernet(ft.Machine, ft.Server, frame.TypeIPv4, chat(70)), 14},
	} {
		got, whole := headers(tt.frame)
		if whole != (tt.want == all) || whole && got != len(tt.frame) || !whole && got != tt.want {
			t.Errorf("%s: %d of %d, %v", name, got, len(tt.frame), whole)
		}
	}
}

// TestLimits keeps a long session's file small, and still says how it ended.
func TestLimits(t *testing.T) {
	var file bytes.Buffer
	r := New("crashcart 1", func() (io.Writer, error) { return &file, nil })
	r.Port("eth0", "")
	for range maxTraffic + 10 {
		r.Frame(chat(70), false)
	}
	got, err := ft.Recording(file.Bytes())
	if err != nil || len(got) != maxTraffic {
		t.Errorf("%d frames of traffic, %v", len(got), err)
	}
	big := ft.Ethernet(frame.Broadcast, ft.Machine, frame.TypeLLDP, make([]byte, 9000))
	for range 3000 {
		r.Frame(big, false)
	}
	r.Say("the end")
	got, err = ft.Recording(file.Bytes())
	if err != nil || file.Len() > maxSize || got[len(got)-1].Message != "the end" {
		t.Errorf("%d bytes, %v", file.Len(), err)
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("no space left") }

func TestNoFile(t *testing.T) {
	var none *Recorder
	none.Port("eth0", "")
	none.Frame(nil, false)
	none.Say("x")
	for _, open := range []func() (io.Writer, error){
		func() (io.Writer, error) { return nil, errors.New("read-only") },
		func() (io.Writer, error) { return broken{}, nil },
	} {
		r := New("crashcart 1", open)
		r.Port("eth0", "")
		r.Frame(ft.Asks(), false)
		r.Say("x")
	}
}
