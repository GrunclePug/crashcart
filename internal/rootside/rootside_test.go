package rootside

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/grunclepug/rig/execsys"
)

const channel = "crashcart-0123456789abcdef0123456789abcdef"

func TestRequests(t *testing.T) {
	args := func(op string, operands ...string) []string {
		out := []string{"-proto", "1", "-op", op}
		if len(operands) > 0 {
			out = append(append(out, "--"), operands...)
		}
		return out
	}
	tests := []struct {
		name string
		args []string
		err  string // empty if accepted
	}{
		{"socket", args("socket", "eth0", channel), ""},
		{"boot", args("boot", "eth0", channel, "10.42.0.1", "40000"), ""},
		{"clean", args("clean"), ""},
		{"no arguments", nil, "expected"},
		{"unknown operation", args("shell", "x"), "shell"},
		{"other protocol", []string{"-proto", "2", "-op", "clean"}, "2"},
		{"operands for clean", args("clean", "/etc/passwd"), "no extra arguments"},
		{"too few", args("socket", "eth0"), "takes 2"},
		{"too many", args("socket", "eth0", channel, "x"), "takes 2"},
		{"a path as the channel", args("socket", "eth0", "/tmp/socket"), "channel"},
		{"a short channel", args("socket", "eth0", "crashcart-1234"), "channel"},
		{"public address", args("boot", "eth0", channel, "8.8.8.8", "40000"), "private"},
		{"IPv6 address", args("boot", "eth0", channel, "fd00::1", "40000"), "private"},
		{"settings in the address", args("boot", "eth0", channel, "10.42.0.1\ndhcp-script=/tmp/x", "40000"), "private"},
		{"low port", args("boot", "eth0", channel, "10.42.0.1", "80"), "port"},
		{"settings in the port", args("boot", "eth0", channel, "10.42.0.1", "40000/x"), "port"},
		{"signed port", args("boot", "eth0", channel, "10.42.0.1", "+4000"), "port"},
		{"an option as an operand", args("socket", "-x", channel), "-x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd, err := grammar.Parse(tt.args)
			if err == nil {
				_, err = parseRequest(cmd)
			}
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Errorf("got %v, want %q", err, tt.err)
			}
		})
	}
	if _, err := parseRequest(execsys.Command{Op: opClean}); err != nil {
		t.Error(err)
	}
}

func TestDropIn(t *testing.T) {
	got := dropIn(netip.MustParseAddrPort("10.42.0.1:40000"))
	for _, want := range []string{
		"tftp-root=/usr/share/ipxe\n", "dhcp-boot=tag:ipxe,http://10.42.0.1:40000/boot.ipxe\n",
		"dhcp-boot=tag:!ipxe,tag:bios,ipxe.pxe\n", "dhcp-boot=tag:!ipxe,tag:uefi,x86_64/ipxe.efi\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
}

func TestRunNeedsRoot(t *testing.T) {
	if err := Run([]string{"-proto", "1", "-op", "clean"}); err == nil {
		t.Error("ran without root")
	}
}

// TestHandover passes a socket over a channel the way the root side does, with
// this user in the place of root.
func TestHandover(t *testing.T) {
	uid := uint32(os.Getuid())
	listen := func() *net.UnixListener {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + channel, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	hand := func(oob []byte) {
		c, err := dial(channel, uid)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		c.WriteMsgUnix([]byte{0}, oob, nil)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	l := listen()
	hand(syscall.UnixRights(int(w.Fd())))
	f, c, err := receive(l, uid)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := f.WriteString("through"); err != nil {
		t.Error(err)
	}
	f.Close()
	b := make([]byte, 7)
	if _, err := r.Read(b); err != nil || string(b) != "through" {
		t.Errorf("read %q, %v", b, err)
	}

	hand(nil)
	if _, _, err := receive(l, uid); err == nil || !strings.Contains(err.Error(), "no raw socket") {
		t.Errorf("without a socket: %v", err)
	}
	hand(syscall.UnixRights(int(w.Fd())))
	defer func(d time.Duration) { answerTimeout = d }(answerTimeout)
	answerTimeout = 100 * time.Millisecond
	if _, _, err := receive(l, uid+1); err == nil || !strings.Contains(err.Error(), "the root side didn't answer") {
		t.Errorf("another user: %v", err)
	}
	if _, err := dial(channel, uid+1); err == nil || !strings.Contains(err.Error(), "belongs to user") {
		t.Errorf("another user's channel: %v", err)
	}
	l.Close()
	if _, err := dial(channel, uid); err == nil {
		t.Error("connected to nothing")
	}
}

func TestRootOwned(t *testing.T) {
	if err := rootOwned("/usr/bin/env"); err != nil {
		t.Error(err)
	}
	mine := t.TempDir() + "/crashcart"
	if err := os.WriteFile(mine, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := rootOwned(mine); err == nil {
		t.Errorf("%s accepted", mine)
	}
}
