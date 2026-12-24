package rootside

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
	for i, want := range [][]string{
		{"tftp-root=/usr/share/ipxe\n", "tag:uefi,x86_64/ipxe.efi\n"},
		{"tftp-root=/usr/lib/ipxe\n", "tag:uefi,ipxe.efi\n"},
	} {
		got := dropIn(ipxes[i], netip.MustParseAddrPort("10.42.0.1:40000"))
		for _, want := range append(want, "dhcp-boot=tag:ipxe,http://10.42.0.1:40000/boot.ipxe\n", "dhcp-boot=tag:!ipxe,tag:bios,ipxe.pxe\n") {
			if !strings.Contains(got, want) {
				t.Errorf("no %q in\n%s", want, got)
			}
		}
	}
}

func TestFindIPXE(t *testing.T) {
	old := ipxes
	t.Cleanup(func() { ipxes = old })
	dir := t.TempDir()
	ipxes = []IPXE{{filepath.Join(dir, "a"), "ipxe.pxe", "x86_64/ipxe.efi"}, {filepath.Join(dir, "b"), "ipxe.pxe", "ipxe.efi"}}
	if got, err := FindIPXE(); err == nil {
		t.Errorf("found %+v", got)
	}
	for _, name := range []string{"a/ipxe.pxe", "b/ipxe.pxe", "b/ipxe.efi"} {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := FindIPXE(); err != nil || got != ipxes[1] { // a has no program for UEFI
		t.Errorf("got %+v, %v", got, err)
	}
}

// TestForwarding puts IP forwarding back after NetworkManager turned it on.
func TestForwarding(t *testing.T) {
	oldSysctls, oldDevices, oldPIDs, oldKept := sysctls, devices, pids, kept
	t.Cleanup(func() { sysctls, devices, pids, kept = oldSysctls, oldDevices, oldPIDs, oldKept })
	for _, tt := range []struct{ name, before, now, busy, want string }{
		{"off before", "all=0 default=0 eth0=0 virbr0=1", "all=1 default=1 eth0=1 virbr0=1", "virbr0 bridge", "all=0 dynaddr=0 redirects=1 virbr0=1"},
		{"a hotspot came up", "all=0 eth0=0 wlan0=0", "all=1 eth0=1 wlan0=1", "wlan0 shared", ""},
		{"its own is still there", "all=0 eth0=0 wlan0=0", "all=1 eth0=1 wlan0=1", "eth0 shared", "all=0 dynaddr=0 redirects=1"},
		{"on before", "all=1 eth0=1", "all=1 eth0=1", "", "dynaddr=0"},
		{"still off", "all=0 eth0=0", "all=0 eth0=1", "", "dynaddr=0"}, // only the port's: NetworkManager 1.54
		{"Docker came", "all=0 eth0=0", "all=1 eth0=1 docker0=1", "docker0 bridge", ""},
		{"a VPN came", "all=0 eth0=0", "all=1 eth0=1 tun0=1", "", "all=0 dynaddr=0 redirects=1"},
		{"an interface went", "all=0 eth0=0 usb0=1", "all=1 eth0=1", "", "all=0 dynaddr=0 redirects=1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sysctls, devices = filepath.Join(t.TempDir(), "ipv4"), t.TempDir()
			pids, kept = filepath.Join(devices, "nm-dnsmasq-%s.pid"), filepath.Join(devices, "kept")
			switch name, what, _ := strings.Cut(tt.busy, " "); what {
			case "bridge":
				if err := os.MkdirAll(filepath.Join(devices, name, "bridge"), 0o755); err != nil {
					t.Fatal(err)
				}
			case "shared":
				if err := os.WriteFile(fmt.Sprintf(pids, name), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write := func(setting, value string) {
				file := filepath.Join(sysctls, setting)
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					t.Fatal(err)
				}
				// The line end tells it from what restore writes.
				if err := os.WriteFile(file, []byte(value+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			state := func(settings, redirects, dynamic string) {
				os.RemoveAll(sysctls)
				for setting := range strings.FieldsSeq(settings) {
					name, value, _ := strings.Cut(setting, "=")
					write("conf/"+name+"/forwarding", value)
				}
				write("conf/all/accept_redirects", redirects)
				write("ip_dynaddr", dynamic)
			}
			state(tt.before, "1", "0")
			if err := keepForwarding("eth0"); err != nil || !Leftover() {
				t.Fatal(err)
			}
			state(tt.now, "0", "1")
			// A session after one that was killed doesn't know better.
			if err := keepForwarding("eth0"); err != nil {
				t.Fatal(err)
			}
			if err := restoreForwarding(); err != nil || Leftover() {
				t.Fatalf("%v, or the file is still there", err)
			}
			var wrote []string
			for setting, name := range map[string]string{"conf/all/accept_redirects": "redirects", "ip_dynaddr": "dynaddr"} {
				if b, _ := os.ReadFile(filepath.Join(sysctls, setting)); !strings.HasSuffix(string(b), "\n") {
					wrote = append(wrote, name+"="+string(b))
				}
			}
			files, _ := filepath.Glob(sysctls + "/conf/*/forwarding")
			for _, file := range files {
				if b, _ := os.ReadFile(file); !strings.HasSuffix(string(b), "\n") {
					wrote = append(wrote, filepath.Base(filepath.Dir(file))+"="+string(b))
				}
			}
			slices.Sort(wrote)
			if got := strings.Join(wrote, " "); got != tt.want {
				t.Errorf("wrote %q, want %q", got, tt.want)
			}
		})
	}
	kept = filepath.Join(t.TempDir(), "kept")
	if err := restoreForwarding(); err != nil {
		t.Errorf("nothing to put back: %v", err)
	}
	if err := os.WriteFile(kept, []byte("nonsense"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := restoreForwarding(); err == nil || Leftover() {
		t.Errorf("nonsense: %v, or it is still there", err)
	}
}

// TestHold takes no requests for a session without a drop-in, and ends with the
// user's side.
func TestHold(t *testing.T) {
	ours, theirs := net.Pipe()
	end := make(chan error, 1)
	go func() { end <- hold(theirs, "") }()
	ours.Close()
	if err := <-end; err != nil {
		t.Errorf("closed: %v", err)
	}
	ours, theirs = net.Pipe()
	defer ours.Close()
	go func() { end <- hold(theirs, "") }()
	ours.Write([]byte(askWrite + "\n"))
	if err := <-end; err == nil {
		t.Error("it took a request")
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
	env, err := filepath.EvalSymlinks("/usr/bin/env") // a link on Ubuntu 26.04
	if err != nil {
		t.Fatal(err)
	}
	if err := rootOwned(env); err != nil {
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
