package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/grunclepug/rig/teststub"

	"github.com/grunclepug/crashcart/internal/frame"
	ft "github.com/grunclepug/crashcart/internal/frametest"
	"github.com/grunclepug/crashcart/internal/netboot"
	"github.com/grunclepug/crashcart/internal/packet"
	"github.com/grunclepug/crashcart/internal/port"
	"github.com/grunclepug/crashcart/internal/route"
	"github.com/grunclepug/crashcart/internal/serve"
	"github.com/grunclepug/crashcart/internal/where"
)

func TestArguments(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string // in the error
	}{
		{nil, "which command"},
		{[]string{"serve"}, `unknown command "serve"`},
		{[]string{"share", "extra"}, `unexpected argument "extra"`},
		{[]string{"boot", "a.iso", "b.iso"}, `unexpected argument "b.iso"`},
		{[]string{"share", "--force"}, "force"},
		{[]string{"--iface", "eth0", "share"}, "unknown command"},
	} {
		err := run(context.Background(), tt.args, "1", &ui{out: &bytes.Buffer{}})
		var wrong usageError
		if !errors.As(err, &wrong) || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%v: got %v", tt.args, err)
		}
	}
}

func TestNeeds(t *testing.T) {
	oldBin, oldRelease := sbin, osRelease
	t.Cleanup(func() { sbin, osRelease = oldBin, oldRelease })
	sbin, osRelease = t.TempDir(), filepath.Join(t.TempDir(), "os-release")
	e := teststub.New(t)
	e.WriteExit("nmcli", 0, "", "")
	e.IsolatePATH()
	if err := needs(nmcli, sudo); err == nil || !strings.HasSuffix(err.Error(), "as root with: pacman -S --needed sudo") {
		t.Errorf("without sudo: got %v", err)
	}
	e.WriteExit("sudo", 0, "", "")
	for release, want := range map[string]string{
		"ID=arch\n": "sudo pacman -S --needed dnsmasq nftables libarchive",
		"PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n": "sudo apt install dnsmasq-base nftables libarchive-tools",
		"ID=ubuntu\nID_LIKE=debian\n":                               "sudo apt install dnsmasq-base iptables libarchive-tools",
		"ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n":                 "sudo apt install dnsmasq-base iptables libarchive-tools",
	} {
		if err := os.WriteFile(osRelease, []byte(release), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := needs(nmcli); err != nil {
			t.Error(err)
		}
		if err := needs(nmcli, dnsmasq, firewall(), bsdtar); err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%q: got %v", release, err)
		}
	}
	// Outside a Debian user's PATH.
	if err := os.WriteFile(filepath.Join(sbin, "dnsmasq"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := needs(nmcli, dnsmasq); err != nil {
		t.Error(err)
	}
}

func TestOnlyCancelled(t *testing.T) {
	broken := errors.New("broken")
	for _, tt := range []struct {
		err  error
		want bool
	}{
		{context.Canceled, true},
		{fmt.Errorf("sudo: %w", context.Canceled), true},
		{errors.Join(context.Canceled, nil), true},
		{errors.Join(context.Canceled, broken), false},
		{errors.Join(errors.Join(context.Canceled, broken), nil), false},
		{broken, false},
	} {
		if got := onlyCancelled(tt.err); got != tt.want {
			t.Errorf("%v: got %v", tt.err, got)
		}
	}
}

func TestUI(t *testing.T) {
	var b bytes.Buffer
	u := &ui{out: &b, live: true}
	u.doing("working")
	u.say("one %d", 1)
	u.doing("")
	u.doing("")
	const status, erase = "\x1b[?7lworking\x1b[?7h", "\r\x1b[K"
	if want := status + erase + "one 1\n" + status + erase; b.String() != want {
		t.Errorf("got  %q\nwant %q", b.String(), want)
	}
	b.Reset()
	u = &ui{out: &b}
	u.doing("working")
	u.say("done")
	if b.String() != "done\n" {
		t.Errorf("not a terminal: %q", b.String())
	}
}

func TestFirewall(t *testing.T) {
	defer func(old string) { ufwConf = old }(ufwConf)
	ufwConf = filepath.Join(t.TempDir(), "ufw.conf")
	say := func() string {
		var b bytes.Buffer
		sayFirewall(&ui{out: &b}, port.Port{Name: "eth0"}, netip.MustParsePrefix("10.42.0.0/24"), true)
		return b.String()
	}
	const input = "\n  sudo iptables -I INPUT -i eth0 -s 10.42.0.0/24 -j ACCEPT\n"
	if err := os.WriteFile(ufwConf, []byte("# ENABLED=yes\nENABLED=no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := say(); strings.Contains(got, "ufw") {
		t.Errorf("ufw is off: %q", got)
	}
	if err := os.WriteFile(ufwConf, []byte("# comment\nENABLED=yes\nLOGLEVEL=low\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := say(); !strings.Contains(got, "ufw") || !strings.Contains(got, input) {
		t.Errorf("ufw is on: %q", got)
	}
}

func TestUDPOpen(t *testing.T) {
	const table = `   sl  local_address rem_address   st tx_queue rx_queue
  100: 01002A0A:0035 00000000:0000 07 00000000:00000000
  101: 00000000:0043 00000000:0000 07 00000000:00000000
  102: 03002A0A:0035 01002A0A:0045 01 00000000:00000000
`
	a := netip.MustParseAddr("10.42.0.1")
	if !udpOpen(table, a, 53) || udpOpen(table, a, 69) || udpOpen(table, a.Next(), 53) {
		t.Error("misread the table")
	}
}

func receive(t *testing.T, sent bool, b []byte) packet.Packet {
	t.Helper()
	f, ok := frame.Parse(b)
	if !ok {
		t.Fatal("bad test frame")
	}
	return packet.Packet{Frame: f, Sent: sent}
}

func TestClients(t *testing.T) {
	var b bytes.Buffer
	c := newClients(&ui{out: &b}, netip.MustParsePrefix("10.42.0.1/24"))
	asks := receive(t, false, ft.Asks(ft.Option{Code: 12, Value: []byte("web1")}))
	ack := ft.Offer(1, ft.Machine)
	ack = bytes.Replace(ack, []byte{53, 1, frame.DHCPOffer}, []byte{53, 1, frame.DHCPAck}, 1)
	ack = bytes.Replace(ack, []byte{192, 0, 2, 77}, []byte{10, 42, 0, 77}, 1)

	c.packet(asks)
	c.packet(receive(t, false, ack)) // not from this laptop
	c.packet(receive(t, true, ft.Offer(1, ft.Machine)))
	if b.Len() != 0 {
		t.Errorf("printed %q too early", b.String())
	}
	c.packet(receive(t, true, ack))
	c.packet(receive(t, true, ack)) // a renewal
	fixed := receive(t, false, ft.ARP(false, frame.Broadcast, ft.Server, "192.0.2.5", "192.0.2.1"))
	c.packet(fixed)
	c.packet(fixed)
	c.packet(receive(t, false, ft.ARP(false, frame.Broadcast, ft.Machine, "10.42.0.77", "10.42.0.1")))
	want := "10.42.0.77       02:00:00:00:00:53 (private address), web1\n" +
		"02:00:00:00:00:52 (private address) uses the address 192.0.2.5, which isn't from here. If it doesn't ask for a new one, 'crashcart find' reaches it.\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

// TestNewLink reports a machine that gets the same address again after a link
// loss, and stops saying that it is waited for.
func TestNewLink(t *testing.T) {
	var b bytes.Buffer
	u := &ui{out: &b, live: true}
	c := newClients(u, netip.MustParsePrefix("10.42.0.1/24"))
	s := serving(u, port.Port{Name: "lo"}, nil, netip.MustParsePrefix("10.42.0.1/24"), nil, c, nil)
	ack := ft.Offer(1, ft.Machine)
	ack = bytes.Replace(ack, []byte{53, 1, frame.DHCPOffer}, []byte{53, 1, frame.DHCPAck}, 1)
	ack = bytes.Replace(ack, []byte{192, 0, 2, 77}, []byte{10, 42, 0, 77}, 1)
	for range 2 {
		s.State(serve.Starting)
		s.State(serve.Serving)
		if u.status == "" {
			t.Error("no status while waiting")
		}
		s.Packet(receive(t, true, ack))
		if u.status != "" {
			t.Errorf("status %q", u.status)
		}
		s.State(serve.Lost)
	}
	s.State(serve.Starting)
	s.Packet(receive(t, true, ack)) // before serving was reported
	s.State(serve.Serving)
	if u.status != "" {
		t.Errorf("status %q after a quick machine", u.status)
	}
	if n := strings.Count(b.String(), "10.42.0.77 "); n != 3 {
		t.Errorf("%d reports in %q", n, b.String())
	}
}

func TestStages(t *testing.T) {
	var b bytes.Buffer
	s := &stages{u: &ui{out: &b}, seen: map[string]bool{}}
	firmware := func(arch byte, more ...ft.Option) packet.Packet {
		return receive(t, false, ft.Asks(append(more, ft.Option{Code: 60, Value: []byte("PXEClient:Arch:0000")},
			ft.Option{Code: 93, Value: []byte{0, arch}})...))
	}
	s.packet(firmware(7))
	s.packet(firmware(7))
	s.packet(firmware(0, ft.Option{Code: 175, Value: []byte{1}})) // iPXE itself
	s.packet(receive(t, false, ft.Asks()))
	s.packet(firmware(11))
	s.u.live = true
	s.report(netboot.Stage{Done: 5, Total: 10})
	if !strings.Contains(s.u.status, "50% of") {
		t.Errorf("status %q", s.u.status)
	}
	s.report(netboot.Stage{Done: 10, Total: 10})
	if s.u.live = false; s.u.status != "" {
		t.Errorf("status %q", s.u.status)
	}
	got := strings.Split(strings.TrimSpace(strings.SplitN(b.String(), "\x1b", 2)[0]), "\n")
	if len(got) != 2 || !strings.HasSuffix(got[0], "from the network: UEFI.") || !strings.Contains(got[1], "unsupported firmware (type 11)") {
		t.Errorf("got %q", got)
	}
}

func TestDescribe(t *testing.T) {
	sw := frame.Neighbor{Protocol: "LLDP", Name: "sw1", Description: "Switch OS 1", Port: "ge7", PortNote: "desk 4",
		VLAN: 20, VLANName: "office", Address: netip.MustParseAddr("192.0.2.9"), HasRoles: true, Bridge: true}
	f, _ := frame.Parse(ft.Offer(1, ft.Machine))
	offer, _ := frame.FrameDHCP(f)
	for _, tt := range []struct {
		name string
		in   where.Report
		want []string
	}{
		{"everything", where.Report{Neighbors: []frame.Neighbor{sw}, Tagged: []int{30, 40}, Servers: []frame.DHCP{offer}}, []string{
			"Switch    sw1 (Switch OS 1)", "Port      ge7 (desk 4)", "VLAN      20 (office)", "Managed   192.0.2.9",
			"Tagged    VLAN 30, 40", "DHCP      192.0.2.1 gives out addresses in 192.0.2.0/24, gateway 192.0.2.1, DNS 192.0.2.1"}},
		{"nothing", where.Report{}, []string{
			"Switch    none announced itself: it may not be a managed one, or not a switch at all", "DHCP      no server answered"}},
		{"only a host", where.Report{Neighbors: []frame.Neighbor{{Name: "pc", Port: "eth0", HasRoles: true}}, SpanningTree: ft.Switch}, []string{
			"Device    pc", "Port      eth0",
			"Switch    02:00:00:00:00:51 (private address) sends spanning tree frames, but doesn't announce its name or port",
			"DHCP      no server answered"}},
	} {
		if got := describe(tt.in); !slices.Equal(got, tt.want) {
			t.Errorf("%s:\n%s", tt.name, strings.Join(got, "\n"))
		}
	}
}

// TestRecordings keeps the last sessions that had a port, and says where.
func TestRecordings(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	dir := filepath.Join(state, "crashcart", "recordings")
	u := &ui{out: io.Discard}
	u.startRecording("1.2.3", []string{"boot", "x.iso"})
	u.say("too early")
	if said := u.endRecording(errors.New("no port")); said != "" || u.recFile != nil {
		t.Errorf("no port, but %q", said)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := []string{"where-20200101-000000.pcapng", "boot-20210101-000000.pcapng", "mine.pcapng"}
	for i := range maxRecordings - 1 {
		old = append(old, fmt.Sprintf("find-2022010%d-000000.pcapng", i+1))
	}
	for _, name := range old {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	u = &ui{out: io.Discard}
	u.startRecording("1.2.3", []string{"boot", "x.iso"})
	u.say("before the port")
	u.rec.Port("eth0", "")
	for i := range 3 {
		u.doing("%d%%", i)
	}
	said := u.endRecording(errors.New("it broke"))
	files, _ := filepath.Glob(dir + "/*")
	if len(files) != maxRecordings+1 || strings.Contains(strings.Join(files, " "), "-2020") || strings.Contains(strings.Join(files, " "), "-2021") {
		t.Errorf("left: %q", files)
	}
	if !strings.Contains(said, u.recFile.Name()) {
		t.Errorf("said %q", said)
	}
	b, err := os.ReadFile(u.recFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ft.Recording(b)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Message)
	}
	if len(got) != 5 || got[0] != "crashcart 1.2.3 boot x.iso" || !strings.Contains(got[1], "Linux ") ||
		got[2] != "before the port" || got[3] != "0%" || got[4] != "Ended: it broke" {
		t.Errorf("recorded %q", got)
	}
}

func TestPickSource(t *testing.T) {
	dir := t.TempDir()
	iso := filepath.Join(dir, "my.iso")
	if err := os.WriteFile(iso, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for what, want := range map[string]string{
		"arch": "", "memtest": "", "debian": "", iso: "", dir: "is not a file", dir + "/no.iso": "is not arch, memtest, debian or the path of an ISO",
	} {
		from, err := pickSource(what)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", what, err)
		}
		if err == nil && (from.get == nil || len(from.tools) == 0) {
			t.Errorf("%s: %+v", what, from)
		}
	}
}

// TestLogIn has nothing to log in to without a session.
func TestLogIn(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	e := teststub.New(t)
	e.WriteExit("ssh-keygen", 0, "", "")
	e.PrependPATH()
	err := run(t.Context(), []string{"shell", "--iface", "x"}, "1", &ui{out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "no machine to log in to") {
		t.Errorf("got %v", err)
	}
}

// TestCleanUp brings the old connection back only if a killed session's
// profile was still there. lo stands in for the port, as it has a link.
func TestCleanUp(t *testing.T) {
	for _, tt := range []struct {
		name, profiles string
		found, restore bool
	}{
		{"killed", "UUID:1111\nNAME:crashcart\nFILENAME:/run/NetworkManager/system-connections/crashcart.nmconnection", true, true},
		{"rebooted since", "UUID:2222\nNAME:Office\nFILENAME:/etc/NetworkManager/system-connections/Office.nmconnection", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := teststub.New(t)
			e.WriteLogged("nmcli", `case "$*" in
*"device show"*) printf '100 (connected)\nOffice\n2222\n' ;;
*"connection show"*) echo "`+tt.profiles+`" ;;
esac`)
			e.PrependPATH()
			t.Setenv("XDG_CACHE_HOME", t.TempDir())
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			dir, err := shellDir()
			if err != nil {
				t.Fatal(err)
			}
			if tt.found { // the way into the machine it booted
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			file := filepath.Join(t.TempDir(), "session.json")
			if err := os.WriteFile(file, []byte(`{"iface":"lo","connection":"3333"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			found, err := cleanUp(t.Context(), &ui{out: io.Discard}, file)
			if err != nil || found != tt.found {
				t.Errorf("found %v, %v", found, err)
			}
			if restored := strings.Contains(strings.Join(e.CallsFor("nmcli"), "\n"), "connection up uuid 3333"); restored != tt.restore {
				t.Errorf("calls: %q", e.CallsFor("nmcli"))
			}
			if _, err := os.Stat(file); err == nil {
				t.Error("the file is still there")
			}
			if _, err := os.Stat(dir); err == nil {
				t.Error("the SSH key is still there")
			}
		})
	}
}

// TestShareWith refuses the subnet picked before if something else has it now.
func TestShareWith(t *testing.T) {
	address := netip.MustParsePrefix("10.42.0.1/24")
	for routes, want := range map[string]string{
		`[{"dst":"10.42.0.0/24","dev":"eth0"}]`: "",
		`[{"dst":"10.42.0.0/16","dev":"tun0"}]`: "tun0 now leads to 10.42.0.0/16",
	} {
		e := teststub.New(t)
		e.WriteExit("ip", 0, routes, "")
		e.WriteLogged("nmcli", `case "$*" in
*"connection add"*) echo "Connection 'crashcart' (99999999-0000-0000-0000-000000000009) successfully added." ;;
esac`)
		e.PrependPATH()
		err := shareWith(t.Context(), port.Port{Name: "eth0"}, address)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", routes, err)
		}
		if called := len(e.CallsFor("nmcli")) > 0; called != (want == "") {
			t.Errorf("%s: calls %q", routes, e.CallsFor("nmcli"))
		}
	}
}

func TestVitals(t *testing.T) {
	routes := route.Table{
		{Dst: netip.MustParsePrefix("0.0.0.0/0"), Dev: "wlan0", Gateway: netip.MustParseAddr("192.0.2.1")},
		{Dst: netip.MustParsePrefix("192.0.2.5/32"), Dev: "wlan0", Local: true},
		{Dst: netip.MustParsePrefix("192.0.2.6/32"), Dev: "eth0", Local: true},
	}
	vital := vitals(routes, "eth0")
	for a, want := range map[string]string{"192.0.2.1": "the gateway of wlan0", "192.0.2.5": "this laptop's own on wlan0", "192.0.2.6": "", "192.0.2.7": ""} {
		if got := vital[netip.MustParseAddr(a)]; got != want {
			t.Errorf("%s: %q, want %q", a, got, want)
		}
	}
	routes = append(routes, route.Route{Dst: netip.MustParsePrefix("10.8.0.0/24"), Dev: "tun0"})
	vital = map[netip.Addr]string{netip.MustParseAddr("192.168.5.53"): "this laptop's DNS server"}
	for subnet, want := range map[string]string{
		"192.168.88.0/24": "",
		"10.0.0.0/8":      "Its network overlaps 10.8.0.0/24 on tun0",
		"192.168.5.0/24":  "Its network has 192.168.5.53 in it, this laptop's DNS server",
		"203.0.113.0/24":  "Its address isn't a private one",
		"192.0.0.0/8":     "Its network overlaps 192.0.2.5/32 on wlan0",
	} {
		if got := usedElsewhere(routes, vital, netip.MustParsePrefix(subnet), "eth0"); got != want {
			t.Errorf("%s: %q, want %q", subnet, got, want)
		}
	}
	got := nameservers("# x\nnameserver 192.0.2.53\nnameserver fe80::1%wlan0\nsearch lan\nnameserver\n")
	if len(got) != 2 || got[0] != netip.MustParseAddr("192.0.2.53") {
		t.Errorf("nameservers %v", got)
	}
}

func TestWeb(t *testing.T) {
	for a, want := range map[string]string{
		"192.0.2.5":    "https://192.0.2.5:8443/",
		"fe80::5%eth0": "curl -gk 'https://[fe80::5%25eth0]:8443/'",
	} {
		if got := web("https", netip.MustParseAddr(a), ":8443"); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestResolved(t *testing.T) {
	const table = `IP address       HW type     Flags       HW address            Mask     Device
192.0.2.7        0x1         0x2         02:00:00:00:00:07     *        wlan0
192.0.2.8        0x1         0x0         00:00:00:00:00:00     *        wlan0
192.0.2.9        0x1         0x2         02:00:00:00:00:09     *        eth0
`
	for a, want := range map[string]bool{"192.0.2.7": true, "192.0.2.8": false, "192.0.2.9": false, "192.0.2.10": false} {
		if got := resolved(table, netip.MustParseAddr(a), "eth0"); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
}
