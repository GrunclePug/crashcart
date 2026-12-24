// Package rootside holds the only things crashcart does as root, and the calls
// to them. The root side opens a raw socket on a wired port and hands it back,
// writes and removes one fixed file that makes NetworkManager's DHCP server
// answer network boot requests, and turns IP forwarding off again if it was off
// before, which it remembers in another fixed file. It never reads a frame from the cable, and takes no path from the
// user.
package rootside

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"github.com/grunclepug/rig/atomicfile"
	"github.com/grunclepug/rig/execsys"

	"github.com/grunclepug/crashcart/internal/packet"
	"github.com/grunclepug/crashcart/internal/port"
)

// DropIn is the file the root side writes. NetworkManager's shared mode passes
// its directory to dnsmasq, which reads it once, when it starts.
const DropIn = "/etc/NetworkManager/dnsmasq-shared.d/crashcart.conf"

// IPXE is where a distribution's ipxe package puts the network boot programs.
type IPXE struct{ root, bios, uefi string }

// The two layouts. Tests replace them.
var ipxes = []IPXE{
	{"/usr/share/ipxe", "ipxe.pxe", "x86_64/ipxe.efi"}, // Arch
	{"/usr/lib/ipxe", "ipxe.pxe", "ipxe.efi"},          // Debian, Ubuntu
}

// FindIPXE returns the installed one.
func FindIPXE() (IPXE, error) {
	for _, i := range ipxes {
		_, bios := os.Stat(filepath.Join(i.root, i.bios))
		_, uefi := os.Stat(filepath.Join(i.root, i.uefi))
		if bios == nil && uefi == nil {
			return i, nil
		}
	}
	return IPXE{}, errors.New("the ipxe package isn't installed")
}

// The operations. The protocol version changes with their arguments.
const (
	protocol = "1"
	opSocket = "socket" // <iface> <channel>: hand over a raw socket
	opShare  = "share"  // <iface> <channel>: also put IP forwarding back at the end
	opBoot   = "boot"   // <iface> <channel> <address> <port>: also write the drop-in when asked
	opClean  = "clean"  // do what a killed root side didn't
)

var grammar = execsys.Spec{
	Protocol: protocol,
	Ops: map[string]execsys.OpMode{
		opSocket: execsys.OpOperands,
		opShare:  execsys.OpOperands,
		opBoot:   execsys.OpOperands,
		opClean:  execsys.OpNoOperands,
	},
}

// channelName is an abstract Unix socket: a name in the kernel, not a file, so
// a user can't make it lead anywhere else.
var channelName = regexp.MustCompile(`^crashcart-[0-9a-f]{32}$`)

// Run is 'crashcart exec-system', the root side. The caller has scrubbed the
// environment.
func Run(args []string) (err error) {
	cmd, err := grammar.Parse(args)
	if err != nil {
		return err
	}
	caller, err := execsys.VerifyCaller()
	if err != nil {
		return err
	}
	req, err := parseRequest(cmd)
	if err != nil {
		return err
	}
	if cmd.Op == opClean {
		return errors.Join(removeDropIn(), restoreForwarding())
	}
	content := ""
	if cmd.Op == opBoot {
		programs, err := FindIPXE()
		if err != nil {
			return err
		}
		content = dropIn(programs, req.server)
	}

	if err := port.CheckWired(req.iface); err != nil {
		return err
	}
	p, err := port.Lookup(req.iface)
	if err != nil {
		return err
	}
	channel, err := dial(req.channel, caller.UID)
	if err != nil {
		return err
	}
	defer channel.Close()
	if cmd.Op != opSocket {
		if err := keepForwarding(req.iface); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, restoreForwarding()) }()
	}
	sock, err := packet.Open(p.Index)
	if err != nil {
		return err
	}
	_, _, err = channel.WriteMsgUnix([]byte{0}, syscall.UnixRights(int(sock.Fd())), nil)
	sock.Close()
	if err != nil {
		return fmt.Errorf("hand over the raw socket: %w", err)
	}
	if cmd.Op == opSocket {
		return nil
	}
	return hold(channel, content)
}

type request struct {
	iface, channel string
	server         netip.AddrPort
}

func parseRequest(cmd execsys.Command) (request, error) {
	want := map[string]int{opClean: 0, opSocket: 2, opShare: 2, opBoot: 4}[cmd.Op]
	if len(cmd.Operands) != want {
		return request{}, fmt.Errorf("%s takes %d operands, not %d", cmd.Op, want, len(cmd.Operands))
	}
	if want == 0 {
		return request{}, nil
	}
	req := request{iface: cmd.Operands[0], channel: cmd.Operands[1]}
	if !channelName.MatchString(req.channel) {
		return request{}, errors.New("invalid channel name")
	}
	if cmd.Op == opBoot {
		a, err := netip.ParseAddr(cmd.Operands[2])
		if err != nil || !a.Is4() || !a.IsPrivate() {
			return request{}, errors.New("the server address must be a private IPv4 address")
		}
		n, err := strconv.ParseUint(cmd.Operands[3], 10, 16)
		if err != nil || n < 1024 {
			return request{}, errors.New("the server port must be between 1024 and 65535")
		}
		req.server = netip.AddrPortFrom(a, uint16(n))
	}
	return req, nil
}

// dial connects to the user's side, and makes sure it is the user's.
func dial(name string, uid uint32) (*net.UnixConn, error) {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: "@" + name, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("connect to crashcart: %w", err)
	}
	peer, err := peerUID(c)
	if err == nil && peer != uid {
		err = fmt.Errorf("the channel belongs to user %d, not %d", peer, uid)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, fmt.Errorf("identify the other side: %w", credErr)
	}
	return cred.Uid, nil
}

// Requests over the channel, one line each. The answer is "ok" or an error.
const (
	askWrite  = "write"
	askRemove = "remove"
)

// hold stays until the user's side goes away, however it does, or a signal
// comes: sudo sends one when it is ended itself. Until then it writes and
// removes the drop-in as asked; without content there is none.
func hold(channel io.ReadWriteCloser, content string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP,
		syscall.SIGQUIT, syscall.SIGPIPE)
	defer stop()
	defer context.AfterFunc(ctx, func() { channel.Close() })()
	if content != "" {
		defer removeDropIn()
	}

	lines := bufio.NewScanner(io.LimitReader(channel, 1<<20))
	lines.Buffer(make([]byte, 64), 64)
	for lines.Scan() {
		var err error
		request := lines.Text()
		if content == "" {
			request = ""
		}
		switch request {
		case askWrite:
			err = atomicfile.Write(DropIn, []byte(content), 0o644)
		case askRemove:
			err = removeDropIn()
		default:
			return errors.New("unknown request")
		}
		answer := "ok"
		if err != nil {
			answer = err.Error()
		}
		if _, err := fmt.Fprintln(channel, answer); err != nil {
			return nil // the user's side is gone
		}
	}
	return nil
}

func removeDropIn() error {
	if err := os.Remove(DropIn); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the network boot settings: %w", err)
	}
	return nil
}

// dropIn makes dnsmasq answer network boot firmware with iPXE, and iPXE with
// the script the user's side serves. Client architecture 0 is BIOS, 7 and 9
// are 64-bit UEFI; iPXE identifies itself with option 175.
func dropIn(programs IPXE, server netip.AddrPort) string {
	return fmt.Sprintf(`# Written by crashcart boot, which removes it again. If crashcart isn't
# running, 'crashcart stop' removes it.
enable-tftp
tftp-root=%s
dhcp-match=set:ipxe,175
dhcp-match=set:bios,option:client-arch,0
dhcp-match=set:uefi,option:client-arch,7
dhcp-match=set:uefi,option:client-arch,9
dhcp-boot=tag:ipxe,http://%s/boot.ipxe
dhcp-boot=tag:!ipxe,tag:bios,%s
dhcp-boot=tag:!ipxe,tag:uefi,%s
`, programs.root, server, programs.bios, programs.uefi)
}

// answerTimeout bounds the wait for the root side once it runs. A test shortens
// it.
var answerTimeout = 10 * time.Second
