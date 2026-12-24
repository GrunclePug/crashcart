package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/grunclepug/rig/xdg"

	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/netboot"
	"github.com/grunclepug/crashcart/internal/packet"
	"github.com/grunclepug/crashcart/internal/port"
	"github.com/grunclepug/crashcart/internal/rootside"
	"github.com/grunclepug/crashcart/internal/serve"
	"github.com/grunclepug/crashcart/internal/shell"
)

// boot is 'crashcart boot'.
func boot(ctx context.Context, u *ui, iface string, args []string) (err error) {
	what := "arch"
	if len(args) > 0 {
		what = args[0]
	}
	from, err := pickSource(what)
	if err != nil { // before asking for a password
		return err
	}
	if err := needs(append(servingTools(), from.tools...)...); err != nil {
		return err
	}
	p, err := port.Pick(iface)
	if err != nil {
		return err
	}
	s, err := begin(ctx, u, p)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.end(ctx)) }()
	address, had, err := pickAddress(ctx, u, p)
	if err != nil {
		return err
	}
	listener, err := netboot.Listen(ctx, p.Name, address.Addr())
	if err != nil {
		return err
	}
	defer listener.Close()
	base := netip.MustParseAddrPort(listener.Addr().String())

	// Before the download, so that nobody has to come back for the password.
	sayRoot(u, p, ", to make NetworkManager answer network boot requests while this runs, and to put IP forwarding back at the end")
	sock, root, err := rootside.StartBoot(ctx, p.Name, base)
	if err != nil {
		return err
	}
	defer root.Close()
	conn, err := newConn(u, p, sock)
	if err != nil {
		return err
	}
	defer conn.Close()

	f, err := fetcher(u)
	if err != nil {
		return err
	}
	image, remove, err := from.get(ctx, u, f, address)
	u.doing("")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, remove()) }()
	stages := &stages{u: u, seen: map[string]bool{}}
	handler, err := image.Handler(base, stages.report)
	if err != nil {
		return err
	}

	// If the web server ends, so does the session.
	ctx2, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() { cancel(netboot.Serve(ctx2, listener, handler)) }()

	u.say("Turn the target on and have it boot from the network (PXE), with Secure Boot off.")
	seen := newClients(u, address)
	ready := false
	session := serving(u, p, conn, address, had, seen, func(ctx context.Context) error {
		// dnsmasq reads the settings once, when it starts. That it has TFTP
		// open shows that it did.
		if err := root.Write(); err != nil {
			return err
		}
		err := shareWith(ctx, p, address)
		if err == nil {
			err = waitForServer(ctx, address.Addr(), tftpPort)
		}
		return errors.Join(err, root.Remove())
	})
	session.Packet = func(f packet.Packet) {
		// The link drops when iPXE takes over the target's network card, and
		// the check of the new one takes longer than iPXE's patience.
		if d, ok := frame.FrameDHCP(f.Frame); ok && !f.Sent && d.Type == frame.DHCPDiscover && d.IPXE {
			conn.Write(frame.Hold(d.ClientMAC, p.MAC, ready)) // if it fails, iPXE asks again
		}
		stages.packet(f)
		seen.packet(f)
	}
	report := session.State
	session.State = func(s serve.State) {
		ready = s == serve.Serving
		report(s)
	}
	err = session.Run(ctx2)
	if cause := context.Cause(ctx2); ctx.Err() == nil && cause != nil && errors.Is(err, context.Canceled) {
		return cause
	}
	return err
}

// source is where something to boot comes from.
type source struct {
	tools []tool
	// get returns the image, for machines on the cable. remove deletes what
	// isn't kept.
	get func(ctx context.Context, u *ui, f *netboot.Fetcher, cable netip.Prefix) (image *netboot.Image, remove func() error, err error)
}

// pickSource returns the one the user named: one of these, or an ISO.
func pickSource(what string) (source, error) {
	switch what {
	case "arch":
		return source{append(isoTools(), ssh), func(ctx context.Context, u *ui, f *netboot.Fetcher, cable netip.Prefix) (*netboot.Image, func() error, error) {
			return archImage(ctx, u, f, cable, "")
		}}, nil
	case "memtest":
		return source{isoTools(), func(ctx context.Context, u *ui, f *netboot.Fetcher, cable netip.Prefix) (*netboot.Image, func() error, error) {
			iso, err := f.ISO(ctx)
			if err != nil {
				return nil, nil, err
			}
			image, err := netboot.Memtest(iso)
			return image, nothing, err
		}}, nil
	case "debian":
		return source{[]tool{gpgv, debianKeyring}, func(ctx context.Context, u *ui, f *netboot.Fetcher, cable netip.Prefix) (*netboot.Image, func() error, error) {
			dir, err := f.Debian(ctx)
			return netboot.Debian(dir), nothing, err
		}}, nil
	}
	info, err := os.Stat(what)
	if errors.Is(err, os.ErrNotExist) {
		return source{}, usageError{fmt.Errorf("boot: %q is not arch, memtest, debian or the path of an ISO", what)}
	}
	if err != nil {
		return source{}, err
	}
	if !info.Mode().IsRegular() {
		return source{}, fmt.Errorf("%s is not a file", what)
	}
	return source{append(isoTools(), ssh), func(ctx context.Context, u *ui, f *netboot.Fetcher, cable netip.Prefix) (*netboot.Image, func() error, error) {
		return archImage(ctx, u, f, cable, what)
	}}, nil
}

func nothing() error { return nil }

// archImage gets the Arch ISO, or takes the one given, and makes a key for a
// shell on the machine.
func archImage(ctx context.Context, u *ui, f *netboot.Fetcher, cable netip.Prefix, given string) (image *netboot.Image, remove func() error, err error) {
	arcus, err := f.Arcus(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, err
		}
		u.say("Can't %v. The target boots without arcus-install.", err)
	}
	iso, removeISO := "", func() {}
	if given != "" {
		iso, removeISO, err = f.GivenISO(ctx, given)
	} else {
		iso, err = f.ISO(ctx)
	}
	if err != nil {
		return nil, nil, err
	}
	dir, err := shellDir()
	if err != nil {
		removeISO()
		return nil, nil, err
	}
	way, err := shell.New(ctx, dir)
	if err != nil {
		removeISO()
		return nil, nil, err
	}
	remove = func() error {
		removeISO()
		return way.Close()
	}
	return netboot.Arch(iso, arcus, way.Key, func(machine netip.Addr, key string) error {
		if !cable.Contains(machine) {
			return fmt.Errorf("%s isn't on the cable", machine)
		}
		if err := way.Open(machine, key); err != nil {
			return err
		}
		u.say("%s: ready for 'crashcart shell' in another terminal", machine)
		return nil
	}), remove, nil
}

func fetcher(u *ui) (*netboot.Fetcher, error) {
	cache, err := xdg.CacheDir("crashcart")
	if err != nil {
		return nil, err
	}
	return &netboot.Fetcher{
		Dir: cache, Mirror: netboot.Mirror, DebianMirror: netboot.DebianMirror, Release: netboot.ArcusRelease,
		Client: netboot.NewClient(), Say: u.say,
		Progress: func(what string, done, total int64) {
			switch {
			case total > 0:
				u.doing("%s: %d%% of %s", what, done*100/total, megabytes(total))
			case done > 0:
				u.doing("%s: %s", what, megabytes(done))
			default:
				u.doing("%s", what)
			}
		},
	}, nil
}

// fetch is 'crashcart fetch': what boot downloads for the Arch ISO and the memory
// test, ahead of time. Debian's installer is of no use without internet.
func fetch(ctx context.Context, u *ui, _ string, _ []string) error {
	if err := needs(slices.Concat(servingTools(), isoTools(), []tool{ssh})...); err != nil { // while there is internet to get them
		return err
	}
	lock, _, err := takeLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := fetcher(u)
	if err != nil {
		return err
	}
	if _, err := netboot.Clean(f.Dir); err != nil {
		return err
	}
	arcus, err := f.LatestArcus(ctx)
	if err != nil {
		return err
	}
	iso, err := f.LatestISO(ctx)
	if err != nil {
		return err
	}
	u.doing("")
	u.say("'crashcart boot' has all it needs, also without internet: %s and arcus %s.", filepath.Base(iso), filepath.Base(arcus))
	return nil
}

// stages reports how far the target has come.
type stages struct {
	u    *ui
	seen map[string]bool // firmware that was reported
}

// packet notices the firmware asking for a network boot. After that, the
// target's requests to the web server show where it is.
func (s *stages) packet(p packet.Packet) {
	d, ok := frame.FrameDHCP(p.Frame)
	if !ok || d.Reply || p.Sent || !strings.HasPrefix(d.Class, "PXEClient") || d.IPXE || len(s.seen) > maxClients {
		return
	}
	firmware := ""
	switch d.Arch {
	case 0:
		firmware = "BIOS"
	case 7, 9:
		firmware = "UEFI"
	default:
		firmware = fmt.Sprintf("unsupported firmware (type %d): only BIOS and 64-bit x86 UEFI can boot this", d.Arch)
	}
	if key := d.ClientMAC.String() + firmware; !s.seen[key] {
		s.seen[key] = true
		s.u.say("%s asks to boot from the network: %s.", machine(d.ClientMAC), firmware)
	}
}

func (s *stages) report(st netboot.Stage) {
	if st.Total > 0 {
		if st.Done >= st.Total {
			s.u.doing("")
			return
		}
		s.u.doing("%s: %d%% of %s", st.Client, st.Done*100/st.Total, megabytes(st.Total))
		return
	}
	if st.What != "" {
		s.u.say("%s: %s", st.Client, st.What)
	}
}
