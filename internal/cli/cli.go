// Package cli is crashcart's command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/grunclepug/rig/flexflag"

	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/oui"
	"github.com/grunclepug/crashcart/internal/packet"
	"github.com/grunclepug/crashcart/internal/port"
	"github.com/grunclepug/crashcart/internal/serve"
)

const usage = `crashcart turns this laptop's Ethernet port into a repair kit for machines
with no screen or no network. Plug a cable into the machine and run a command.

Usage: crashcart <command> [--iface <port>]

Commands:
  share         give the machine on the cable internet through this laptop
  find          find a device whose address you don't know, and reach it
  where         show the switch, port and VLAN the cable leads to
  boot [what]   boot a machine from the network: 'arch' for the Arch ISO with
                arcus-install, which is the default, 'memtest' for a memory
                test, 'debian' for Debian's installer, or the path of an Arch
                ISO you have
  shell [command]
                log in to the machine that boot started, or run a command there
  fetch         download now what boot needs, for when there is no internet
  stop          remove what a killed session left behind

Options:
  --iface <port>   the wired port to use, if there is more than one
  --help           show this help
  --version        show the version

share, find and boot run until Ctrl-C, and then put the port back.
`

// usageError is a mistake on the command line.
type usageError struct{ error }

// Run runs a command and returns the exit status: 0 also when the user ended
// it, 1 for a failure or a refusal, 2 for wrong usage.
func Run(ctx context.Context, args []string, version string) int {
	u := newUI()
	err := run(ctx, args, version, u)
	recorded := u.endRecording(err)
	var refusal *serve.Refusal
	var wrong usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &wrong):
		fmt.Fprintf(os.Stderr, "crashcart: %v\nRun 'crashcart --help' for the commands.\n", err)
		return 2
	case errors.As(err, &refusal):
		fmt.Fprintf(os.Stderr, "crashcart: refusing to serve: %v\n%s", err, recorded)
		return 1
	case ctx.Err() != nil && onlyCancelled(err):
		return 0
	}
	fmt.Fprintf(os.Stderr, "crashcart: %v\n%s", err, recorded)
	return 1
}

// onlyCancelled reports whether err is nothing but the end of the context,
// and not also a cleanup that failed.
func onlyCancelled(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range joined.Unwrap() {
			if !onlyCancelled(e) {
				return false
			}
		}
		return true
	}
	return errors.Is(err, context.Canceled)
}

func run(ctx context.Context, args []string, version string, u *ui) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return usageError{errors.New("which command?")}
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Print(usage)
		return nil
	case "-version", "--version", "version":
		fmt.Println("crashcart", version)
		return nil
	case "shell": // all that follows is for the other machine
		if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
			fmt.Print(usage)
			return nil
		}
		return logIn(args[1:])
	}

	name := args[0]
	commands := map[string]func(context.Context, *ui, string, []string) error{
		"share": share, "find": findDevice, "where": whereAmI, "boot": boot, "fetch": fetch, "stop": stop,
	}
	command, ok := commands[name]
	if !ok {
		return usageError{fmt.Errorf("unknown command %q", name)}
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	iface := flags.String("iface", "", "")
	rest, err := flexflag.Parse(flags, args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return nil
	}
	if err != nil {
		return usageError{err}
	}
	if len(rest) > 1 || len(rest) == 1 && name != "boot" {
		return usageError{fmt.Errorf("%s: unexpected argument %q", name, rest[len(rest)-1])}
	}
	if os.Geteuid() == 0 {
		return errors.New("run crashcart as yourself: it uses sudo where it needs root")
	}
	u.startRecording(version, args)
	defer u.doing("")
	return command(ctx, u, *iface, rest)
}

// waitForLink returns once the port has a link.
func waitForLink(ctx context.Context, u *ui, p port.Port) error {
	for first := true; ; first = false {
		link, err := p.Link()
		if err != nil {
			return err
		}
		if link.Up {
			return nil
		}
		if first {
			u.doing("%s has no link. Plug the cable in, and turn the other end on.", p.Name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func linkUp(p port.Port) func() (bool, error) {
	return func() (bool, error) {
		l, err := p.Link()
		return l.Up, err
	}
}

func linkName(p port.Port) string {
	if speed := p.Speed(); speed > 0 {
		return fmt.Sprintf("%s has a link at %d Mb/s.", p.Name, speed)
	}
	return fmt.Sprintf("%s has a link.", p.Name)
}

func sayRoot(u *ui, p port.Port, extra string) {
	u.say("Root is needed to see raw frames on %s%s.", p.Name, extra)
}

// newConn wraps the port's raw socket. The recording starts here.
func newConn(u *ui, p port.Port, f *os.File) (*packet.Conn, error) {
	c, err := packet.New(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	u.rec.Port(p.Name, p.Driver())
	c.Recorder = u.rec
	return c, nil
}

// machine names a network card.
func machine(m frame.MAC) string {
	if v := oui.Vendor(m); v != "" {
		return fmt.Sprintf("%s (%s)", m, v)
	}
	return m.String()
}
