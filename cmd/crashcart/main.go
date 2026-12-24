// Command crashcart turns a laptop's Ethernet port into a repair kit for
// machines with no screen or no network.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/grunclepug/rig/execsys"
	"github.com/grunclepug/rig/tty"

	"github.com/grunclepug/crashcart/internal/cli"
	"github.com/grunclepug/crashcart/internal/rootside"
)

// Version is set by the release build.
var Version = "dev"

func main() { os.Exit(run()) }

func run() int {
	// The root side comes before anything that looks at the environment.
	if len(os.Args) > 1 && os.Args[1] == "exec-system" {
		if os.Geteuid() == 0 {
			execsys.ScrubEnv()
		}
		if err := rootside.Run(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "crashcart (root side):", err)
			return 1
		}
		return 0
	}

	// The context stays in place until the end, so a second Ctrl-C doesn't
	// interrupt the cleanup, and neither does a terminal that goes away.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer stop()
	defer tty.CatchSIGPIPE()()
	return cli.Run(ctx, os.Args[1:], Version)
}
