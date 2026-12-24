// Package serve runs the port while it gives out addresses. It is the one
// place that decides when that is allowed: a cable is checked before anything
// is served on it, stays watched while it is, and is checked again whenever
// the link was lost.
package serve

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
	"github.com/grunclepug/crashcart/internal/guard"
	"github.com/grunclepug/crashcart/internal/packet"
	"github.com/grunclepug/crashcart/internal/port"
)

// Window is how long a cable is checked before serving. Spanning tree frames
// come every 2 seconds, and a DHCP server that first pings the address it is
// about to offer takes up to 3.
const Window = 8 * time.Second

// Recheck is how long a new link is checked if nothing but a machine that was
// served before is heard on it: the same cable, whose link dropped because the
// machine's network card was reset. That happens several times in a network
// boot, and iPXE sends its last request for an address 7 seconds after the
// link is back. This still leaves time for two spanning tree frames, and for a
// DHCP server's answer.
const Recheck = 4 * time.Second

const (
	linkPoll       = 100 * time.Millisecond
	cleanupTimeout = 30 * time.Second
)

// Session serves one port.
type Session struct {
	Conn   *packet.Conn
	Own    frame.MAC
	Window time.Duration
	// Recheck is the shorter window for a cable with a known machine.
	Recheck time.Duration
	Link    func() (port.Link, error)
	// Guard learns which networks the laptop is on, for each new link.
	Guard func(context.Context) (guard.Guard, error)
	// Up starts serving and Down ends it. Down follows every Up, even one that
	// failed or was cancelled.
	Up, Down func(context.Context) error
	// Packet sees every frame on a cable that passed the check, and those that
	// came in during it.
	Packet func(packet.Packet)
	// State reports progress.
	State func(State)

	known []frame.MAC // machines heard while serving
}

// maxKnown bounds known. A machine has few network cards.
const maxKnown = 8

// State is what a session is doing.
type State int

// The states, in order.
const (
	Waiting  State = iota // for a link
	Checking              // the cable
	Starting
	Serving
	Lost // the link; serving has ended
)

// Refusal is why a cable must not be served.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

var errLost = errors.New("the link was lost")

// Run serves until ctx ends or the cable turns out to lead to a real network,
// which is a *Refusal. Nothing is served anymore when it returns.
func (s *Session) Run(ctx context.Context) error {
	// Frames from before, maybe from another cable, say nothing about this one.
	if err := s.Conn.Drain(); err != nil {
		return fmt.Errorf("check the cable: %w", err)
	}
	events, stop := s.Conn.Frames()
	defer stop()
	for {
		s.State(Waiting)
		drops, first, err := s.waitForLink(ctx, events)
		if err != nil {
			return err
		}
		if err := s.serveLink(ctx, events, drops, first); !errors.Is(err, errLost) {
			return err
		}
		s.State(Lost)
	}
}

// waitForLink returns the link's drop count once it is up, and the first frame
// if one was faster than the look at the link: a switch may announce itself
// right away, and then not for 30 seconds.
func (s *Session) waitForLink(ctx context.Context, events <-chan packet.Event) (int, *packet.Event, error) {
	poll := time.NewTicker(linkPoll)
	defer poll.Stop()
	var first *packet.Event
	for {
		link, err := s.Link()
		if err != nil {
			return 0, nil, err
		}
		if link.Up {
			return link.Drops, first, nil
		}
		first = nil
		select {
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		case <-poll.C:
		case e := <-events:
			if e.Err == nil {
				first = &e
			} else if !errors.Is(e.Err, packet.ErrDown) {
				return 0, nil, e.Err
			}
		}
	}
}

// serveLink checks the cable, serves, and stops serving before it returns.
// drops is the link's drop count: when it changes, the link was lost, however
// briefly. first is a frame that already came in, or nil.
func (s *Session) serveLink(ctx context.Context, events <-chan packet.Event, drops int, first *packet.Event) (err error) {
	s.State(Checking)
	g, err := s.Guard(ctx)
	if err != nil {
		return fmt.Errorf("can't check the cable, so nothing is served: %w", err)
	}
	if err := s.Conn.Unfilter(); err != nil {
		return err
	}

	upCtx, cancelUp := context.WithCancel(ctx)
	var up chan error // set once Up was called
	upDone := false
	defer func() {
		cancelUp()
		if up == nil {
			return
		}
		if !upDone {
			<-up
		}
		// Not ctx: cleaning up is most needed when that has ended.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if downErr := s.Down(cleanup); downErr != nil {
			downErr = fmt.Errorf("stop serving: %w", downErr)
			if errors.Is(err, errLost) {
				err = nil // must not lead to another link while this is still up
			}
			err = errors.Join(err, downErr)
		}
	}()

	poll := time.NewTicker(linkPoll)
	defer poll.Stop()
	checked := time.NewTimer(s.Window)
	defer checked.Stop()
	probe := time.After(0)
	started := time.Now()
	stranger, serving := false, false
	hear := func(e packet.Event) error {
		if errors.Is(e.Err, packet.ErrDown) {
			return errLost
		}
		if e.Err != nil {
			return e.Err
		}
		if !e.Sent {
			if reason := g.Check(e.Frame); reason != "" {
				return &Refusal{reason}
			}
			switch known := slices.Contains(s.known, e.Src); {
			case serving && !known && len(s.known) < maxKnown:
				s.known = append(s.known, e.Src)
			case up != nil, stranger: // too late, or never mind
			case !known:
				stranger = true
				checked.Reset(time.Until(started.Add(s.Window)))
			default:
				checked.Reset(time.Until(started.Add(s.Recheck)))
			}
		}
		s.Packet(e.Packet)
		return nil
	}
	if first != nil {
		if err := hear(*first); err != nil {
			return err
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-poll.C:
			link, err := s.Link()
			if err != nil {
				return err
			}
			if !link.Up || link.Drops != drops {
				return errLost
			}

		case e := <-events:
			if err := hear(e); err != nil {
				return err
			}

		case <-probe:
			// Probing goes on while serving: a switch port can take half a
			// minute to let the first frame through to the network behind it.
			for _, b := range g.Probes(s.Own, rand.Uint32()) {
				if err := s.Conn.Write(b); errors.Is(err, packet.ErrDown) {
					return errLost
				} else if err != nil {
					return fmt.Errorf("can't check the cable, so nothing is served: %w", err)
				}
			}
			probe = time.After(probeInterval(time.Since(started)))

		case <-checked.C:
			s.State(Starting)
			if err := s.Conn.FilterServing(g.Subnets); err != nil {
				return err
			}
			up = make(chan error, 1)
			go func() { up <- s.Up(upCtx) }()

		case err := <-up:
			upDone = true
			if err != nil {
				return err
			}
			serving = true
			s.State(Serving)
		}
	}
}

func probeInterval(elapsed time.Duration) time.Duration {
	switch {
	case elapsed < Window:
		return 2 * time.Second
	case elapsed < time.Minute:
		return 5 * time.Second
	}
	return 30 * time.Second
}
