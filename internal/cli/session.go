package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/grunclepug/rig/atomicfile"
	"github.com/grunclepug/rig/flock"
	"github.com/grunclepug/rig/xdg"

	"github.com/grunclepug/crashcart/internal/netboot"
	"github.com/grunclepug/crashcart/internal/nm"
	"github.com/grunclepug/crashcart/internal/port"
	"github.com/grunclepug/crashcart/internal/rootside"
	"github.com/grunclepug/crashcart/internal/shell"
)

const cleanupTimeout = 30 * time.Second

// session is the time crashcart has a port to itself. What it needs to put the
// port back is also in a file, for 'crashcart stop' after a crash.
type session struct {
	lock *flock.Lock
	file string
	was  before
}

// before is what was active on the port.
type before struct {
	Iface      string `json:"iface"`
	Connection string `json:"connection"` // its UUID, empty if none was
}

// takeLock makes sure this is the only crashcart that changes anything.
func takeLock() (*flock.Lock, string, error) {
	dir, err := xdg.StateDir("crashcart")
	if err != nil {
		return nil, "", err
	}
	lock, err := flock.Acquire(filepath.Join(dir, "lock"))
	if errors.Is(err, flock.ErrBusy) {
		return nil, "", errors.New("another crashcart is running: end that one with Ctrl-C first")
	}
	return lock, filepath.Join(dir, "session.json"), err
}

// begin cleans up after a killed session and remembers how the port is set up.
func begin(ctx context.Context, u *ui, p port.Port) (*session, error) {
	// Ctrl-Z would leave the port as it is, with nobody watching the cable.
	signal.Ignore(syscall.SIGTSTP)
	lock, file, err := takeLock()
	if err != nil {
		return nil, err
	}
	s := &session{lock: lock, file: file}
	if err := s.start(ctx, u, p); err != nil {
		lock.Close()
		return nil, err
	}
	return s, nil
}

func (s *session) start(ctx context.Context, u *ui, p port.Port) error {
	u.rec.Say("NetworkManager %s", nm.Version(ctx))
	if _, err := cleanUp(ctx, u, s.file); err != nil {
		return err
	}
	uuid, err := nm.Active(ctx, p.Name)
	if err != nil {
		return err
	}
	s.was = before{Iface: p.Name, Connection: uuid}
	b, err := json.Marshal(s.was)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(s.file, b, 0o600); err != nil {
		return fmt.Errorf("remember the port's connection: %w", err)
	}
	return nil
}

// end puts the port back. It runs to its end even if ctx has ended.
func (s *session) end(ctx context.Context) error {
	defer s.lock.Close()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if _, err := nm.Remove(ctx); err != nil {
		return fmt.Errorf("put the port back: %w (try 'crashcart stop')", err)
	}
	if err := restore(ctx, s.was); err != nil {
		return err
	}
	if err := os.Remove(s.file); err != nil {
		return err
	}
	if rootside.Leftover() {
		return errors.New("the part that ran as root ended early: run 'crashcart stop' to put back the network settings it changed")
	}
	return nil
}

// restore activates what was on the port before, unless its cable is out:
// NetworkManager then does so by itself when it is back.
func restore(ctx context.Context, was before) error {
	if was.Connection == "" {
		return nil
	}
	if link, err := (port.Port{Name: was.Iface}).Link(); err != nil || !link.Up {
		return nil
	}
	if err := nm.Restore(ctx, was.Iface, was.Connection); err != nil {
		return fmt.Errorf("bring back the connection %s had: %w", was.Iface, err)
	}
	return nil
}

// cleanUp removes what a killed session left behind, and reports whether
// there was anything.
func cleanUp(ctx context.Context, u *ui, file string) (bool, error) {
	found, err := nm.Remove(ctx) // first, as it may still give out addresses
	if err != nil {
		return found, err
	}
	removed := found
	if removed {
		u.say("Took the profile of a killed session off the port.")
	}
	b, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return found, err
	}
	if err == nil {
		var was before
		// Without the profile, after a reboot for example, the port has what
		// NetworkManager or the user gave it since.
		if removed && json.Unmarshal(b, &was) == nil {
			if err := restore(ctx, was); err != nil {
				// That connection may be gone for good, which must not block
				// every later session.
				u.say("%v", err)
			}
		}
		if err := os.Remove(file); err != nil {
			return found, err
		}
	}
	if dir, err := shellDir(); err == nil {
		old, err := shell.Remove(dir)
		if err != nil {
			u.say("%v", err) // the rest matters more
		}
		found = found || old
	}
	if dir, err := xdg.CacheDir("crashcart"); err == nil {
		files, err := netboot.Clean(dir)
		if err != nil {
			u.say("%v", err) // only disk space
		}
		found = found || files
	}
	if rootside.Leftover() { // last, as the user may not want to type a password
		found = true
		u.say("Root is needed to put back the network settings a killed session changed.")
		if err := rootside.Clean(ctx); err != nil {
			return found, err
		}
	}
	return found, nil
}

// stop is 'crashcart stop'.
func stop(ctx context.Context, u *ui, _ string, _ []string) error {
	if err := needs(nmcli); err != nil {
		return err
	}
	lock, file, err := takeLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	// Not to be stopped halfway. Ctrl-C still ends sudo's question.
	found, err := cleanUp(context.WithoutCancel(ctx), u, file)
	if err != nil {
		return err
	}
	if found {
		u.say("Cleaned up.")
	} else {
		u.say("Nothing was left behind.")
	}
	return nil
}
