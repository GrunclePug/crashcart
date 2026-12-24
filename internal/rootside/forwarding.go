package rootside

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Tests replace these.
var (
	sysctls = "/proc/sys/net/ipv4/conf"
	devices = "/sys/class/net"
	pids    = "/run/nm-dnsmasq-%s.pid"
)

// forwarding is whether the laptop forwards IPv4 traffic, by interface; "all"
// stands for the laptop. NetworkManager before 1.54 turns it on everywhere to
// share a connection, and never off again.
type forwarding struct {
	on map[string]bool
	// redirects is whether the laptop accepts ICMP redirects on any
	// interface. The kernel sets it to the opposite of forwarding when that
	// changes.
	redirects string
}

func readForwarding() (forwarding, error) {
	f := forwarding{on: map[string]bool{}}
	files, err := filepath.Glob(sysctls + "/*/forwarding")
	if err != nil {
		return f, err
	}
	for _, file := range files {
		b, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue // that interface is gone
		}
		if err != nil {
			return f, fmt.Errorf("read the forwarding settings: %w", err)
		}
		f.on[filepath.Base(filepath.Dir(file))] = strings.TrimSpace(string(b)) != "0"
	}
	b, err := os.ReadFile(filepath.Join(sysctls, "all", "accept_redirects"))
	if err != nil {
		return f, fmt.Errorf("read the forwarding settings: %w", err)
	}
	f.redirects = strings.TrimSpace(string(b))
	return f, nil
}

// restore puts the settings back if forwarding was off and is on now, unless
// something besides the port iface needs it by now.
func (f forwarding) restore(iface string) error {
	now, err := readForwarding()
	if err != nil {
		return err
	}
	if f.on["all"] || !now.on["all"] {
		return nil
	}
	for name := range now.on {
		if name != iface && f.needs(name) {
			fmt.Fprintf(os.Stderr, "IP forwarding stays on, as %s needs it now.\n", name)
			return nil
		}
	}
	if err := set("all", "forwarding", "0"); err != nil { // also for each interface
		return err
	}
	errs := []error{set("all", "accept_redirects", f.redirects)}
	for name, on := range f.on {
		if on {
			errs = append(errs, set(name, "forwarding", "1"))
		}
	}
	return errors.Join(errs...)
}

// needs reports whether an interface has come to need forwarding: a new bridge,
// which is Docker's or a virtual machine's, or one that NetworkManager shares a
// connection on, like a hotspot.
func (f forwarding) needs(name string) bool {
	if _, before := f.on[name]; !before {
		if _, err := os.Stat(filepath.Join(devices, name, "bridge")); err == nil {
			return true
		}
	}
	_, err := os.Stat(fmt.Sprintf(pids, name))
	return err == nil
}

func set(name, setting, value string) error {
	err := os.WriteFile(filepath.Join(sysctls, name, setting), []byte(value), 0)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("put the forwarding settings back: %w", err)
	}
	return nil
}
