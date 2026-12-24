package rootside

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/grunclepug/rig/atomicfile"
)

// Tests replace these.
var (
	sysctls = "/proc/sys/net/ipv4"
	devices = "/sys/class/net"
	pids    = "/run/nm-dnsmasq-%s.pid"
	// kept has the settings while a session lasts, for 'crashcart stop' in
	// case the root side is killed too.
	kept = "/run/crashcart-forwarding.json"
)

// forwarding is how the laptop forwards IPv4 traffic. NetworkManager before
// 1.54 turns it on everywhere to share a connection, and never off again.
type forwarding struct {
	Iface string `json:"iface"` // the port that is shared
	// On is by interface; "all" stands for the laptop.
	On map[string]bool `json:"on"`
	// Redirects is whether the laptop accepts ICMP redirects on any
	// interface. The kernel sets it to the opposite of forwarding when that
	// changes.
	Redirects string `json:"redirects"`
	// Dynamic is the setting ip_dynaddr, which NetworkManager also changes.
	Dynamic string `json:"dynamic"`
}

func readForwarding(iface string) (forwarding, error) {
	f := forwarding{Iface: iface, On: map[string]bool{}}
	files, err := filepath.Glob(sysctls + "/conf/*/forwarding")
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
		f.On[filepath.Base(filepath.Dir(file))] = strings.TrimSpace(string(b)) != "0"
	}
	for file, value := range map[string]*string{"conf/all/accept_redirects": &f.Redirects, "ip_dynaddr": &f.Dynamic} {
		b, err := os.ReadFile(filepath.Join(sysctls, file))
		if err != nil {
			return f, fmt.Errorf("read the forwarding settings: %w", err)
		}
		*value = strings.TrimSpace(string(b))
	}
	return f, nil
}

// keepForwarding remembers the settings, unless a session that couldn't put
// them back has done so already: they were right then.
func keepForwarding(iface string) error {
	if _, err := os.Lstat(kept); err == nil {
		return nil
	}
	f, err := readForwarding(iface)
	if err != nil {
		return err
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(kept, b, 0o644); err != nil {
		return fmt.Errorf("remember the forwarding settings: %w", err)
	}
	return nil
}

// restoreForwarding puts back what keepForwarding remembered, if anything.
func restoreForwarding() error {
	b, err := os.ReadFile(kept)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("put the forwarding settings back: %w", err)
	}
	var f forwarding
	if err = json.Unmarshal(b, &f); err == nil {
		err = f.restore()
	}
	if err != nil {
		err = fmt.Errorf("put the forwarding settings back: %w", err)
	}
	if gone := os.Remove(kept); !errors.Is(gone, os.ErrNotExist) {
		err = errors.Join(err, gone)
	}
	return err
}

// restore turns forwarding off again if it is on only since then, unless
// something besides the port needs it by now.
func (f forwarding) restore() error {
	now, err := readForwarding(f.Iface)
	if err != nil {
		return err
	}
	on := now.On["all"] && !f.On["all"]
	if !on && now.Dynamic == f.Dynamic {
		return nil
	}
	for name := range now.On {
		if name != f.Iface && f.needs(name) {
			if on {
				fmt.Fprintf(os.Stderr, "IP forwarding stays on, as %s needs it now.\n", name)
			}
			return nil
		}
	}
	errs := []error{set("ip_dynaddr", f.Dynamic)}
	if on {
		if err := set("conf/all/forwarding", "0"); err != nil { // also for each interface
			return errors.Join(append(errs, err)...)
		}
		errs = append(errs, set("conf/all/accept_redirects", f.Redirects))
		for name, on := range f.On {
			if on {
				errs = append(errs, set("conf/"+name+"/forwarding", "1"))
			}
		}
	}
	return errors.Join(errs...)
}

// needs reports whether an interface has come to need forwarding: a new bridge,
// which is Docker's or a virtual machine's, or one that NetworkManager shares a
// connection on, like a hotspot.
func (f forwarding) needs(name string) bool {
	if _, before := f.On[name]; !before {
		if _, err := os.Stat(filepath.Join(devices, name, "bridge")); err == nil {
			return true
		}
	}
	_, err := os.Stat(fmt.Sprintf(pids, name))
	return err == nil
}

func set(setting, value string) error {
	err := os.WriteFile(filepath.Join(sysctls, setting), []byte(value), 0)
	if errors.Is(err, os.ErrNotExist) { // that interface is gone
		return nil
	}
	return err
}
