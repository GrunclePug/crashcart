// Package port finds the laptop's wired port and watches its link.
package port

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/grunclepug/crashcart/internal/frame"
)

// sysNet is where the kernel lists network interfaces. Tests replace it.
var sysNet = "/sys/class/net"

// Port is a wired network port.
type Port struct {
	Name  string
	Index int
	MAC   frame.MAC
}

var validName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,14}$`)

// CheckWired returns an error unless name is a physical Ethernet port: not
// Wi-Fi, not a bridge, a tunnel or another virtual interface. The root side
// relies on it.
func CheckWired(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("%q is not an interface name", name)
	}
	dir := filepath.Join(sysNet, name)
	kind, err := os.ReadFile(filepath.Join(dir, "type"))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no network interface %s", name)
	}
	if err != nil {
		return fmt.Errorf("read %s's type: %w", name, err)
	}
	if strings.TrimSpace(string(kind)) != "1" || !exists(filepath.Join(dir, "device")) ||
		exists(filepath.Join(dir, "wireless")) || exists(filepath.Join(dir, "phy80211")) {
		return fmt.Errorf("%s is not a wired network port", name)
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// List returns the names of the physical Ethernet ports.
func List() ([]string, error) {
	entries, err := os.ReadDir(sysNet)
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}
	var names []string
	for _, e := range entries {
		if CheckWired(e.Name()) == nil {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// Pick returns the port called name, or the only one if name is empty.
func Pick(name string) (Port, error) {
	if name == "" {
		names, err := List()
		if err != nil {
			return Port{}, err
		}
		switch len(names) {
		case 0:
			return Port{}, errors.New("this laptop has no wired network port (is the USB adapter plugged in?)")
		case 1:
			name = names[0]
		default:
			return Port{}, fmt.Errorf("there is more than one wired port: pick one with --iface (%s)", strings.Join(names, ", "))
		}
	}
	if err := CheckWired(name); err != nil {
		return Port{}, err
	}
	return Lookup(name)
}

// Lookup returns the interface called name, whatever its kind.
func Lookup(name string) (Port, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return Port{}, fmt.Errorf("look up %s: %w", name, err)
	}
	if len(i.HardwareAddr) != 6 {
		return Port{}, fmt.Errorf("%s has no Ethernet address", name)
	}
	return Port{Name: name, Index: i.Index, MAC: frame.MAC(i.HardwareAddr)}, nil
}

// Link is the state of a port's link. Drops counts how often it went down, so
// comparing two values shows a drop too short to see.
type Link struct {
	Up    bool
	Drops int
}

// Link reads the state of the link.
func (p Port) Link() (Link, error) {
	drops, err := p.number("carrier_down_count")
	if err != nil {
		return Link{}, fmt.Errorf("%s is gone: %w", p.Name, err)
	}
	// Reading carrier fails while the port is administratively down.
	carrier, err := p.number("carrier")
	return Link{Up: err == nil && carrier == 1, Drops: drops}, nil
}

// Speed returns the link's speed in Mb/s, or 0 if unknown.
func (p Port) Speed() int {
	n, err := p.number("speed")
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// Driver returns the name of the port's driver, or "" if unknown.
func (p Port) Driver() string {
	link, err := os.Readlink(filepath.Join(sysNet, p.Name, "device", "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(link)
}

func (p Port) number(file string) (int, error) {
	b, err := os.ReadFile(filepath.Join(sysNet, p.Name, file))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}
