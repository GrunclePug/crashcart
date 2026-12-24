package rootside

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// sysctls is replaced by tests.
var sysctls = "/proc/sys/net/ipv4"

// forwarding is whether the laptop forwards IPv4 traffic, by interface; "all"
// stands for the laptop. NetworkManager before 1.54 turns it on everywhere to
// share a connection, and never off again.
type forwarding map[string]bool

func readForwarding() (forwarding, error) {
	files, err := filepath.Glob(sysctls + "/conf/*/forwarding")
	if err != nil {
		return nil, err
	}
	f := forwarding{}
	for _, file := range files {
		b, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue // that interface is gone
		}
		if err != nil {
			return nil, fmt.Errorf("read the forwarding settings: %w", err)
		}
		f[filepath.Base(filepath.Dir(file))] = strings.TrimSpace(string(b)) != "0"
	}
	return f, nil
}

// restore puts the settings back if forwarding was off and is on now. It stays
// on if there is an interface that wasn't there before: that may be Docker's or
// a virtual machine's, which need it.
func (f forwarding) restore() error {
	now, err := readForwarding()
	if err != nil {
		return err
	}
	if f["all"] || !now["all"] {
		return nil
	}
	for name := range now {
		if _, before := f[name]; !before {
			return nil
		}
	}
	if err := setForwarding("all", "0"); err != nil { // also for each interface
		return err
	}
	var errs []error
	for name, on := range f {
		if on {
			errs = append(errs, setForwarding(name, "1"))
		}
	}
	return errors.Join(errs...)
}

func setForwarding(name, value string) error {
	err := os.WriteFile(filepath.Join(sysctls, "conf", name, "forwarding"), []byte(value), 0)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("put the forwarding settings back: %w", err)
	}
	return nil
}
