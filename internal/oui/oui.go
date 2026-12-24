// Package oui names the maker of a network card from its MAC address, with the
// list systemd installs.
package oui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/grunclepug/crashcart/internal/frame"
)

const path = "/usr/lib/udev/hwdb.d/20-OUI.hwdb"

// Vendor returns the maker of the network card with this address, or "" if the
// list doesn't have it.
func Vendor(m frame.MAC) string {
	if m[0]&2 != 0 {
		return "private address"
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return find(f, m)
}

// find returns the entry with the longest prefix of m: some blocks are split
// up between makers.
func find(r io.Reader, m frame.MAC) string {
	hex := fmt.Sprintf("%X", m[:])
	var vendor string
	longest, matches := 0, false
	for s := bufio.NewScanner(r); s.Scan(); {
		line := s.Text()
		if prefix, ok := strings.CutPrefix(line, "OUI:"); ok {
			prefix = strings.TrimSuffix(prefix, "*")
			matches = len(prefix) > longest && strings.HasPrefix(hex, prefix)
			if matches {
				longest = len(prefix)
			}
		} else if name, ok := strings.CutPrefix(line, " ID_OUI_FROM_DATABASE="); ok && matches {
			vendor = name
		}
	}
	return vendor
}
