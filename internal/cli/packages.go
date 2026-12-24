package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/grunclepug/crashcart/internal/netboot"
	"github.com/grunclepug/crashcart/internal/rootside"
)

// tool is something a command needs, and the packages that have it.
type tool struct {
	there        func() bool
	arch, debian string // Ubuntu's names are Debian's
}

var (
	nmcli    = tool{program("nmcli"), "networkmanager", "network-manager"}
	ip       = tool{program("ip"), "iproute2", "iproute2"}
	sudo     = tool{program("sudo"), "sudo", "sudo"}
	dnsmasq  = tool{program("dnsmasq"), "dnsmasq", "dnsmasq-base"}
	firewall = tool{program("nft", "iptables"), "nftables", "nftables"} // NetworkManager's NAT
	bsdtar   = tool{program("bsdtar"), "libarchive", "libarchive-tools"}
	gpgv     = tool{program("gpgv"), "gnupg", "gpgv"}
	keyring  = tool{func() bool { _, err := netboot.Keyring(); return err == nil }, "archlinux-keyring", "archlinux-keyring"}
	ipxe     = tool{func() bool { _, err := rootside.FindIPXE(); return err == nil }, "ipxe", "ipxe"}
)

// program looks for one of the programs, also where only root's PATH leads on
// Debian.
func program(names ...string) func() bool {
	return func() bool {
		return slices.ContainsFunc(names, func(name string) bool {
			if _, err := exec.LookPath(name); err == nil {
				return true
			}
			_, err := os.Stat(filepath.Join(sbin, name))
			return err == nil
		})
	}
}

// Tests replace these.
var (
	sbin      = "/usr/sbin"
	osRelease = "/etc/os-release"
)

// needs checks that what a command uses is installed.
func needs(tools ...tool) error {
	debian := debianLike()
	var missing []string
	for _, t := range tools {
		if t.there() {
			continue
		}
		if debian {
			missing = append(missing, t.debian)
		} else {
			missing = append(missing, t.arch)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	install := "sudo pacman -S --needed"
	if debian {
		install = "sudo apt install"
	}
	return errors.New("missing packages; install them with: " + install + " " + strings.Join(missing, " "))
}

// debianLike reports whether this is Debian or a system made from it.
func debianLike() bool {
	b, _ := os.ReadFile(osRelease)
	for line := range strings.Lines(string(b)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		if (key == "ID" || key == "ID_LIKE") && slices.Contains(strings.Fields(strings.Trim(value, `"'`)), "debian") {
			return true
		}
	}
	return false
}
