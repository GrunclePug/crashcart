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
	nmcli   = tool{program("nmcli"), "networkmanager", "network-manager"}
	ip      = tool{program("ip"), "iproute2", "iproute2"}
	sudo    = tool{program("sudo"), "sudo", "sudo"}
	dnsmasq = tool{program("dnsmasq"), "dnsmasq", "dnsmasq-base"}
	bsdtar  = tool{program("bsdtar"), "libarchive", "libarchive-tools"}
	gpgv    = tool{program("gpgv"), "gnupg", "gpgv"}
	keyring = tool{func() bool { _, err := netboot.Keyring(); return err == nil }, "archlinux-keyring", "archlinux-keyring"}
	// On Debian it is always there.
	debianKeyring = tool{netboot.HasDebianKeyring, "debian-archive-keyring", "debian-archive-keyring"}

	ssh  = tool{program("ssh-keygen"), "openssh", "openssh-client"}
	ipxe = tool{func() bool { _, err := rootside.FindIPXE(); return err == nil }, "ipxe", "ipxe"}
)

// firewall is what NetworkManager does the NAT with. On Ubuntu it is set to use
// iptables; elsewhere it takes what there is.
func firewall() tool {
	if like("ubuntu") {
		return tool{program("iptables"), "", "iptables"}
	}
	return tool{program("nft", "iptables"), "nftables", "nftables"}
}

// servingTools is what boot uses whatever it boots, and isoTools what the Arch
// ISO takes besides.
func servingTools() []tool { return []tool{sudo, nmcli, ip, dnsmasq, firewall(), ipxe} }
func isoTools() []tool     { return []tool{bsdtar, gpgv, keyring} }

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
	debian := like("debian")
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
	if !sudo.there() {
		install = "as root with: " + strings.TrimPrefix(install, "sudo ")
	} else {
		install = "with: " + install
	}
	return errors.New("missing packages; install them " + install + " " + strings.Join(missing, " "))
}

// like reports whether this is a distribution, or one made from it.
func like(distribution string) bool {
	return slices.Contains(strings.Fields(release("ID")+" "+release("ID_LIKE")), distribution)
}

// release returns a value from os-release, "" if it isn't there.
func release(key string) string {
	b, _ := os.ReadFile(osRelease)
	for line := range strings.Lines(string(b)) {
		if k, value, _ := strings.Cut(strings.TrimSpace(line), "="); k == key {
			return strings.Trim(value, `"'`)
		}
	}
	return ""
}
