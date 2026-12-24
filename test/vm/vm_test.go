//go:build vmtest

// Package vm tests crashcart as a whole, between two virtual machines on one
// virtual cable: a laptop, which runs Arch, Debian or Ubuntu with
// NetworkManager, and a target. 'make vm-test' runs it.
package vm

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grunclepug/crashcart/internal/frame"
	ft "github.com/grunclepug/crashcart/internal/frametest"
)

const mirror = "https://geo.mirror.pkgbuild.com/iso/latest/"

// The network cards.
const (
	wanMAC    = "52:54:00:00:00:01" // stands in for the laptop's Wi-Fi
	portMAC   = "52:54:00:00:00:02" // the wired port with the cable
	lanMAC    = "52:54:00:00:00:03" // another port, plugged into a real network
	targetMAC = "52:54:00:00:00:10"
)

func cache(t *testing.T) string {
	dir, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "crashcart", "vm")
}

type image struct{ iso, kernel, initramfs, options string }

var once sync.Once
var theImage image

// arch returns the current Arch ISO, downloaded once, with its kernel next to
// it for QEMU's direct kernel boot.
func arch(t *testing.T) image {
	t.Helper()
	once.Do(func() {
		dir := filepath.Join(cache(t), "iso")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		isos, _ := filepath.Glob(filepath.Join(dir, "archlinux-*.iso"))
		if len(isos) == 0 {
			sums := download(t, mirror+"sha256sums.txt", "")
			line := regexp.MustCompile(`([0-9a-f]{64})  (archlinux-[0-9.]+-x86_64\.iso)`).FindStringSubmatch(sums)
			if line == nil {
				t.Fatal("the mirror lists no ISO")
			}
			file := filepath.Join(dir, line[2])
			download(t, mirror+line[2]+".sig", file+".sig")
			if sum := download(t, mirror+line[2], file+".part"); sum != line[1] {
				t.Fatalf("%s: wrong checksum %s", line[2], sum)
			}
			if err := os.Rename(file+".part", file); err != nil {
				t.Fatal(err)
			}
			isos = []string{file}
		}
		iso := isos[len(isos)-1]
		x := strings.TrimSuffix(iso, ".iso")
		kernel, initramfs := "arch/boot/x86_64/vmlinuz-linux", "arch/boot/x86_64/initramfs-linux.img"
		if _, err := os.Stat(x); err != nil {
			work, err := os.MkdirTemp(dir, "x-")
			if err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("bsdtar", "-xf", iso, "-C", work, "--include", "loader/entries/01*", "--include", kernel, "--include", initramfs).CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			exec.Command("chmod", "-R", "u+w", work).Run() // the ISO's directories are read-only
			os.Rename(work, x)                             // another run may have been faster
		}
		entries, _ := filepath.Glob(x + "/loader/entries/01*")
		b, err := os.ReadFile(entries[0])
		if err != nil {
			t.Fatal(err)
		}
		options := regexp.MustCompile(`(?m)^options\s+(.*)$`).FindStringSubmatch(string(b))
		theImage = image{iso, filepath.Join(x, kernel), filepath.Join(x, initramfs), options[1]}
	})
	if theImage.iso == "" {
		t.Fatal("no Arch ISO")
	}
	return theImage
}

// download returns the text at a URL, or saves it and returns its checksum.
func download(t *testing.T, url, file string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", url, resp.Status)
	}
	if file == "" {
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// live returns the options that boot the ISO from a disk.
func live(t *testing.T, memory string) []string {
	i := arch(t)
	return []string{"-m", memory, "-kernel", i.kernel, "-initrd", i.initramfs,
		"-append", i.options + " copytoram=n cow_spacesize=1500M console=ttyS0 console=tty0",
		"-drive", "file=" + i.iso + ",if=virtio,format=raw,readonly=on"}
}

// cable returns the options for the two ends of a new virtual cable.
func cable(t *testing.T) (laptop, target []string) {
	dir := t.TempDir()
	end := func(own, other string) []string {
		return []string{"-netdev", fmt.Sprintf("dgram,id=cable,local.type=unix,local.path=%s/%s,remote.type=unix,remote.path=%s/%s", dir, own, dir, other)}
	}
	return end("a", "b"), end("b", "a")
}

const password = "crashcart"

const officeUUID = "11111111-2222-4333-8444-555555555555"

// office saves a profile for the wired port, which crashcart has to bring back.
// Ubuntu keeps it in netplan's files.
const office = "nmcli connection add type ethernet con-name office connection.uuid " + officeUUID + " " +
	"ifname '*' ethernet.mac-address " + portMAC + " ipv4.method manual ipv4.addresses 192.0.2.10/24 ipv4.never-default yes ipv6.method disabled >/dev/null"

// laptop boots the machine crashcart runs on: the Arch ISO, or what LAPTOP says.
// It gets the packages crashcart needs, and a user who has to type a password
// for sudo. The command profile sets up the wired port; if it is empty, the port
// has the profile NetworkManager makes up.
func laptop(t *testing.T, cableEnd []string, profile, packages string) *machine {
	t.Helper()
	settled := "2"
	if profile != "" {
		settled = "3"
	}
	// A disk for the user's cache, which has to hold the ISO's files.
	if err := os.MkdirAll(cache(t), 0o755); err != nil {
		t.Fatal(err)
	}
	disk, err := os.CreateTemp(cache(t), "disk-")
	if err != nil {
		t.Fatal(err)
	}
	disk.Close()
	t.Cleanup(func() { os.Remove(disk.Name()) })
	if err := os.Truncate(disk.Name(), 8<<30); err != nil {
		t.Fatal(err)
	}
	c, isCloud := distribution(t)
	var args []string
	if isCloud {
		args = []string{"-m", "2G", "-drive", "file=" + c.prepared(t) + ",if=virtio,format=qcow2,snapshot=on"}
	} else {
		args = live(t, "2G")
	}
	args = append(args, "-drive", "file="+disk.Name()+",if=virtio,format=raw,cache=unsafe", "-device", "virtio-net-pci,netdev=wan,mac="+wanMAC, "-netdev", "user,id=wan",
		"-device", "virtio-net-pci,netdev=cable,mac="+portMAC,
		"-device", "virtio-net-pci,netdev=lan,mac="+lanMAC, "-netdev", "user,id=lan,net=10.99.0.0/24,restrict=on",
		"-virtfs", "local,path="+filepath.Dir(arch(t).iso)+",mount_tag=iso,security_model=none,readonly=on",
		"-virtfs", "local,path="+binDir(t)+",mount_tag=bin,security_model=none,readonly=on")
	m := start(t, "laptop", append(args, cableEnd...)...)
	m.ready(t, 2*time.Minute)
	setup := `set -e
mkdir -p /mnt/{iso,bin}
for tag in iso bin; do mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576 $tag /mnt/$tag; done
install -m 755 /mnt/bin/crashcart /usr/local/bin/crashcart
`
	if isCloud {
		// Ubuntu's NetworkManager uses iptables, which makes its tables when they
		// are first used and never removes them.
		setup += `for chain in INPUT FORWARD "POSTROUTING -t nat"; do iptables -A $chain -j ACCEPT; iptables -D $chain -j ACCEPT; done
`
		if packages != "" {
			setup += `until curl -sf -o /dev/null https://archlinux.org; do sleep 0.5; done
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -q ` + packages + ` >/tmp/apt.log 2>&1 || { tail /tmp/apt.log; exit 1; }
`
		}
	} else {
		setup += `until systemctl is-active -q pacman-init; do sleep 0.5; done
until curl -sf -o /dev/null https://archlinux.org; do sleep 0.5; done
pacman -Sy --noconfirm --needed networkmanager ipxe nftables ` + packages + ` >/tmp/pacman.log || { tail /tmp/pacman.log; exit 1; }
systemctl disable --now systemd-networkd.socket systemd-networkd iwd >/dev/null 2>&1 || true
useradd -m tester; echo tester:` + password + ` | chpasswd
echo 'tester ALL=(ALL) ALL' > /etc/sudoers.d/tester
`
	}
	m.sh(t, setup+`cat > /etc/polkit-1/rules.d/50-tester.rules <<'END'
polkit.addRule(function(action, subject) {
	if (subject.user == "tester" && action.id.indexOf("org.freedesktop.NetworkManager.") == 0) return "yes";
});
END
mkfs.ext4 -q /dev/vdb
mkdir /home/tester/.cache; mount /dev/vdb /home/tester/.cache
chown -R tester: /home/tester/.cache
systemctl start NetworkManager
if [ -n "`+profile+`" ]; then
	`+profile+`
	nmcli connection up `+officeUUID+` >/dev/null
fi
until curl -sf -o /dev/null https://archlinux.org; do sleep 0.5; done
until [ "$(nmcli -t -f DEVICE,STATE device | grep -c '^[^l].*:connected$')" -ge `+settled+` ]; do sleep 0.5; done`)
	return m
}

func binDir(t *testing.T) string {
	dir, err := filepath.Abs("../../bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "crashcart")); err != nil {
		t.Fatalf("%v; run this with 'make vm-test'", err)
	}
	return dir
}

func (m *machine) iface(t *testing.T, mac string) string {
	t.Helper()
	return strings.TrimSpace(m.sh(t, `basename "$(dirname "$(grep -l `+mac+` /sys/class/net/*/address)")"`))
}

// crash runs crashcart as the user, in a terminal, and types the password when
// asked. The terminal's text is what screen returns.
func (m *machine) crash(t *testing.T, args string) {
	t.Helper()
	m.launch(t, args)
	eventually(t, 10*time.Second, "crashcart "+args+" starts", func() error {
		s := m.screen()
		if strings.Contains(s, "password for tester") || strings.Contains(s, "] Password:") { // sudo, sudo-rs
			m.keys(password, "Enter")
			return nil
		}
		if strings.Contains(s, "exit status") {
			return nil
		}
		return fmt.Errorf("no password prompt:\n%s", s)
	})
}

// launch is crash for a command that needs no password.
func (m *machine) launch(t *testing.T, args string) {
	t.Helper()
	m.sh(t, `runuser -u tester -- tmux kill-server 2>/dev/null; cd /home/tester
runuser -u tester -- env PATH=/usr/local/bin:/usr/bin:/bin XDG_CACHE_HOME=/home/tester/.cache tmux new-session -d -x 150 -y 50 'crashcart `+args+`; echo "exit status $?"; sleep 10000'`)
}

func (m *machine) screen() string {
	out, err := m.try("runuser -u tester -- tmux capture-pane -p -S -200 | sed -e :a -e '/^\\n*$/{$d;N;ba' -e '}'")
	if err != nil {
		return err.Error()
	}
	return out
}

func (m *machine) keys(keys ...string) {
	m.try("runuser -u tester -- tmux send-keys " + strings.Join(keys, " "))
}

// shows waits until crashcart has printed something.
func (m *machine) shows(t *testing.T, limit time.Duration, text string) {
	t.Helper()
	eventually(t, limit, "crashcart prints "+text, func() error {
		if s := m.screen(); !strings.Contains(s, text) {
			return fmt.Errorf("it shows\n%s", s)
		}
		return nil
	})
}

// state is everything crashcart must put back.
func (m *machine) state(t *testing.T) string {
	t.Helper()
	return m.sh(t, `sysctl net.ipv4.ip_forward net.ipv4.ip_dynaddr; sysctl -a 2>/dev/null | grep -E '\.(forwarding|accept_redirects|disable_ipv6|accept_ra|rp_filter|addr_gen_mode|use_tempaddr) = ' | grep -v veth
nft -s list ruleset; cat /etc/netplan/* 2>/dev/null; nmcli -t -f NAME,UUID,FILENAME connection show | sort
nmcli -t -f NAME,DEVICE,STATE connection show --active | grep ':activated$' | sort
ip -4 route | sort; ip -4 -br address
ls -A /etc/NetworkManager/dnsmasq-shared.d /etc/NetworkManager/system-connections
ls -d /run/crashcart-* /home/tester/.local/state/crashcart/{shell,session.json} 2>/dev/null
ps -C dnsmasq,crashcart,sudo -o args=; true`)
}

// same waits until the laptop is as it was.
func same(t *testing.T, m *machine, before string) {
	t.Helper()
	eventually(t, 15*time.Second, "the laptop is as it was", func() error {
		after := m.state(t)
		if after == before {
			return nil
		}
		var diff strings.Builder
		for line := range strings.Lines(before) {
			if !strings.Contains(after, line) {
				diff.WriteString("- " + line)
			}
		}
		for line := range strings.Lines(after) {
			if !strings.Contains(before, line) {
				diff.WriteString("+ " + line)
			}
		}
		return fmt.Errorf("changed:\n%s", diff.String())
	})
}

func TestShare(t *testing.T) {
	t.Parallel()
	a, b := cable(t)
	m := laptop(t, a, office, "")
	port := m.iface(t, portMAC)
	target := start(t, "target", append(append(live(t, "2G"), "-device", "virtio-net-pci,netdev=cable,mac="+targetMAC), b...)...)
	target.ready(t, 2*time.Minute)
	m.sh(t, "sysctl -q net.ipv4.conf.all.accept_redirects=0") // as ufw sets it
	before := m.state(t)

	m.crash(t, "share --iface "+port)
	m.shows(t, 30*time.Second, "now gives out addresses in 10.42.0.0/24")
	m.shows(t, 60*time.Second, targetMAC)
	m.shows(t, time.Second, "archiso")
	t.Logf("share:\n%s", m.screen())
	eventually(t, 30*time.Second, "the target is online", func() error {
		_, err := target.try("curl -sSf -m 5 -o /dev/null https://archlinux.org")
		return err
	})

	m.monitor(t, "set_link cable off")
	cut := time.Now()
	eventually(t, 5*time.Second, "dnsmasq ends", func() error {
		if out, err := m.try("pgrep -a dnsmasq"); err == nil {
			return fmt.Errorf("still there: %s", out)
		}
		return nil
	})
	t.Logf("dnsmasq was gone %v after the link", time.Since(cut).Round(10*time.Millisecond))
	m.shows(t, 5*time.Second, "The link was lost")
	m.monitor(t, "set_link cable on")
	eventually(t, 30*time.Second, "sharing resumes", func() error {
		_, err := m.try("pgrep -a dnsmasq")
		return err
	})
	eventually(t, 60*time.Second, "the target is online again", func() error {
		_, err := target.try("curl -sSf -m 5 -o /dev/null https://archlinux.org")
		return err
	})
	// Another connection NetworkManager shares keeps what it needs.
	m.sh(t, "nmcli connection add type dummy con-name other ifname other0 ipv4.method shared ipv4.addresses 10.99.9.1/24 ipv6.method disabled && nmcli connection up other")
	m.keys("C-c")
	m.shows(t, 15*time.Second, "exit status 0")
	if on := m.sh(t, "cat /proc/sys/net/ipv4/conf/other0/forwarding"); on != "1\n" {
		t.Errorf("another shared connection lost forwarding:\n%s", m.screen())
	}
	m.sh(t, "nmcli connection delete other; sysctl -q net.ipv4.ip_forward=0 net.ipv4.ip_dynaddr=0 net.ipv4.conf.all.accept_redirects=0")
	same(t, m, before)

	// Ctrl-Z must not freeze it, and Ctrl-\ must not end it without a cleanup.
	m.crash(t, "share --iface "+port)
	m.shows(t, 30*time.Second, "now gives out")
	m.keys("C-z")
	time.Sleep(500 * time.Millisecond)
	if out := m.sh(t, "ps -C crashcart -o stat="); strings.Contains(out, "T") {
		t.Errorf("Ctrl-Z stopped it: %s", out)
	}
	m.keys(`'C-\'`)
	m.shows(t, 15*time.Second, "exit status 0")
	same(t, m, before)

	// The terminal goes away.
	m.crash(t, "share --iface "+port)
	m.shows(t, 30*time.Second, "now gives out")
	m.sh(t, "runuser -u tester -- tmux kill-server")
	same(t, m, before)

	m.crash(t, "share --iface "+port)
	m.shows(t, 30*time.Second, "now gives out")
	m.sh(t, "pkill -KILL -x -u tester crashcart") // the root side sees that, and ends
	m.crash(t, "stop")
	m.shows(t, 15*time.Second, "Cleaned up.")
	same(t, m, before)
	m.crash(t, "share --iface "+port)
	m.shows(t, 30*time.Second, "now gives out")
	m.sh(t, "pkill -KILL -x crashcart") // the root side too
	m.crash(t, "stop")
	m.shows(t, 15*time.Second, "Cleaned up.")
	same(t, m, before)
	m.crash(t, "stop")
	m.shows(t, 15*time.Second, "Nothing was left behind.")
}

// TestFirewall shares past Docker's firewall and ufw, with the commands
// crashcart shows where NetworkManager doesn't get past them itself.
func TestFirewall(t *testing.T) {
	t.Parallel()
	a, b := cable(t)
	docker := "docker"
	if _, isCloud := distribution(t); isCloud {
		docker = "docker.io"
	}
	m := laptop(t, a, "", docker+" ufw")
	m.sh(t, "systemctl start docker; ufw --force enable")
	port := m.iface(t, portMAC)
	target := start(t, "target", append(append(live(t, "1500M"), "-device", "virtio-net-pci,netdev=cable,mac="+targetMAC), b...)...)
	target.ready(t, 2*time.Minute)
	before := m.state(t)
	m.crash(t, "share --iface "+port)
	m.shows(t, 30*time.Second, "now gives out")
	online := func() error {
		_, err := target.try("curl -sSf -m 5 -o /dev/null https://archlinux.org")
		return err
	}
	var undo string
	if !strings.HasPrefix(os.Getenv("LAPTOP"), "ubuntu") {
		time.Sleep(20 * time.Second)
		if strings.Contains(m.screen(), targetMAC) {
			t.Errorf("the firewalls block nothing:\n%s", m.screen())
		}
		fix := strings.Join(regexp.MustCompile(`(?m)^  sudo iptables .*$`).FindAllString(m.screen(), -1), "\n")
		t.Logf("share:\n%s", m.screen())
		m.sh(t, fix)
		undo = strings.ReplaceAll(fix, "-I", "-D")
	}
	m.shows(t, 90*time.Second, targetMAC)
	eventually(t, 15*time.Second, "the target is online", online)
	t.Logf("share:\n%s\n%s", m.screen(), m.sh(t, "nft list ruleset"))
	m.sh(t, undo)
	m.keys("C-c")
	m.shows(t, 15*time.Second, "exit status 0")
	same(t, m, before)
}

// TestRealNetwork plugs a port into a network with a DHCP server.
func TestRealNetwork(t *testing.T) {
	t.Parallel()
	a, _ := cable(t)
	packages := ""
	if os.Getenv("LAPTOP") == "debian-13" {
		packages = "ifupdown dhcpcd-base" // as an install without a desktop has
	}
	m := laptop(t, a, office, packages)
	lan := m.iface(t, lanMAC)
	before := m.state(t)
	m.crash(t, "share --iface "+lan)
	m.shows(t, 30*time.Second, "exit status 1")
	m.shows(t, time.Second, "refusing to serve: a DHCP server already answers on this cable: 10.99.0.2")
	m.crash(t, "boot --iface "+lan+" /mnt/iso/"+filepath.Base(arch(t).iso))
	m.shows(t, 90*time.Second, "exit status 1")
	m.shows(t, time.Second, "refusing to serve: a DHCP server already answers")
	same(t, m, before)
	m.crash(t, "share --iface "+m.iface(t, wanMAC))
	m.shows(t, 30*time.Second, "is what connects this laptop to the internet")
	// A port that isn't NetworkManager's, as on a server, and what the README
	// says to do about it.
	var take, hand string
	switch os.Getenv("LAPTOP") {
	case "ubuntu-24.04", "ubuntu-26.04":
		take = `printf 'network:\n  ethernets:\n    ` + lan + `:\n      renderer: networkd\n      dhcp4: true\n' >/etc/netplan/60-server.yaml
chmod 600 /etc/netplan/*; netplan apply`
		hand = "sed -i 's/renderer: networkd/renderer: NetworkManager/' /etc/netplan/60-server.yaml; netplan apply"
	case "debian-13":
		take = "printf 'allow-hotplug " + lan + "\\niface " + lan + " inet dhcp\\n' >>/etc/network/interfaces; systemctl restart NetworkManager; ifup " + lan
		hand = "ifdown " + lan + "; sed -i '/" + lan + "/d' /etc/network/interfaces; systemctl restart NetworkManager"
	default:
		take = "printf '[keyfile]\\nunmanaged-devices=interface-name:" + lan + "\\n' >/etc/NetworkManager/conf.d/99-test.conf; systemctl restart NetworkManager"
		hand = "rm /etc/NetworkManager/conf.d/99-test.conf; systemctl restart NetworkManager"
	}
	const online = "; nm-online -q -t 20; nmcli device status"
	t.Logf("not NetworkManager's:\n%s", m.sh(t, take+online))
	m.crash(t, "share --iface "+lan)
	m.shows(t, 30*time.Second, "exit status 1")
	m.shows(t, time.Second, "NetworkManager doesn't manage "+lan)
	t.Logf("NetworkManager's again:\n%s", m.sh(t, hand+online))
	m.crash(t, "share --iface "+lan)
	m.shows(t, 30*time.Second, "exit status 1")
	m.shows(t, time.Second, "refusing to serve: a DHCP server already answers")
	m.crash(t, "where --iface "+lan)
	m.shows(t, 80*time.Second, "exit status 0")
	m.shows(t, time.Second, "DHCP      10.99.0.2 gives out addresses in 10.99.0.0/24")
	t.Logf("where:\n%s", m.screen())
}

// fixed gives a target an address of its own, a web page and an SSH server,
// and nothing that would make it send anything.
func fixed(t *testing.T, m *machine, address string) {
	t.Helper()
	m.sh(t, `systemctl mask -q --runtime --now systemd-networkd systemd-resolved
dev=$(basename "$(dirname "$(grep -l `+targetMAC+` /sys/class/net/*/address)")")
sysctl -qw net.ipv6.conf.$dev.disable_ipv6=1
ip addr flush dev $dev; ip addr add `+address+` dev $dev; ip link set $dev up
systemctl start sshd
systemctl is-active -q web || systemd-run -q --unit web --working-directory /srv python3 -m http.server 80
until curl -sf -o /dev/null http://localhost/; do sleep 0.2; done`)
}

func TestFind(t *testing.T) {
	t.Parallel()
	a, b := cable(t)
	// The user's own profile may have the name of crashcart's.
	m := laptop(t, a, strings.Replace(office, "con-name office", "con-name crashcart", 1), "")
	port := m.iface(t, portMAC)
	target := start(t, "target", append(append(live(t, "1500M"), "-device", "virtio-net-pci,netdev=cable,mac="+targetMAC), b...)...)
	target.ready(t, 2*time.Minute)
	before := m.state(t)
	online := func() {
		t.Helper()
		m.sh(t, "curl -sSf -m 10 -o /dev/null https://archlinux.org")
	}

	fixed(t, target, "192.168.88.1/24")
	m.crash(t, "find --iface "+port)
	m.shows(t, 30*time.Second, "Found "+targetMAC)
	m.shows(t, 10*time.Second, "http://192.168.88.1/")
	m.shows(t, time.Second, "ssh <user>@192.168.88.1")
	m.sh(t, "curl -sSf -m 5 -o /dev/null http://192.168.88.1/")
	t.Logf("find:\n%s", m.screen())
	online()

	// The device restarts with another address.
	m.monitor(t, "set_link cable off")
	m.shows(t, 5*time.Second, "The link was lost")
	fixed(t, target, "172.16.5.1/24")
	m.monitor(t, "set_link cable on")
	target.sh(t, "ping -c 3 -W 1 172.16.5.9 >/dev/null || true")
	m.shows(t, 30*time.Second, "http://172.16.5.1/")
	m.sh(t, "curl -sSf -m 5 -o /dev/null http://172.16.5.1/")
	m.keys("C-c")
	m.shows(t, 15*time.Second, "exit status 0")
	same(t, m, before)

	// In the subnet of the laptop's other connection.
	fixed(t, target, "10.0.2.77/24")
	m.crash(t, "find --iface "+port)
	target.sh(t, "ping -c 3 -W 1 10.0.2.99 >/dev/null || true") // sweeping to 10.0.2.77 would take hours
	m.shows(t, 30*time.Second, "http://10.0.2.77/")
	m.shows(t, time.Second, "so only 10.0.2.77 goes over the cable")
	m.sh(t, "curl -sSf -m 5 -o /dev/null http://10.0.2.77/")
	t.Logf("find in the same subnet:\n%s\n%s", m.screen(), m.sh(t, "ip -4 route; ip -4 -br addr"))
	online()
	m.keys("C-c")
	m.shows(t, 15*time.Second, "exit status 0")
	same(t, m, before)

	// With the address of the laptop's gateway.
	fixed(t, target, "10.0.2.2/24")
	m.crash(t, "find --iface "+port)
	target.sh(t, "ping -c 3 -W 1 10.0.2.99 >/dev/null || true")
	m.shows(t, 30*time.Second, "exit status 1")
	m.shows(t, time.Second, "is also the gateway of")
	online()
	same(t, m, before)
}

// firmware returns the options for a bare target that boots from the network.
func firmware(t *testing.T, uefi bool) []string {
	if !uefi {
		// QEMU's network ROM is iPXE already, and is served as such. BIOS_ROM
		// is another one, which asks for a network boot as other BIOSes do.
		card := "virtio-net-pci,netdev=cable,mac=" + targetMAC
		if rom := os.Getenv("BIOS_ROM"); rom != "" {
			card += ",romfile=" + rom
		}
		return []string{"-boot", "n", "-device", card, "-vga", "none"} // a machine without a screen
	}
	vars, err := os.ReadFile(ovmf("OVMF_VARS.4m.fd"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "vars.fd")
	if err := os.WriteFile(file, vars, 0o644); err != nil {
		t.Fatal(err)
	}
	// Without its option ROM, which is iPXE, the network card is booted by the
	// firmware's own PXE client, as on a real machine.
	return []string{"-boot", "n", "-device", "virtio-net-pci,netdev=cable,romfile=,mac=" + targetMAC, "-device", "virtio-rng-pci",
		"-drive", "if=pflash,format=raw,readonly=on,file=" + ovmf("OVMF_CODE.4m.fd"),
		"-drive", "if=pflash,format=raw,file=" + file}
}

func TestBootUEFI(t *testing.T) { t.Parallel(); testBoot(t, true) }
func TestBootBIOS(t *testing.T) { t.Parallel(); testBoot(t, false) }

func testBoot(t *testing.T, uefi bool) {
	a, b := cable(t)
	m := laptop(t, a, office, "")
	port := m.iface(t, portMAC)
	before := m.state(t)
	m.crash(t, "boot --iface "+port+" /mnt/iso/"+filepath.Base(arch(t).iso))
	m.shows(t, 5*time.Minute, "has a link") // once the ISO is checked and unpacked
	m.shows(t, 30*time.Second, "now gives out addresses")
	if out, err := m.try("ls -A /etc/NetworkManager/dnsmasq-shared.d | grep ."); err == nil {
		t.Errorf("the drop-in is still there: %s", out)
	}
	target := start(t, "target", append(append([]string{"-m", env("TARGET_MEMORY", "4G")}, firmware(t, uefi)...), b...)...)
	// Real network cards drop the link whenever another driver takes over. A
	// virtual one doesn't, so the UEFI test does it.
	flap := func(down time.Duration) {
		t.Helper()
		losses := func() int { return strings.Count(m.screen(), "The link was lost") }
		before := losses()
		for _, m := range []*machine{m, target} {
			m.monitor(t, "set_link cable off")
		}
		eventually(t, 5*time.Second, "crashcart notices the link is gone", func() error {
			if losses() == before {
				return errors.New(m.screen())
			}
			return nil
		})
		time.Sleep(down)
		for _, m := range []*machine{m, target} {
			m.monitor(t, "set_link cable on")
		}
	}
	if uefi {
		m.shows(t, 90*time.Second, "asks to boot from the network: UEFI.")
		target.serial(t, time.Minute, `iPXE initialising devices`)
		flap(2 * time.Second)
	} else if os.Getenv("BIOS_ROM") != "" {
		m.shows(t, 90*time.Second, "asks to boot from the network: BIOS.")
		m.shows(t, 30*time.Second, "10.42.0.230 ")
		time.Sleep(time.Second)
		flap(time.Second)
	}
	m.shows(t, 90*time.Second, "iPXE is loaded")
	m.shows(t, 60*time.Second, "loading the initramfs")
	if uefi {
		target.serial(t, time.Minute, `initramfs-linux\.img\.\.\.[^\n]*ok`)
		time.Sleep(time.Second)
		flap(3 * time.Second)
	}
	m.shows(t, 2*time.Minute, "loading the ISO's root filesystem")
	if uefi {
		m.shows(t, time.Minute, "% of")
		eventually(t, 3*time.Minute, "the root filesystem is loaded", func() error {
			if s := m.screen(); strings.Contains(s, "% of") {
				return fmt.Errorf("it shows\n%s", s)
			}
			return nil
		})
		time.Sleep(2 * time.Second)
		flap(3 * time.Second)
	}
	m.shows(t, 4*time.Minute, "the Arch ISO is up")
	m.shows(t, time.Minute, "downloading arcus-install")
	target.ready(t, time.Minute)
	eventually(t, time.Minute, "the installer runs on the target's screen", func() error {
		out, err := target.try(`ps -C arcus-install -o tty=,args= && ls /root`)
		if err == nil && !strings.HasPrefix(out, "tty1 ") {
			err = fmt.Errorf("got %q", out)
		}
		return err
	})
	if uefi {
		time.Sleep(2 * time.Second) // for the screenshot
		target.screenshot(t, "installer")
	}
	m.logIn(t)
	t.Logf("boot:\n%s\n%s", m.screen(), target.sh(t, "free -m; df -h | grep -E 'archiso|airootfs'; cat /proc/cmdline"))
	target.sh(t, "curl -sSf -m 10 -o /dev/null https://archlinux.org")
	m.keys("C-c")
	m.shows(t, 15*time.Second, "exit status 0")
	same(t, m, before)
	m.recorded(t, target, "boot")
	m.launch(t, "shell")
	m.shows(t, 10*time.Second, "no machine to log in to")
}

// logIn gets into the machine that boot started: with a command, a file and a
// shell.
func (m *machine) logIn(t *testing.T) {
	t.Helper()
	m.shows(t, 30*time.Second, "ready for 'crashcart shell'")
	const ssh = "cd /home/tester && runuser -u tester -- "
	if out := m.sh(t, ssh+`crashcart shell 'echo "$(id -un)@$(uname -n)"; exit 7' || echo "status $?"`); out != "root@archiso\nstatus 7\n" {
		t.Errorf("a command: %q", out)
	}
	m.sh(t, `echo hello >/tmp/file`)
	if out := m.sh(t, ssh+`scp -q -F /home/tester/.local/state/crashcart/shell/ssh_config /tmp/file target:/tmp/ && `+ssh+`crashcart shell cat /tmp/file`); out != "hello\n" {
		t.Errorf("a file: %q", out)
	}
	m.sh(t, "runuser -u tester -- tmux new-window 'crashcart shell; echo \"exit status $?\"; sleep 10000'")
	m.shows(t, 15*time.Second, "root@archiso")
	m.keys("'tty; exit 3'", "Enter")
	m.shows(t, 15*time.Second, "/dev/pts/")
	m.shows(t, 15*time.Second, "exit status 3")
	m.sh(t, "runuser -u tester -- tmux kill-window")
}

// recorded checks the recording of the last session, also with the tcpdump that
// is on the Arch ISO.
func (m *machine) recorded(t *testing.T, target *machine, command string) {
	t.Helper()
	b, entries := m.recording(t, command)
	asks, offers := 0, 0
	var said []string
	for _, e := range entries {
		if e.Frame == nil {
			said = append(said, e.Message)
		} else if f, ok := frame.Parse(e.Frame); !ok {
			t.Errorf("recorded %x", e.Frame)
		} else if d, ok := frame.FrameDHCP(f); ok && d.Reply && e.Sent {
			offers++
		} else if ok {
			asks++
		}
	}
	if asks == 0 || offers == 0 || said[len(said)-1] != "Ended: context canceled" {
		t.Errorf("%d DHCP requests and %d answers in it", asks, offers)
	}
	t.Logf("recorded %d bytes, %d entries, with these messages:\n%s", len(b), len(entries), strings.Join(said, "\n"))
	target.sh(t, "base64 -d >/tmp/x.pcapng <<<"+base64.StdEncoding.EncodeToString(b[:min(len(b), 60_000)])+
		"; tcpdump -n -r /tmp/x.pcapng 2>&1 | grep -q 'BOOTP/DHCP, Reply'")
}

// recording returns the command's newest one, which may still be growing.
func (m *machine) recording(t *testing.T, command string) ([]byte, []ft.Recorded) {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(m.sh(t, "base64 -w 0 $(ls /home/tester/.local/state/crashcart/recordings/"+command+"-*.pcapng | tail -n 1)"))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ft.Recording(b)
	if err != nil {
		t.Error(err)
	}
	return b, entries
}

// TestMemtest boots the memory test of a cached ISO with both kinds of
// firmware, and without internet.
func TestMemtest(t *testing.T) {
	t.Parallel()
	a, b := cable(t)
	m := laptop(t, a, office, "")
	iso := filepath.Base(arch(t).iso)
	m.sh(t, `cd /home/tester/.cache; dir=crashcart/iso/`+strings.TrimSuffix(iso, ".iso")+`
mkdir -p $dir; bsdtar -x -C $dir -f /mnt/iso/`+iso+` 'boot/memtest86+/memtest'; chown -R tester: crashcart`)
	wan := m.iface(t, wanMAC)
	m.monitor(t, "set_link wan off")
	eventually(t, 30*time.Second, "the laptop is offline", func() error {
		_, err := m.try(`[ "$(nmcli -g GENERAL.STATE device show ` + wan + `)" = "20 (unavailable)" ]`)
		return err
	})
	before := m.state(t)
	m.crash(t, "boot memtest --iface "+m.iface(t, portMAC))
	m.shows(t, 2*time.Minute, "now gives out addresses")
	for _, uefi := range []bool{false, true} {
		options := firmware(t, uefi)
		if !uefi {
			options = append(options, "-vga", "std")
		}
		target := start(t, "target", append(append([]string{"-m", "512M"}, options...), b...)...)
		eventually(t, 90*time.Second, "the memory test is on the screen", func() error {
			if blue := target.blue(t); blue < 0.5 {
				return fmt.Errorf("%.0f%% of it is blue", 100*blue)
			}
			return nil
		})
		target.screenshot(t, fmt.Sprintf("memtest-%v", uefi))
		if !strings.Contains(m.screen(), "loading the memory test") {
			t.Errorf("crashcart shows\n%s", m.screen())
		}
		target.stop()
	}
	t.Logf("boot:\n%s", m.screen())
	m.keys("C-c")
	m.shows(t, 15*time.Second, "exit status 0")
	same(t, m, before)
}

// blue returns how much of the machine's screen has the memory test's colour.
func (m *machine) blue(t *testing.T) float64 {
	t.Helper()
	file := filepath.Join(m.dir, "screen.png")
	os.Remove(file)
	m.monitor(t, "screendump "+file+" -f png")
	f, err := os.Open(file)
	if err != nil {
		return 0
	}
	defer f.Close()
	screen, err := png.Decode(f)
	if err != nil {
		return 0
	}
	blue, all := 0, 0
	for y := screen.Bounds().Min.Y; y < screen.Bounds().Max.Y; y += 3 {
		for x := screen.Bounds().Min.X; x < screen.Bounds().Max.X; x += 3 {
			all++
			if r, g, b, _ := screen.At(x, y).RGBA(); b > 0x8000 && r < 0x3000 && g < 0x3000 {
				blue++
			}
		}
	}
	return float64(blue) / float64(all)
}

// TestDebian boots Debian's installer up to the point where it has a network,
// which it asks for after three questions.
func TestDebian(t *testing.T) {
	t.Parallel()
	a, b := cable(t)
	packages := ""
	if os.Getenv("LAPTOP") != "debian-13" {
		packages = "debian-archive-keyring"
	}
	m := laptop(t, a, office, packages)
	before := m.state(t)
	m.crash(t, "boot debian --iface "+m.iface(t, portMAC))
	m.shows(t, 3*time.Minute, "now gives out addresses")
	target := start(t, "target", append(append([]string{"-m", "1G"}, firmware(t, true)...), b...)...)
	m.shows(t, 2*time.Minute, "loading Debian's installer")
	started, dropped, asked := time.Now(), false, false
	eventually(t, 3*time.Minute, "the installer has an address", func() error {
		_, entries := m.recording(t, "boot")
		asked = false
		for _, e := range entries {
			f, _ := frame.Parse(e.Frame)
			d, ok := frame.FrameDHCP(f)
			asked = asked || ok && d.Class == "d-i"
			if asked && ok && d.Type == frame.DHCPAck {
				return nil
			}
		}
		if !asked && time.Since(started) > 20*time.Second { // Enter would also end its wait for an answer
			target.monitor(t, "sendkey ret")
			if !dropped { // as a network card does when its driver starts, a few seconds before that
				dropped = true
				m.monitor(t, "set_link cable off")
				time.Sleep(2 * time.Second)
				m.monitor(t, "set_link cable on")
			}
		}
		time.Sleep(2 * time.Second)
		return errors.New("it hasn't")
	})
	eventually(t, 30*time.Second, "it asks the next question", func() error {
		time.Sleep(2 * time.Second)
		if target.blue(t) > 0.95 {
			return errors.New("its screen is empty")
		}
		return nil
	})
	target.screenshot(t, "installer")
	t.Logf("boot:\n%s", m.screen())
	m.keys("C-c")
	m.shows(t, 15*time.Second, "exit status 0")
	same(t, m, before)
}

// TestOffline downloads what boot needs, over a connection that breaks, and
// boots a machine once there is no internet.
func TestOffline(t *testing.T) {
	t.Parallel()
	a, b := cable(t)
	m := laptop(t, a, office, "")
	m.launch(t, "fetch")
	m.shows(t, 5*time.Minute, ".iso: 1")
	m.monitor(t, "set_link wan off")
	time.Sleep(45 * time.Second)
	m.monitor(t, "set_link wan on")
	m.shows(t, 20*time.Minute, "exit status 0")
	m.shows(t, time.Second, "'crashcart boot' has all it needs, also without internet")
	t.Logf("fetch:\n%s", m.screen())
	m.launch(t, "fetch")
	m.shows(t, time.Minute, "exit status 0") // there already

	m.monitor(t, "set_link wan off")
	m.launch(t, "fetch")
	m.shows(t, 2*time.Minute, "exit status 1")
	m.crash(t, "boot --iface "+m.iface(t, portMAC))
	m.shows(t, 2*time.Minute, "now gives out addresses")
	start(t, "target", append(append([]string{"-m", "4G"}, firmware(t, false)...), b...)...)
	m.shows(t, 10*time.Minute, "ready for 'crashcart shell'")
	t.Logf("boot:\n%s", m.screen())
	m.logIn(t)
	m.keys("C-c")
	m.shows(t, 15*time.Second, "exit status 0")
}
