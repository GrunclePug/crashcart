//go:build vmtest

package vm

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"
)

// cloud is a distribution whose cloud image, set up like its desktop, can be
// the laptop. LAPTOP picks one by its name.
type cloud struct {
	dir, file string // the image's place on the web
	sums      string // the list of checksums next to it
	hash      func() hash.Hash
	setup     string // makes NetworkManager manage the ports
}

var onceCloud sync.Once

var clouds = map[string]cloud{
	"debian-13":    {"https://cloud.debian.org/images/cloud/trixie/latest/", "debian-13-generic-amd64.qcow2", "SHA512SUMS", sha512.New, debianSetup},
	"ubuntu-24.04": {"https://cloud-images.ubuntu.com/releases/noble/release/", "ubuntu-24.04-server-cloudimg-amd64.img", "SHA256SUMS", sha256.New, ubuntuSetup},
	"ubuntu-26.04": {"https://cloud-images.ubuntu.com/releases/resolute/release/", "ubuntu-26.04-server-cloudimg-amd64.img", "SHA256SUMS", sha256.New, ubuntuSetup},
}

const debianSetup = `
apt-get purge -y -q cloud-init netplan.io systemd-resolved
rm -rf /etc/netplan /etc/network/interfaces.d/* /etc/resolv.conf
systemctl disable systemd-networkd.socket systemd-networkd
printf 'auto lo\niface lo inet loopback\n' >/etc/network/interfaces`

// On Ubuntu, netplan has the network settings, and hands them to
// NetworkManager on a desktop.
const ubuntuSetup = `
touch /etc/cloud/cloud-init.disabled
rm -f /etc/netplan/*
printf 'network:\n  version: 2\n  renderer: NetworkManager\n' >/etc/netplan/01-network-manager-all.yaml
chmod 600 /etc/netplan/*
systemctl disable systemd-networkd.socket systemd-networkd systemd-networkd-wait-online`

// prepared returns a disk with the distribution set up, made once. The packages
// are the ones crashcart itself asks for.
func (c cloud) prepared(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(cache(t), "cloud")
	disk := filepath.Join(dir, os.Getenv("LAPTOP")+".qcow2")
	onceCloud.Do(func() {
		if _, err := os.Stat(disk); err == nil {
			return
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		base := filepath.Join(dir, c.file)
		if _, err := os.Stat(base); err != nil {
			sums := download(t, c.dir+c.sums, "")
			line := regexp.MustCompile(`(?m)^([0-9a-f]+) [ *]` + regexp.QuoteMeta(c.file) + `$`).FindStringSubmatch(sums)
			if line == nil {
				t.Fatalf("%s doesn't list %s", c.sums, c.file)
			}
			download(t, c.dir+c.file, base+".part")
			f, err := os.Open(base + ".part")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			h := c.hash()
			if _, err := io.Copy(h, f); err != nil {
				t.Fatal(err)
			}
			if sum := hex.EncodeToString(h.Sum(nil)); sum != line[1] {
				t.Fatalf("%s: wrong checksum %s", c.file, sum)
			}
			if err := os.Rename(base+".part", base); err != nil {
				t.Fatal(err)
			}
		}
		seed := t.TempDir()
		for file, content := range map[string]string{
			"meta-data": "instance-id: crashcart\nlocal-hostname: laptop\n",
			"user-data": "#cloud-config\npackages: [qemu-guest-agent]\nruncmd: [[systemctl, start, qemu-guest-agent]]\n",
		} {
			if err := os.WriteFile(filepath.Join(seed, file), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := exec.Command(env("QEMU_IMG", "qemu-img"), "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, disk+".part", "12G").CombinedOutput(); err != nil {
			t.Fatalf("qemu-img: %v: %s", err, out)
		}
		m := start(t, "prepare", "-m", "2G", "-drive", "file="+disk+".part,if=virtio,format=qcow2,cache=unsafe",
			"-drive", "file=fat:"+seed+",if=virtio,format=vvfat,label=cidata,readonly=on",
			"-virtfs", "local,path="+binDir(t)+",mount_tag=bin,security_model=none,readonly=on",
			"-device", "virtio-net-pci,netdev=wan,mac="+wanMAC, "-netdev", "user,id=wan")
		m.ready(t, 5*time.Minute)
		t.Logf("prepare:\n%s", m.sh(t, `set -e
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null || true
apt-get install -y -q network-manager polkitd tmux curl nftables openssh-server >/tmp/apt.log || { tail /tmp/apt.log; exit 1; }
useradd -m -s /bin/bash -G sudo tester; echo tester:`+password+` | chpasswd
mkdir -p /mnt/bin
mount -t 9p -o trans=virtio,version=9p2000.L bin /mnt/bin
install -m 755 /mnt/bin/crashcart /usr/local/bin/crashcart
# What it says is missing is what the README has to list.
hint=$(runuser -u tester -- env PATH=/usr/local/bin:/usr/bin:/bin crashcart boot 2>&1 | sed -n 's/.*install them with: sudo //p')
echo "$hint"
$hint -y -q >/tmp/apt.log 2>&1 || { tail /tmp/apt.log; exit 1; }
rm /usr/local/bin/crashcart
apt-get install -y -q --download-only docker.io ufw >/tmp/apt.log # for TestFirewall`+c.setup+`
systemctl enable NetworkManager
sync`))
		m.try("systemctl poweroff")
		off := make(chan error, 1)
		go func() { off <- m.proc.Wait() }()
		select {
		case err := <-off:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Minute):
			t.Fatal("it didn't shut down")
		}
		if err := os.Rename(disk+".part", disk); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := os.Stat(disk); err != nil {
		t.Fatal(err)
	}
	return disk
}

// distribution returns the one LAPTOP names, or false for the Arch ISO.
func distribution(t *testing.T) (cloud, bool) {
	t.Helper()
	name := env("LAPTOP", "arch")
	c, ok := clouds[name]
	if !ok && name != "arch" {
		t.Fatalf("LAPTOP=%s: not one of arch, debian-13, ubuntu-24.04 and ubuntu-26.04", name)
	}
	return c, ok
}
