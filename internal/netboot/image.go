package netboot

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

// Image is something a machine can boot. In its scripts, @BASE@ stands for the
// address it is served from.
type Image struct {
	files   []file
	ipxe    string
	start   string // what the Arch ISO runs once it is up
	hostKey func(machine netip.Addr, key string) error
}

// file is one that the machine downloads.
type file struct {
	name string // in its URL
	path string // on the laptop
	what string // the stage that asking for it shows, empty for none
	long bool   // show how much of it was sent
}

// Arch is the Arch ISO, from a directory that LatestISO made. It lets the
// laptop in with an SSH key, and then calls hostKey with the key of its own
// server. With a directory from Arcus, it ends at the installer's first screen.
func Arch(iso, arcus, key string, hostKey func(machine netip.Addr, key string) error) *Image {
	options := "archisobasedir=arch archiso_http_srv=@BASE@/ ip=dhcp " + bootIF
	in := func(name string) string { return filepath.Join(iso, name) }
	files := []file{
		{name: kernelFile, path: in(kernelFile), what: "loading the kernel"},
		{name: initramfsFile, path: in(initramfsFile), what: "loading the initramfs"},
		{name: rootFile, path: in(rootFile), what: "Linux is up; loading the ISO's root filesystem", long: true},
	}
	// The kernel checks the root filesystem's signature with the certificate in
	// the initramfs, if the ISO has one.
	if exists(in(rootSigFile)) {
		options += " cms_verify=y"
		files = append(files, file{name: rootSigFile, path: in(rootSigFile)})
	}
	if arcus != "" {
		files = append(files,
			file{name: "arcus-install", path: filepath.Join(arcus, "arcus-install"),
				what: "downloading arcus-install; it starts on the target's screen"},
			file{name: "arcus", path: filepath.Join(arcus, "arcus")})
	}
	return &Image{files: files, start: startScript(key, arcus != ""), hostKey: hostKey,
		ipxe: ipxeScript("the Arch ISO", kernelFile, options+" script=@BASE@/start.sh", initramfsFile)}
}

// Memtest is the memory test of an Arch ISO. The same file is a program for UEFI
// and, to a BIOS, a Linux kernel.
func Memtest(iso string) (*Image, error) {
	path := filepath.Join(iso, memtestFile)
	if !exists(path) {
		return nil, fmt.Errorf("%s has no memory test. If an older crashcart downloaded it, 'crashcart fetch' gets one that has", filepath.Base(iso))
	}
	return &Image{
		files: []file{{name: "memtest", path: path, what: "loading the memory test; it runs on the target's screen"}},
		ipxe:  ipxeScript("the memory test", "memtest", "", ""),
	}, nil
}

// Debian is Debian's installer, from a directory that Fetcher.Debian made.
func Debian(dir string) *Image {
	var files []file
	for i, what := range []string{"loading the kernel", "loading Debian's installer; it starts on the target's screen"} {
		files = append(files, file{name: debianFiles[i], path: filepath.Join(dir, debianFiles[i]), what: what})
	}
	// The link drops when the installer's driver takes over the network card, and
	// crashcart checks the new one before it answers. The installer would only
	// wait for 25 seconds.
	const patient = " netcfg/dhcp_timeout=60"
	return &Image{files: files, ipxe: ipxeScript("Debian's installer", debianFiles[0], bootIF+patient, debianFiles[1])}
}

// bootIF makes both systems use the port the machine booted from.
const bootIF = "BOOTIF=01-${netX/mac:hexhyp}"

// ipxeScript boots a kernel, and an initramfs unless that is empty.
func ipxeScript(name, kernel, options, initramfs string) string {
	script := "#!ipxe\necho crashcart: loading " + name + "\n"
	if initramfs != "" {
		script += "kernel @BASE@/" + kernel + " initrd=" + filepath.Base(initramfs) + " " + options + " || goto failed\n" +
			"initrd @BASE@/" + initramfs + " || goto failed\n"
	} else {
		script += "kernel @BASE@/" + kernel + " || goto failed\n"
	}
	return script + `boot || goto failed
:failed
echo crashcart: this didn't work. Press a key for a shell.
prompt
shell
`
}

// startScript runs on the target's first console once the ISO is up. It lets
// the laptop in over SSH, and ends at the installer's screen: nothing is
// installed until someone confirms it there.
func startScript(key string, arcus bool) string {
	script := `#!/bin/bash
cd /root || exit 1
get() { curl -fsS --retry 10 --retry-all-errors --retry-delay 2 "$@"; }
mkdir -p .ssh && chmod 700 .ssh && echo '@KEY@' >.ssh/authorized_keys && systemctl start sshd &&
	get -T /etc/ssh/ssh_host_ed25519_key.pub @BASE@/hostkey ||
	echo "crashcart: this machine can't be reached over SSH"
`
	if arcus {
		script += `for f in arcus-install arcus; do
	get -o "$f" "@BASE@/$f" || {
		echo "crashcart: can't download $f"
		exit 1
	}
	chmod +x "$f"
done
`
	}
	script += `# The download of the root filesystem, which has been copied since.
umount /run/archiso/httpspace 2>/dev/null
`
	if arcus {
		script += `./arcus-install
echo "To start the installer again: /root/arcus-install"
`
	}
	return strings.Replace(script, "@KEY@", key, 1)
}
