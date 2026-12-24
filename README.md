# crashcart

Turns a laptop's Ethernet port into a repair kit for machines with no screen or no network.

## Overview

Plug a cable from your laptop into a machine that needs help, and crashcart gives it internet, finds its address, or boots the Arch ISO, a memory test or Debian's installer on it. Plugged into a wall socket or a switch instead, it tells you where that cable leads. It is for anyone who looks after servers, routers and small boards with a laptop, and ships as a single static binary for Arch Linux, Debian and Ubuntu.

## Features

* **Share**: gives the machine on the cable internet through the laptop's Wi-Fi, and shows the address it got.
* **Find**: finds a device whose address nobody remembers, puts the laptop on its network, and shows how to reach its web page or SSH.
* **Where**: shows the switch, port and VLAN behind a cable, and whether a DHCP server answers there.
* **Boot**: starts a machine from the network, without a USB stick: the Arch ISO with the [`arcus`](https://github.com/grunclepug/arcus) installer, a memory test, or Debian's installer.
* **Shell**: logs in to the Arch ISO it booted over SSH, so that a machine without a screen can be repaired too.
* **Works offline**: `crashcart fetch` downloads what `boot` needs ahead of time.
* **Never serves a real network**: checks every cable before it gives out addresses, keeps watching while it does, and has no option to skip that.
* **Leaves nothing behind**: uses one NetworkManager profile that only exists in memory, and puts the port back when it ends.
* **Recordings**: keeps what the last sessions saw on the cable, to find out later why one failed.
* **Small root part**: runs as you, and uses `sudo` only to open a raw socket on the wired port, to put IP forwarding back after sharing, and to keep one fixed file for that and one for `boot`.
* **Single static binary**: pure Go, with no libraries besides Go's own and [`rig`](https://github.com/grunclepug/rig).

## Installation

### Requirements

* The laptop: Arch Linux, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 on x86-64, with NetworkManager managing the wired port
* An account that may use `sudo` and change network settings, logged in at the laptop itself: one in the `wheel` group on Arch, or in the `sudo` group on Debian and Ubuntu
* The packages below
* To build from source: Go 1.27.5 or newer and Make

| | Arch | Debian and Ubuntu |
|---|------|-------------------|
| Every command | `networkmanager iproute2 sudo` | `network-manager iproute2 sudo` |
| Also `share` and `boot` | `dnsmasq nftables` | `dnsmasq-base`, and `nftables` on Debian or `iptables` on Ubuntu |
| Also `boot` and `fetch` | `ipxe` | `ipxe` |
| Also `boot` with the Arch ISO or the memory test, and `fetch` | `libarchive gnupg archlinux-keyring` | `libarchive-tools gpgv archlinux-keyring` |
| Also `boot` with the Arch ISO, `shell` and `fetch` | `openssh` | `openssh-client` |
| Also `boot debian` | `gnupg debian-archive-keyring` | `gpgv debian-archive-keyring` |

Desktops come with most of these, and crashcart names any that is missing when it needs it. Nothing has to be enabled: NetworkManager starts dnsmasq itself. On Debian and Ubuntu, `dnsmasq-base` is all it takes; the `dnsmasq` package adds a DNS server that runs all the time. On Debian 13 and Ubuntu 24.04, `ipxe` also brings `grub-ipxe`, which adds iPXE to the laptop's own boot menu.

### Download

Each release has a static binary for x86-64. This installs the latest one, and later updates it:

```sh
VER=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/grunclepug/crashcart/releases/latest | sed 's|.*/||')
TMP=$(mktemp -d)
curl -fsSL "https://github.com/grunclepug/crashcart/releases/download/${VER}/SHA256SUMS" -o "$TMP/SHA256SUMS" &&
  curl -fsSL "https://github.com/grunclepug/crashcart/releases/download/${VER}/crashcart-linux-amd64" -o "$TMP/crashcart-linux-amd64" &&
  (cd "$TMP" && sha256sum -c SHA256SUMS) &&
  sudo install -m 0755 -o root -g root "$TMP/crashcart-linux-amd64" /usr/local/bin/crashcart &&
  rm -rf "$TMP"
```

### Build

```sh
git clone https://github.com/grunclepug/crashcart.git
cd crashcart
make build
sudo make install    # installs to /usr/local/bin/crashcart
```

The binary must belong to root, in a directory only root can change, because it runs a part of itself with `sudo`. `make install` takes care of that; running it from `bin/` works for `--help` only.

### Ports NetworkManager doesn't manage

On a server install, something else often sets up the wired port, and crashcart says that NetworkManager doesn't manage it. To hand it over:

* **Ubuntu Server**: set `renderer: NetworkManager` for the port in `/etc/netplan/`, then run `sudo netplan apply`.
* **Debian without a desktop**: run `sudo ifdown <port>`, remove the port's lines from `/etc/network/interfaces`, then run `sudo systemctl restart NetworkManager`.

## Usage

```sh
crashcart share                # give the machine on the cable internet
crashcart find                 # find a device whose address you don't know
crashcart where                # show the switch, port and VLAN of a cable
crashcart boot                 # boot the current Arch ISO on a bare machine
crashcart boot memtest         # test the machine's memory
crashcart boot debian          # start Debian's installer
crashcart boot archlinux.iso   # boot an Arch ISO you have
crashcart shell                # log in to the machine that boot started
crashcart shell lsblk          # or run one command there
crashcart fetch                # download now what boot needs later
crashcart stop                 # remove what a killed session left behind
```

`share`, `find` and `boot` run until Ctrl-C, then put the port back as it was.

### Configuration

There is no configuration file.

| Variable | Flag | Default | Description |
|----------|------|---------|-------------|
| | `--iface` | the only wired port | The port to use, for a laptop with more than one |
| `XDG_CACHE_HOME` | | `~/.cache` | `boot` keeps what it downloads in `crashcart/` there (about 1.4 GB) |
| `XDG_STATE_HOME` | | `~/.local/state` | `crashcart/` there has recordings of the last sessions, and while one runs, what was on the port before and the SSH key for `shell` |

## When it refuses

Two DHCP servers on one network break it for everyone. So `share` and `boot` first check each cable for eight seconds, and refuse if

* a DHCP server answers on it, or a router announces an IPv6 network,
* a switch announces itself (LLDP, CDP or spanning tree) or asks for a login (802.1X), or a device announces itself without saying what it is, as many switches do, or
* the gateway of a network the laptop is already on is there, or several machines from such a network or from the one the port itself is set up for. A single one is fine: a machine often keeps the address it had.

A machine with an LLDP service of its own can look like a switch, if it has a network bridge for virtual machines or containers. End that service on it first.

They keep checking while they run, and stop when one of these turns up. When the link drops they stop at once, and check again when it is back. If the check itself fails, they refuse too.

No check is perfect: a network that stays silent for that long looks like an empty cable. So plug the cable into the machine you want to help, not into a wall socket.

## Sharing

NetworkManager does the work with its shared mode: DHCP and DNS from its own dnsmasq, and NAT. The subnet is one that nothing on the laptop uses, VPNs included.

The machine on the cable can reach what the laptop can: the internet, your Wi-Fi network, and services that listen on the laptop itself. So don't use `share` or `boot` for a machine you don't trust with that.

NetworkManager remembers the machines it gave an address in `/var/lib/NetworkManager/dnsmasq-<port>.leases`. That file is the one thing that stays.

NetworkManager before 1.54, as in Debian 13 and Ubuntu 24.04, turns on IP forwarding for the whole laptop to share a connection, and leaves it on. crashcart turns it off again if it was off before, unless Docker, a virtual machine or a hotspot has come to need it in the meantime.

A firewall on the laptop can keep the machine from getting an address, from booting or from reaching the internet. `share` and `boot` notice Docker's and `ufw`, and show the commands that let the machine through.

## Finding a device

crashcart first listens, because most devices give away their address when the cable goes in. If this one doesn't, it asks for the addresses that routers, access points and servers come with, then for the private ranges.

The laptop then gets a free address next to the device's. If that network overlaps the one your Wi-Fi is on, only the device's own address goes over the cable, so the laptop stays online.

A device that asks for an address has none to find: `share` gives it one.

## Network boot

| | Boots | Needs |
|---|-------|-------|
| `boot` | The current Arch ISO, up to the first screen of the `arcus` installer | 3 GB of RAM, because the whole ISO is loaded into it |
| `boot <file>` | An Arch ISO you have | The same |
| `boot memtest` | Memtest86+, from the Arch ISO | |
| `boot debian` | The installer of Debian's stable release | 1 GB of RAM, and internet on the laptop, because the installer downloads the system |

Whatever it is, the target needs an x86-64 processor, network boot (PXE) turned on in its firmware, BIOS or UEFI, and Secure Boot off.

Nothing is written to a disk until you confirm it in the installer, on the target's own screen.

crashcart downloads each of these once, checks its signature against Arch's or Debian's keyring, and keeps it until there is a newer one. Without a connection it uses what it has. `crashcart fetch` downloads the Arch ISO, `arcus` and the memory test on its own, before you go somewhere without internet. An ISO you name yourself is checked if its `.sig` is next to it.

### Shell

The Arch ISO needs no screen or keyboard on the target. Once `boot` says it is ready, this logs in to it as root, from another terminal on the laptop:

```sh
crashcart shell
crashcart shell journalctl -b
scp -F ~/.local/state/crashcart/shell/ssh_config backup.tar target:/root/
```

`boot` makes an SSH key for each session, which only the machine it starts accepts, and deletes it at the end. Your own keys, SSH agent and `known_hosts` stay out of it.

## When something goes wrong

If a session fails, crashcart prints where its recording is. It has what crashcart said and the frames it saw and sent, in a format that Wireshark and `tcpdump` open. The last ten are kept in `~/.local/state/crashcart/recordings/`.

A recording has the names and addresses of the machines on the cable, but of what they do over it only the headers. Look at it before you add it to a bug report.

## Development

```sh
make run ARGS="where"   # run without installing (commands that need root won't work)
make test               # unit tests
make itest              # real frames in a network namespace, without root
make vm-test            # everything, between virtual machines (needs qemu-base and edk2-ovmf)
make vm-test LAPTOP=ubuntu-24.04   # with another laptop than Arch: debian-13, ubuntu-24.04 or ubuntu-26.04
make fuzz               # fuzz the frame parsers
make fmt lint vuln      # format, check, look for known vulnerabilities
make build              # build bin/crashcart
make clean              # remove what was built
```

[docs/hardware.md](docs/hardware.md) lists what to try on real machines, which these tests can't replace.

## Contributing

Fork the repository and open a pull request.

## License

MIT. See [LICENSE](LICENSE).

## Author

Chad Humphries | [Website](https://grunclepug.com/) | [GitHub](https://github.com/GrunclePug) | [More projects](https://github.com/GrunclePug?tab=repositories)
