# crashcart

Turns a laptop's Ethernet port into a repair kit for machines with no screen or no network.

## Overview

Plug a cable from your laptop into a machine that needs help, and crashcart gives it internet, finds its address, or boots the Arch ISO on it. Plugged into a wall socket or a switch instead, it tells you where that cable leads. It is for anyone who looks after servers, routers and small boards with a laptop, and ships as a single static binary for Arch Linux with NetworkManager.

## Features

* **Share**: gives the machine on the cable internet through the laptop's Wi-Fi, and shows the address it got.
* **Find**: finds a device whose address nobody remembers, puts the laptop on its network, and shows how to reach its web page or SSH.
* **Where**: shows the switch, port and VLAN behind a cable, and whether a DHCP server answers there.
* **Boot**: network-boots the Arch ISO on a machine without a USB stick and opens the [`arcus`](https://github.com/grunclepug/arcus) installer on its screen.
* **Never serves a real network**: checks every cable before it gives out addresses, keeps watching while it does, and has no option to skip that.
* **Leaves nothing behind**: uses one NetworkManager profile that only exists in memory, and puts the port back when it ends.
* **Small root part**: runs as you, and uses `sudo` only to open a raw socket on the wired port and to write one fixed file for `boot`.
* **Single static binary**: pure Go, with no libraries besides Go's own and [`rig`](https://github.com/grunclepug/rig).

## Installation

### Requirements

* Arch Linux with NetworkManager managing the wired port, and `sudo`
* An account that may change network settings: on Arch, one in the `wheel` group, logged in at the laptop itself
* `dnsmasq` for `share` and `boot` (it doesn't need to be enabled: NetworkManager starts it)
* `ipxe` for `boot`
* To build from source: Go 1.27.5 or newer and Make

crashcart names any missing package when it needs one.

### Build

```sh
git clone https://github.com/grunclepug/crashcart.git
cd crashcart
make build
sudo make install    # installs to /usr/local/bin/crashcart
```

The binary must belong to root, in a directory only root can change, because it runs a part of itself with `sudo`. `make install` takes care of that; running it from `bin/` works for `--help` only.

## Usage

```sh
crashcart share                # give the machine on the cable internet
crashcart find                 # find a device whose address you don't know
crashcart where                # show the switch, port and VLAN of a cable
crashcart boot                 # boot the current Arch ISO on a bare machine
crashcart boot archlinux.iso   # the same with an ISO you have
crashcart stop                 # remove what a killed session left behind
```

`share`, `find` and `boot` run until Ctrl-C, then put the port back as it was.

### Configuration

There is no configuration file.

| Variable | Flag | Default | Description |
|----------|------|---------|-------------|
| | `--iface` | the only wired port | The port to use, for a laptop with more than one |
| `XDG_CACHE_HOME` | | `~/.cache` | `boot` keeps the ISO's files and `arcus` in `crashcart/` there (about 1.4 GB) |
| `XDG_STATE_HOME` | | `~/.local/state` | What was on the port before is remembered in `crashcart/` there |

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

A firewall on the laptop that drops forwarded traffic keeps the machine offline. Docker sets up one; `share` and `boot` notice that and show the command that lets the machine through.

## Finding a device

crashcart first listens, because most devices give away their address when the cable goes in. If this one doesn't, it asks for the addresses that routers, access points and servers come with, then for the private ranges.

The laptop then gets a free address next to the device's. If that network overlaps the one your Wi-Fi is on, only the device's own address goes over the cable, so the laptop stays online.

A device that asks for an address has none to find: `share` gives it one.

## Network boot

`boot` downloads the current ISO from an Arch mirror once, checks its signature against the pacman keyring, and keeps the files. Later runs work without a connection. An ISO you name yourself is checked if its `.sig` is next to it.

The target needs

* an x86-64 processor,
* network boot (PXE) turned on in its firmware, BIOS or UEFI,
* Secure Boot off,
* at least 3 GB of RAM, because the whole ISO is loaded into it.

It ends at the installer's first screen. Nothing is written to a disk until you confirm it there, on the target.

## Development

```sh
make run ARGS="where"   # run without installing (commands that need root won't work)
make test               # unit tests
make itest              # real frames in a network namespace, without root
make vm-test            # everything, between virtual machines (needs qemu-base and edk2-ovmf)
make fuzz               # fuzz the frame parsers
make fmt lint vuln      # format, check, look for known vulnerabilities
make build              # build bin/crashcart
make clean              # remove what was built
```

## Contributing

Fork the repository and open a pull request.

## License

MIT. See [LICENSE](LICENSE).

## Author

Chad Humphries | [Website](https://grunclepug.com/) | [GitHub](https://github.com/GrunclePug) | [More projects](https://github.com/GrunclePug?tab=repositories)
