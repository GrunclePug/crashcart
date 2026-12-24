# Trying it on real hardware

The automatic tests run between virtual machines. These are the things only a real cable shows. Each takes a few minutes, and none writes to a disk.

Before you start, note how the laptop is set up, and compare it at the end:

```sh
nmcli device status; ip -br address; ip route; sysctl net.ipv4.ip_forward
```

| | Do this | This should happen |
|---|---------|--------------------|
| 1 | `crashcart where`, on a cable to a managed switch | Within a minute it names the switch, port and VLAN, and the DHCP server |
| 2 | `crashcart where`, on a cable to a home router | It says no switch announced itself, and shows the router's DHCP server |
| 3 | `crashcart share`, on that same cable | It refuses within ten seconds, and names the reason |
| 4 | `crashcart share`, on a cable to a machine that uses DHCP | The machine's address shows up, and it reaches the internet |
| 5 | Pull the cable during 4, and plug it back in | It says the link was lost, checks again, and the machine is online again |
| 6 | Close the laptop's lid during 4, and open it a minute later | The same |
| 7 | `crashcart find`, on a cable to something with a fixed address, such as an access point or a server's management port | It shows the address and how to reach it, and the laptop stays online |
| 8 | `crashcart fetch`, then `crashcart boot`, with a machine that boots from the network with UEFI | The Arch ISO starts, and the `arcus` installer opens on its screen |
| 9 | `crashcart shell` during 8 | A root shell on the machine |
| 10 | 8 with a machine that has a BIOS, or with the firmware's legacy mode | The same |
| 11 | `crashcart boot memtest`, with both kinds of firmware | The memory test runs on the machine's screen |
| 12 | `crashcart boot debian` | Debian's installer opens on the machine's screen, and gets an address |
| 13 | Ctrl-C, after each | The port is as it was before |

Machines differ most in 8, 10 and 11: how the firmware asks for a network boot, how long its network card takes to get a link, and whether iPXE has a driver for it. Try as many as you can.

If something else happens, keep the recording that crashcart names when it fails, or take the newest one from `~/.local/state/crashcart/recordings/`, and write down the machine's model and network card. With that, a test can repeat the failure without the machine.
