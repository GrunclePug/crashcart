// Package nm drives NetworkManager through nmcli. crashcart has one profile, in
// memory only, which it creates to configure the port and deletes afterwards.
// It never edits another profile.
package nm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Profile is the name of crashcart's profile.
const Profile = "crashcart"

// unsaved reports whether a profile's file is where NetworkManager keeps those
// that aren't saved. Ubuntu has the saved ones there too: made from netplan's
// files, with names that say so.
func unsaved(file string) bool {
	return strings.HasPrefix(file, "/run/NetworkManager/") && !strings.HasPrefix(filepath.Base(file), "netplan-")
}

// run runs nmcli. It gets a process group of its own, so that Ctrl-C in the
// terminal reaches crashcart but doesn't interrupt a cleanup.
func run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "nmcli", args...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", fmt.Errorf("NetworkManager: %s", msg)
		}
		return "", fmt.Errorf("nmcli: %w", err)
	}
	return string(out), nil
}

// Active returns the UUID of the connection active on a port, "" if there is
// none or it is crashcart's own. It fails if NetworkManager doesn't manage the
// port, or doesn't run.
func Active(ctx context.Context, iface string) (string, error) {
	out, err := run(ctx, "-g", "GENERAL.STATE,GENERAL.CONNECTION,GENERAL.CON-UUID", "device", "show", iface)
	if err != nil {
		return "", err
	}
	lines := strings.Split(out, "\n")
	if len(lines) < 3 {
		return "", fmt.Errorf("nmcli: unexpected answer about %s: %q", iface, out)
	}
	if strings.HasPrefix(lines[0], "10 ") {
		return "", fmt.Errorf("NetworkManager doesn't manage %s: 'nmcli device set %s managed yes' changes that until the next reboot", iface, iface)
	}
	if lines[1] == Profile {
		return "", nil
	}
	return lines[2], nil
}

// Shared gives the port address and lets NetworkManager hand out addresses and
// forward traffic from it.
func Shared(ctx context.Context, iface string, address netip.Prefix) error {
	return up(ctx, iface,
		"ipv4.method", "shared", "ipv4.addresses", address.String(),
		"ipv6.method", "disabled")
}

// Manual gives the port address and nothing else: no default route, no DNS.
// If only is valid, the port leads to that address alone. If address is
// invalid, the port gets just an IPv6 link-local address.
func Manual(ctx context.Context, iface string, address netip.Prefix, only netip.Addr) error {
	settings := []string{"ipv6.method", "link-local"}
	if address.IsValid() {
		settings = append(settings, "ipv4.method", "manual", "ipv4.addresses", address.String(), "ipv4.never-default", "yes")
		if only.IsValid() {
			settings = append(settings, "ipv4.routes", only.String()+"/32")
		}
	} else {
		settings = append(settings, "ipv4.method", "disabled")
	}
	return up(ctx, iface, settings...)
}

func up(ctx context.Context, iface string, settings ...string) error {
	if _, err := Remove(ctx); err != nil {
		return err
	}
	args := append([]string{"connection", "add", "save", "no", "type", "ethernet", "con-name", Profile, "ifname", iface,
		"connection.autoconnect", "no",
		// Changing the port's MAC would drop its link.
		"ethernet.cloned-mac-address", "preserve"}, settings...)
	out, err := run(ctx, args...)
	if err != nil {
		return err
	}
	// By UUID, as a saved profile may have the same name.
	uuid := added.FindStringSubmatch(out)
	if uuid == nil {
		return fmt.Errorf("nmcli: unexpected answer to adding a profile: %q", out)
	}
	_, err = run(ctx, "--wait", "20", "connection", "up", "uuid", uuid[1], "ifname", iface)
	return err
}

// added matches nmcli's answer to 'connection add'.
var added = regexp.MustCompile(`\(([0-9a-f-]{36})\) successfully added`)

// Remove deletes crashcart's profile, which also takes it off the port, and
// reports whether there was one. A saved profile of the same name isn't
// crashcart's and stays.
func Remove(ctx context.Context) (bool, error) {
	out, err := run(ctx, "-t", "-e", "no", "-m", "multiline", "-f", "UUID,NAME,FILENAME", "connection", "show")
	if err != nil {
		return false, err
	}
	var errs []error
	removed := false
	var uuid, name string
	for line := range strings.Lines(out) {
		field, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), ":")
		switch field {
		case "UUID":
			uuid = value
		case "NAME":
			name = value
		}
		if field != "FILENAME" || name != Profile || !unsaved(value) {
			continue
		}
		if _, err := run(ctx, "connection", "delete", "uuid", uuid); err != nil {
			errs = append(errs, err)
			continue
		}
		removed = true
	}
	return removed, errors.Join(errs...)
}

// Restore brings the connection that was active before back on the port, if
// NetworkManager hasn't done so by itself.
func Restore(ctx context.Context, iface, uuid string) error {
	if uuid == "" {
		return nil
	}
	if now, err := Active(ctx, iface); err != nil || now == uuid {
		return err
	}
	// Without waiting: a connection that asks for an address on a cable
	// without a DHCP server takes most of a minute to give up.
	_, err := run(ctx, "--wait", "0", "connection", "up", "uuid", uuid, "ifname", iface)
	return err
}
