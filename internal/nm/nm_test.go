package nm

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/grunclepug/rig/teststub"
)

// stub stands in for nmcli. The profiles it lists are the lines of a file.
func stub(t *testing.T, device, profiles string) *teststub.Env {
	t.Helper()
	e := teststub.New(t)
	e.WriteFile("device", device)
	e.WriteFile("profiles", profiles)
	e.WriteLogged("nmcli", `case "$*" in
*"device show"*) cat "`+e.StateDir+`/device" ;;
*"connection show"*) cat "`+e.StateDir+`/profiles" ;;
*"connection add"*) echo "Connection 'crashcart' (99999999-0000-0000-0000-000000000009) successfully added." ;;
esac`)
	e.PrependPATH()
	return e
}

const (
	ours = `UUID:11111111-0000-0000-0000-000000000001
NAME:crashcart
FILENAME:/run/NetworkManager/system-connections/crashcart.nmconnection
`
	others = `UUID:22222222-0000-0000-0000-000000000002
NAME:Home
FILENAME:/etc/NetworkManager/system-connections/Home.nmconnection
UUID:33333333-0000-0000-0000-000000000003
NAME:crashcart
FILENAME:/etc/NetworkManager/system-connections/crashcart.nmconnection
UUID:44444444-0000-0000-0000-000000000004
NAME:my:crashcart
FILENAME:/run/NetworkManager/system-connections/x.nmconnection
UUID:55555555-0000-0000-0000-000000000005
NAME:crashcart:/run/NetworkManager/system-connections/z
FILENAME:/run/NetworkManager/system-connections/y.nmconnection
UUID:66666666-0000-0000-0000-000000000006
NAME:crashcart
FILENAME:/run/NetworkManager/system-connections/netplan-NM-66666666-0000-0000-0000-000000000006.nmconnection
`
)

func TestActive(t *testing.T) {
	for _, tt := range []struct{ name, device, want, err string }{
		{"a connection", "100 (connected)\nHome\n2222\n", "2222", ""},
		{"none", "30 (disconnected)\n\n\n", "", ""},
		{"its own", "100 (connected)\ncrashcart\n11111111-0000-0000-0000-000000000001\n", "", ""},
		{"a saved one of that name", "100 (connected)\ncrashcart\n33333333-0000-0000-0000-000000000003\n", "33333333-0000-0000-0000-000000000003", ""},
		{"unmanaged", "10 (unmanaged)\n\n\n", "", "doesn't manage eth0"},
		{"nonsense", "what\n", "", "unexpected answer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub(t, tt.device, ours+others)
			got, err := Active(context.Background(), "eth0")
			if got != tt.want || (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
}

func TestRemoveOnlyItsOwn(t *testing.T) {
	e := stub(t, "", ours+others)
	removed, err := Remove(context.Background())
	if err != nil || !removed {
		t.Fatalf("got %v, %v", removed, err)
	}
	calls := e.CallsFor("nmcli")
	if len(calls) != 2 || calls[1] != "nmcli connection delete uuid 11111111-0000-0000-0000-000000000001" {
		t.Errorf("calls: %q", calls)
	}

	e = stub(t, "", others)
	if removed, err := Remove(context.Background()); err != nil || removed || len(e.CallsFor("nmcli")) != 1 {
		t.Errorf("got %v, %v, calls %q", removed, err, e.Calls())
	}
}

func TestProfiles(t *testing.T) {
	const add = "nmcli connection add save no type ethernet con-name crashcart ifname eth0 connection.autoconnect no ethernet.cloned-mac-address preserve "
	address := netip.MustParsePrefix("10.42.0.1/24")
	for _, tt := range []struct {
		name string
		up   func(context.Context) error
		want string
	}{
		{"shared", func(ctx context.Context) error { return Shared(ctx, "eth0", address) },
			"ipv4.method shared ipv4.addresses 10.42.0.1/24 ipv6.method disabled"},
		{"manual", func(ctx context.Context) error { return Manual(ctx, "eth0", address, netip.Addr{}) },
			"ipv6.method link-local ipv4.method manual ipv4.addresses 10.42.0.1/24 ipv4.never-default yes"},
		{"one device", func(ctx context.Context) error {
			return Manual(ctx, "eth0", netip.MustParsePrefix("10.42.0.2/32"), netip.MustParseAddr("10.42.0.1"))
		}, "ipv6.method link-local ipv4.method manual ipv4.addresses 10.42.0.2/32 ipv4.never-default yes ipv4.routes 10.42.0.1/32"},
		{"IPv6 only", func(ctx context.Context) error { return Manual(ctx, "eth0", netip.Prefix{}, netip.Addr{}) },
			"ipv6.method link-local ipv4.method disabled"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := stub(t, "", ours)
			if err := tt.up(context.Background()); err != nil {
				t.Fatal(err)
			}
			calls := e.CallsFor("nmcli")
			if len(calls) != 4 || !strings.Contains(calls[1], "delete") || calls[2] != add+tt.want ||
				calls[3] != "nmcli --wait 20 connection up uuid 99999999-0000-0000-0000-000000000009 ifname eth0" {
				t.Errorf("calls: %q", calls)
			}
		})
	}
}

func TestRestore(t *testing.T) {
	for _, tt := range []struct {
		name, device, uuid string
		want               []string
	}{
		{"nothing was active", "30 (disconnected)\n\n\n", "", nil},
		{"back already", "100 (connected)\nHome\n2222\n", "2222", []string{"show"}},
		{"another one came up", "100 (connected)\nOther\n9999\n", "2222", []string{"show", "nmcli --wait 0 connection up uuid 2222 ifname eth0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := stub(t, tt.device, "")
			if err := Restore(context.Background(), "eth0", tt.uuid); err != nil {
				t.Fatal(err)
			}
			calls := e.CallsFor("nmcli")
			if len(calls) != len(tt.want) || !slices.EqualFunc(calls, tt.want, strings.Contains) {
				t.Errorf("calls: %q", calls)
			}
		})
	}
}

func TestErrors(t *testing.T) {
	e := teststub.New(t)
	e.WriteExit("nmcli", 8, "", "Error: NetworkManager is not running.")
	e.PrependPATH()
	if _, err := Active(context.Background(), "eth0"); err == nil || err.Error() != "NetworkManager: Error: NetworkManager is not running." {
		t.Errorf("got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Active(ctx, "eth0"); err != context.Canceled {
		t.Errorf("cancelled: %v", err)
	}
}
