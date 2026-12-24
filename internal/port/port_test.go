package port

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeSys(t *testing.T, ports map[string][]string) {
	t.Helper()
	dir := t.TempDir()
	for name, files := range ports {
		for _, f := range append(files, "type=1") {
			file, value, _ := strings.Cut(f, "=")
			path := filepath.Join(dir, name, file)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); err == nil {
				continue
			}
			if err := os.WriteFile(path, []byte(value+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	old := sysNet
	sysNet = dir
	t.Cleanup(func() { sysNet = old })
}

func TestList(t *testing.T) {
	fakeSys(t, map[string][]string{
		"lo": {"type=772"}, "enp2s0": {"device"}, "wlan0": {"device", "phy80211"}, "wlan1": {"device", "wireless"},
		"docker0": {}, "wwan0": {"device", "type=65534"}, "enp0s20u1": {"device"},
	})
	got, err := List()
	if err != nil || strings.Join(got, " ") != "enp0s20u1 enp2s0" {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := Pick(""); err == nil || !strings.Contains(err.Error(), "--iface (enp0s20u1, enp2s0)") {
		t.Errorf("two ports: %v", err)
	}
	for _, name := range []string{"docker0", "wlan0", "lo", "eth9", "../enp2s0", "", "-x", "a b", "enp2s0/device", ".."} {
		if CheckWired(name) == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestPickNone(t *testing.T) {
	fakeSys(t, map[string][]string{"lo": {"type=772"}})
	if _, err := Pick(""); err == nil || !strings.Contains(err.Error(), "no wired") {
		t.Errorf("got %v", err)
	}
}

func TestLink(t *testing.T) {
	fakeSys(t, map[string][]string{
		"up": {"carrier=1", "carrier_down_count=3", "speed=1000"}, "down": {"carrier=0", "carrier_down_count=4", "speed=-1"},
		"off": {"carrier_down_count=1"}, // carrier can't be read
	})
	for name, want := range map[string]Link{"up": {true, 3}, "down": {false, 4}, "off": {false, 1}} {
		if got, err := (Port{Name: name}).Link(); err != nil || got != want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if _, err := (Port{Name: "unplugged"}).Link(); err == nil {
		t.Error("a missing port has a link")
	}
	if up, down := (Port{Name: "up"}).Speed(), (Port{Name: "down"}).Speed(); up != 1000 || down != 0 {
		t.Errorf("speeds %d, %d", up, down)
	}
}
