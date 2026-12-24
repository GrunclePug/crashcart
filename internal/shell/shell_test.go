package shell

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestShell(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip(err)
	}
	dir := filepath.Join(t.TempDir(), "100% mine", "shell")
	s, err := New(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	first := s.Key
	if s, err = New(t.Context(), dir); err != nil || s.Key == first || !strings.HasSuffix(s.Key, " crashcart") {
		t.Errorf("another session: %v, key %q", err, s.Key)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("%v, %v", info.Mode(), err)
	}
	if _, err := Command(dir, true, nil); err == nil || !strings.Contains(err.Error(), "no machine") {
		t.Errorf("nothing there yet: %v", err)
	}

	for _, bad := range []string{"", "ssh-rsa AAAA", hostKey + "\n* " + hostKey, hostKey[:60], hostKey + " a b"} {
		if err := s.Open(netip.MustParseAddr("192.0.2.5"), bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := s.Open(netip.MustParseAddr("192.0.2.5"), hostKey+" root@archiso\n"); err != nil {
		t.Fatal(err)
	}
	command, err := Command(dir, true, nil)
	if err != nil || slices.Contains(command, "-t") {
		t.Errorf("%q, %v", command, err)
	}
	if command, _ = Command(dir, true, []string{"-x", "a b"}); !slices.Equal(command, []string{"ssh", "-F", dir + "/ssh_config", "-t", "--", Host, "-x", "a b"}) {
		t.Errorf("%q", command)
	}
	if command, _ = Command(dir, false, []string{"--", "true"}); !slices.Equal(command[3:], []string{"--", Host, "true"}) {
		t.Errorf("%q", command)
	}
	if command, _ = Command(dir, false, []string{"true"}); slices.Contains(command, "-t") {
		t.Errorf("%q", command)
	}

	// What ssh makes of it.
	out, err := exec.Command("ssh", "-G", "-F", filepath.Join(dir, "ssh_config"), Host).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, want := range []string{"user root", "hostname 192.0.2.5", "hostkeyalias target", "stricthostkeychecking true", "identitiesonly yes",
		"identityagent none", "forwardagent no", "userknownhostsfile " + dir + "/known_hosts"} {
		if !strings.Contains(strings.ToLower(string(out)), strings.ToLower(want)+"\n") {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if out, err := exec.Command("ssh-keygen", "-F", Host, "-f", filepath.Join(dir, "known_hosts")).CombinedOutput(); err != nil || !strings.Contains(string(out), hostKey[12:]) {
		t.Errorf("%v: %s", err, out)
	}

	if err := s.Close(); err != nil {
		t.Error(err)
	}
	if err := s.Open(netip.MustParseAddr("192.0.2.5"), hostKey); err == nil {
		t.Error("a machine that comes too late opened it again")
	}
	if found, err := Remove(dir); found || err != nil {
		t.Errorf("still there: %v, %v", found, err)
	}
}
