// Package shell lets the user into the machine that boot started, with a key
// that is made for one session.
package shell

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/grunclepug/rig/atomicfile"
)

// The files in a Shell's directory. ssh and scp find the others through the
// configuration, which is there once the machine is.
const (
	keyFile    = "key"
	hostsFile  = "known_hosts"
	configFile = "ssh_config"
)

// Host is what the configuration calls the machine.
const Host = "target"

// Shell is a way into one machine at a time.
type Shell struct {
	Key string // the public key that gets in, one line
	dir string

	mu     sync.Mutex
	closed bool
}

// New makes a key in dir, which it creates.
func New(ctx context.Context, dir string) (s *Shell, err error) {
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := filepath.Join(dir, keyFile)
	out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "crashcart", "-f", key).CombinedOutput()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("make an SSH key: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	b, err := os.ReadFile(key + ".pub")
	if err != nil {
		return nil, fmt.Errorf("make an SSH key: %w", err)
	}
	public := strings.TrimSpace(string(b))
	if !publicKey.MatchString(public) {
		return nil, fmt.Errorf("make an SSH key: ssh-keygen wrote %q", public)
	}
	return &Shell{Key: public, dir: dir}, nil
}

// publicKey matches an Ed25519 key with a comment.
var publicKey = regexp.MustCompile(`^ssh-ed25519 [A-Za-z0-9+/]{68}( [A-Za-z0-9@._-]*)?$`)

// Open makes the machine at address, whose SSH server has this key, the one to
// log in to.
func (s *Shell) Open(address netip.Addr, hostKey string) error {
	hostKey = strings.TrimSpace(hostKey)
	if !publicKey.MatchString(hostKey) {
		return errors.New("that is not an Ed25519 key")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("the session has ended")
	}
	fields := strings.Fields(hostKey)
	if err := atomicfile.Write(s.path(hostsFile), []byte(Host+" "+fields[0]+" "+fields[1]+"\n"), 0o600); err != nil {
		return err
	}
	return atomicfile.Write(s.path(configFile), []byte(s.config(address)), 0o600)
}

func (s *Shell) path(name string) string { return filepath.Join(s.dir, name) }

// config keeps the user's own keys, agent and known hosts out of it.
func (s *Shell) config(address netip.Addr) string {
	// ssh expands % in paths.
	quoted := func(name string) string { return `"` + strings.ReplaceAll(s.path(name), "%", "%%") + `"` }
	return `# Written by crashcart boot, which removes it at the end.
Host ` + Host + `
	HostName ` + address.String() + `
	User root
	IdentityFile ` + quoted(keyFile) + `
	IdentitiesOnly yes
	IdentityAgent none
	PreferredAuthentications publickey
	HostKeyAlias ` + Host + `
	UserKnownHostsFile ` + quoted(hostsFile) + `
	GlobalKnownHostsFile /dev/null
	StrictHostKeyChecking yes
	UpdateHostKeys no
	ConnectTimeout 10
	ServerAliveInterval 10
	ServerAliveCountMax 3
`
}

// Command returns the ssh command that runs a command on the machine, or opens
// a shell there without one.
func Command(dir string, terminal bool, command []string) ([]string, error) {
	if len(command) > 0 && command[0] == "--" { // as other programs want it before a command
		command = command[1:]
	}
	config := filepath.Join(dir, configFile)
	if _, err := os.Stat(config); errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("there is no machine to log in to: 'crashcart boot' says when there is")
	} else if err != nil {
		return nil, err
	}
	args := []string{"ssh", "-F", config}
	if terminal && len(command) > 0 {
		args = append(args, "-t") // ssh only does so by itself for a shell
	}
	return append(append(args, "--", Host), command...), nil
}

// Close deletes the key and all that goes with it.
func (s *Shell) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	_, err := Remove(s.dir)
	return err
}

// Remove deletes what a killed session left in dir, and reports whether there
// was anything.
func Remove(dir string) (bool, error) {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return true, os.RemoveAll(dir)
}
