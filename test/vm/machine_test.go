//go:build vmtest

package vm

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// machine is a running virtual machine. Commands in it go through the QEMU
// guest agent, which the Arch ISO starts by itself.
type machine struct {
	name string
	dir  string
	proc *exec.Cmd
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// ovmf returns a file of the UEFI firmware.
func ovmf(name string) string { return filepath.Join(env("OVMF", "/usr/share/edk2/x64"), name) }

// start runs QEMU in the background. Nothing shows on the screen.
func start(t *testing.T, name string, args ...string) *machine {
	t.Helper()
	m := &machine{name: name, dir: t.TempDir()}
	logs := filepath.Join(cache(t), "logs", env("LAPTOP", "arch"), t.Name())
	if err := os.MkdirAll(logs, 0o755); err != nil {
		t.Fatal(err)
	}
	all := append(strings.Fields(os.Getenv("QEMU_ARGS")), "-name", name, "-enable-kvm", "-cpu", "host", "-smp", "2",
		"-display", "none", "-vga", "std",
		"-serial", "file:"+filepath.Join(logs, name+".log"),
		"-monitor", "unix:"+m.dir+"/monitor,server=on,wait=off",
		"-chardev", "socket,id=qga0,path="+m.dir+"/agent,server=on,wait=off",
		"-device", "virtio-serial", "-device", "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0")
	m.proc = exec.Command(env("QEMU", "qemu-system-x86_64"), append(all, args...)...)
	var stderr strings.Builder
	m.proc.Stderr = &stderr
	if err := m.proc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			m.screenshot(t, "failed")
		}
		m.stop()
		if t.Failed() && stderr.Len() > 0 {
			t.Logf("%s: qemu: %s", name, stderr.String())
		}
	})
	eventually(t, 10*time.Second, "QEMU has its monitor open", func() error {
		_, err := os.Stat(m.dir + "/monitor")
		return err
	})
	return m
}

func (m *machine) stop() {
	if m.proc.ProcessState == nil {
		m.proc.Process.Kill()
		m.proc.Wait()
	}
}

// monitor runs a command of QEMU's monitor.
func (m *machine) monitor(t *testing.T, command string) {
	t.Helper()
	c, err := net.Dial("unix", m.dir+"/monitor")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	prompt := func() {
		var seen strings.Builder
		for !strings.HasSuffix(seen.String(), "(qemu) ") {
			b, err := r.ReadByte()
			if err != nil {
				t.Fatalf("%s: monitor: %v", m.name, err)
			}
			seen.WriteByte(b)
		}
	}
	prompt()
	fmt.Fprintln(c, command)
	prompt()
}

// serial waits until the machine has written something, a regular expression,
// to its serial port.
func (m *machine) serial(t *testing.T, limit time.Duration, text string) {
	t.Helper()
	want := regexp.MustCompile(text)
	eventually(t, limit, m.name+" writes "+text, func() error {
		b, err := os.ReadFile(filepath.Join(cache(t), "logs", env("LAPTOP", "arch"), t.Name(), m.name+".log"))
		if err == nil && !want.Match(b) {
			err = errors.New("it hasn't")
		}
		return err
	})
}

// screenshot saves the machine's screen next to its log.
func (m *machine) screenshot(t *testing.T, what string) {
	file := filepath.Join(cache(t), "logs", env("LAPTOP", "arch"), t.Name(), m.name+"-"+what+".png")
	if c, err := net.Dial("unix", m.dir+"/monitor"); err == nil {
		fmt.Fprintf(c, "screendump %s -f png\n", file)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		io.Copy(io.Discard, c)
		c.Close()
		t.Logf("screenshot: %s", file)
	}
}

type agent struct {
	conn net.Conn
	r    *bufio.Reader
}

func (a *agent) call(command string, args any) (json.RawMessage, error) {
	msg, err := json.Marshal(map[string]any{"execute": command, "arguments": args})
	if err != nil {
		return nil, err
	}
	a.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := a.conn.Write(append(msg, '\n')); err != nil {
		return nil, err
	}
	for {
		line, err := a.r.ReadBytes('\n')
		if err != nil {
			return nil, err
		}
		var resp struct {
			Return json.RawMessage
			Error  *struct{ Desc string }
		}
		if json.Unmarshal(line, &resp) != nil {
			continue // left over from an earlier connection
		}
		if resp.Error != nil {
			return nil, errors.New(resp.Error.Desc)
		}
		return resp.Return, nil
	}
}

func (m *machine) connect() (*agent, error) {
	conn, err := net.Dial("unix", m.dir+"/agent")
	if err != nil {
		return nil, err
	}
	a := &agent{conn, bufio.NewReader(conn)}
	id := time.Now().UnixNano() % 1e9
	ret, err := a.call("guest-sync", map[string]int64{"id": id})
	if err == nil && strings.TrimSpace(string(ret)) != fmt.Sprint(id) {
		err = fmt.Errorf("out of step: %s", ret)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return a, nil
}

// ready waits until the machine has booted.
func (m *machine) ready(t *testing.T, limit time.Duration) {
	t.Helper()
	started := time.Now()
	eventually(t, limit, m.name+" boots", func() error {
		if m.proc.ProcessState != nil {
			return errors.New("QEMU ended")
		}
		a, err := m.connect()
		if err == nil {
			a.conn.Close()
		}
		return err
	})
	t.Logf("%s booted in %v", m.name, time.Since(started).Round(time.Second))
}

// try runs a shell command as root and returns its output.
func (m *machine) try(command string) (string, error) {
	a, err := m.connect()
	if err != nil {
		return "", err
	}
	defer a.conn.Close()
	ret, err := a.call("guest-exec", map[string]any{
		"path": "/bin/bash", "arg": []string{"-c", "exec 2>&1; export PATH=/usr/local/bin:/usr/bin:/usr/sbin HOME=/root LC_ALL=C.UTF-8; " + command}, "capture-output": true,
	})
	if err != nil {
		return "", err
	}
	var started struct{ PID int }
	if err := json.Unmarshal(ret, &started); err != nil {
		return "", err
	}
	for {
		ret, err := a.call("guest-exec-status", map[string]int{"pid": started.PID})
		if err != nil {
			return "", err
		}
		var status struct {
			Exited   bool
			ExitCode int
			Out      string `json:"out-data"`
		}
		if err := json.Unmarshal(ret, &status); err != nil {
			return "", err
		}
		if status.Exited {
			out, _ := base64.StdEncoding.DecodeString(status.Out)
			if status.ExitCode != 0 {
				return string(out), fmt.Errorf("%s: exit status %d\n%s", command, status.ExitCode, out)
			}
			return string(out), nil
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// sh is try for commands that must succeed.
func (m *machine) sh(t *testing.T, command string) string {
	t.Helper()
	out, err := m.try(command)
	if err != nil {
		t.Fatalf("%s: %v", m.name, err)
	}
	return out
}

func eventually(t *testing.T, limit time.Duration, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not after %v: %v", what, limit, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
