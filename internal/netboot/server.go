package netboot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Listen opens a port on the cable's address, before the address exists: the
// root side needs to know the port to point iPXE at it. Only connections that
// come in through iface reach it.
func Listen(ctx context.Context, iface string, address netip.Addr) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		cerr := c.Control(func(fd uintptr) {
			err = errors.Join(
				os.NewSyscallError("bind to "+iface, syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)),
				os.NewSyscallError("bind early", syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_FREEBIND, 1)))
		})
		return errors.Join(cerr, err)
	}}
	l, err := lc.Listen(ctx, "tcp4", netip.AddrPortFrom(address, 0).String())
	if err != nil {
		return nil, fmt.Errorf("open the web server on the cable: %w", err)
	}
	return l, nil
}

// Stage is a file the target has asked for.
type Stage struct {
	Client netip.Addr
	What   string // empty for files that aren't a step of their own
	Done   int64  // bytes sent so far, for the root filesystem
	Total  int64
}

// Boot is what a machine on the cable boots.
type Boot struct {
	ISO     string // a directory from a Fetcher
	Arcus   string // the same, empty to do without
	Key     string // the SSH key that gets into the machine
	Report  func(Stage)
	HostKey func(machine netip.Addr, key string) error // the machine's SSH server is up, with this key
}

// Handler serves that, and nothing else. base is its own address as the target
// sees it.
func (b *Boot) Handler(base netip.AddrPort) (http.Handler, error) {
	signed := exists(filepath.Join(b.ISO, rootSigFile))
	mux := http.NewServeMux()
	text := func(name, body, what string) {
		mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) {
			b.Report(Stage{Client: client(r), What: what})
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, body)
		})
	}
	text("boot.ipxe", ipxeScript(base, signed), "iPXE is loaded")
	text("start.sh", startScript(base, b.Key, b.Arcus != ""), "the Arch ISO is up")
	mux.HandleFunc("PUT /hostkey", func(w http.ResponseWriter, r *http.Request) {
		key, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
		if err == nil {
			err = b.HostKey(client(r), string(key))
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})

	files := map[string]struct{ path, what string }{
		kernelFile:    {filepath.Join(b.ISO, kernelFile), "loading the kernel"},
		initramfsFile: {filepath.Join(b.ISO, initramfsFile), "loading the initramfs"},
		rootFile:      {filepath.Join(b.ISO, rootFile), "Linux is up; loading the ISO's root filesystem"},
	}
	if signed {
		files[rootSigFile] = struct{ path, what string }{filepath.Join(b.ISO, rootSigFile), ""}
	}
	if b.Arcus != "" {
		files["arcus-install"] = struct{ path, what string }{filepath.Join(b.Arcus, "arcus-install"),
			"downloading arcus-install; it starts on the target's screen"}
		files["arcus"] = struct{ path, what string }{filepath.Join(b.Arcus, "arcus"), ""}
	}
	for name, f := range files {
		if !exists(f.path) {
			return nil, fmt.Errorf("%s is missing", f.path)
		}
		mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) {
			file, err := os.Open(f.path)
			if err != nil {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			stage := Stage{Client: client(r), What: f.what}
			// archiso first asks for one byte of it, to see if it is there.
			if name == rootFile && r.Method == http.MethodGet && r.Header.Get("Range") == "" {
				b.Report(stage)
				progress := func(n int64) { b.Report(Stage{Client: stage.Client, Done: n, Total: info.Size()}) }
				w = &meter{ResponseWriter: w, report: progress}
				defer progress(info.Size()) // it's over, even if the target gave up
			} else if name != rootFile {
				b.Report(stage)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			http.ServeContent(w, r, "", info.ModTime(), file)
		})
	}
	return mux, nil
}

// client returns the address of the machine that asks.
func client(r *http.Request) netip.Addr {
	a, _ := netip.ParseAddrPort(r.RemoteAddr)
	return a.Addr()
}

// meter reports how much of a response was sent.
type meter struct {
	http.ResponseWriter
	n      int64
	last   time.Time
	report func(int64)
}

func (m *meter) Write(b []byte) (int, error) {
	n, err := m.ResponseWriter.Write(b)
	m.n += int64(n)
	if time.Since(m.last) > 250*time.Millisecond {
		m.last = time.Now()
		m.report(m.n)
	}
	return n, err
}

// Serve serves on l until ctx ends.
func Serve(ctx context.Context, l net.Listener, h http.Handler) error {
	s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve the boot files: %w", err)
	}
	return nil
}

// ipxeScript boots the ISO's kernel. BOOTIF makes archiso use the port the
// machine booted from. The kernel checks the root filesystem's signature with
// the certificate in the initramfs, if the ISO has one.
func ipxeScript(base netip.AddrPort, signed bool) string {
	verify := ""
	if signed {
		verify = " cms_verify=y"
	}
	return strings.NewReplacer("BASE", "http://"+base.String(), "VERIFY", verify,
		"KERNEL", kernelFile, "INITRAMFS", initramfsFile).Replace(`#!ipxe
echo crashcart: loading the Arch ISO
kernel BASE/KERNEL initrd=initramfs-linux.img archisobasedir=arch archiso_http_srv=BASE/ ip=dhcp BOOTIF=01-${netX/mac:hexhyp}VERIFY script=BASE/start.sh || goto failed
initrd BASE/INITRAMFS || goto failed
boot || goto failed
:failed
echo crashcart: this didn't work. Press a key for a shell.
prompt
shell
`)
}

// startScript runs on the target's first console once the ISO is up. It lets
// the laptop in over SSH, and ends at the installer's screen: nothing is
// installed until someone confirms it there.
func startScript(base netip.AddrPort, key string, arcus bool) string {
	script := `#!/bin/bash
cd /root || exit 1
get() { curl -fsS --retry 10 --retry-all-errors --retry-delay 2 "$@"; }
mkdir -p .ssh && chmod 700 .ssh && echo 'KEY' >.ssh/authorized_keys && systemctl start sshd &&
	get -T /etc/ssh/ssh_host_ed25519_key.pub BASE/hostkey ||
	echo "crashcart: this machine can't be reached over SSH"
`
	if arcus {
		script += `for f in arcus-install arcus; do
	get -o "$f" "BASE/$f" || {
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
	return strings.NewReplacer("BASE", "http://"+base.String(), "KEY", key).Replace(script)
}
