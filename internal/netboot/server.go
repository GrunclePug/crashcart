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
	Done   int64  // bytes sent so far, for a long one
	Total  int64
}

// Handler serves an image, and nothing else. base is its own address as the
// target sees it.
func (i *Image) Handler(base netip.AddrPort, report func(Stage)) (http.Handler, error) {
	mux := http.NewServeMux()
	text := func(name, body, what string) {
		mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) {
			report(Stage{Client: client(r), What: what})
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, strings.ReplaceAll(body, "@BASE@", "http://"+base.String()))
		})
	}
	text("boot.ipxe", i.ipxe, "iPXE is loaded")
	if i.start != "" {
		text("start.sh", i.start, "the Arch ISO is up")
	}
	if i.hostKey != nil {
		mux.HandleFunc("PUT /hostkey", func(w http.ResponseWriter, r *http.Request) {
			key, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
			if err == nil {
				err = i.hostKey(client(r), string(key))
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
			}
		})
	}
	for _, f := range i.files {
		if !exists(f.path) {
			return nil, fmt.Errorf("%s is missing", f.path)
		}
		mux.HandleFunc("GET /"+f.name, func(w http.ResponseWriter, r *http.Request) {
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
			if f.long && r.Method == http.MethodGet && r.Header.Get("Range") == "" {
				report(stage)
				progress := func(n int64) { report(Stage{Client: stage.Client, Done: n, Total: info.Size()}) }
				w = &meter{ResponseWriter: w, report: progress}
				defer progress(info.Size()) // it's over, even if the target gave up
			} else if !f.long {
				report(stage)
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
