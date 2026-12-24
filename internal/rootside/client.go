package rootside

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// binary returns the path of this program, if root can trust it: nobody but
// root may be able to change it.
func binary() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find crashcart's own program: %w", err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", fmt.Errorf("find crashcart's own program: %w", err)
	}
	if err := rootOwned(exe); err != nil {
		return "", fmt.Errorf("crashcart runs part of itself with sudo, so it must be installed where only root can change it (sudo make install): %w", err)
	}
	return exe, nil
}

// rootOwned checks a path and every directory above it.
func rootOwned(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s can be changed by others than root", p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// sudo runs the root side. In the background, sudo returns as soon as the
// password is accepted and leaves the terminal alone.
func sudo(ctx context.Context, background bool, op string, operands ...string) error {
	exe, err := binary()
	if err != nil {
		return err
	}
	var args []string
	if background {
		args = append(args, "-b")
	}
	args = append(args, "--", exe, "exec-system", "-proto", protocol, "-op", op)
	if len(operands) > 0 {
		args = append(append(args, "--"), operands...)
	}
	cmd := exec.CommandContext(ctx, "sudo", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	// SIGTERM, so that sudo restores the terminal. While it asks for the
	// password it runs as root and can't be sent one, but Ctrl-C and a closed
	// terminal reach it by themselves.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("sudo: %w", err)
	}
	return nil
}

// Socket has the root side open a raw socket on a port.
func Socket(ctx context.Context, iface string) (*os.File, error) {
	sock, channel, err := open(ctx, false, opSocket, iface)
	if err != nil {
		return nil, err
	}
	channel.Close()
	return sock, nil
}

// Session is the root side while a machine is served. When it is closed or this
// process ends, it puts IP forwarding back, removes the drop-in, and ends.
type Session struct {
	channel *net.UnixConn
	answers *bufio.Reader
}

// StartShare has the root side open a raw socket on a port and stay.
func StartShare(ctx context.Context, iface string) (*os.File, *Session, error) {
	return start(ctx, opShare, iface)
}

// StartBoot is StartShare for a network boot: the root side also writes and
// removes the drop-in, which points iPXE at server.
func StartBoot(ctx context.Context, iface string, server netip.AddrPort) (*os.File, *Session, error) {
	return start(ctx, opBoot, iface, server.Addr().String(), strconv.Itoa(int(server.Port())))
}

func start(ctx context.Context, op, iface string, operands ...string) (*os.File, *Session, error) {
	sock, channel, err := open(ctx, true, op, iface, operands...)
	if err != nil {
		return nil, nil, err
	}
	return sock, &Session{channel: channel, answers: bufio.NewReader(channel)}, nil
}

// Write puts the drop-in in place.
func (s *Session) Write() error { return s.ask(askWrite) }

// Remove removes the drop-in.
func (s *Session) Remove() error { return s.ask(askRemove) }

// Close ends the root side, and waits until it is done.
func (s *Session) Close() error {
	defer s.channel.Close()
	if err := s.channel.CloseWrite(); err != nil {
		return err
	}
	s.channel.SetDeadline(time.Now().Add(answerTimeout))
	_, err := io.Copy(io.Discard, s.answers)
	return err
}

func (s *Session) ask(request string) error {
	s.channel.SetDeadline(time.Now().Add(answerTimeout))
	if _, err := fmt.Fprintln(s.channel, request); err != nil {
		return fmt.Errorf("ask the root side to %s the network boot settings: %w", request, err)
	}
	answer, err := s.answers.ReadString('\n')
	if err != nil {
		return fmt.Errorf("ask the root side to %s the network boot settings: %w", request, err)
	}
	if answer = strings.TrimSpace(answer); answer != "ok" {
		return errors.New(answer)
	}
	return nil
}

// Clean has the root side put back what a killed one didn't.
func Clean(ctx context.Context) error { return sudo(ctx, false, opClean) }

// Leftover reports whether there is something for Clean to do.
func Leftover() bool {
	return slices.ContainsFunc([]string{DropIn, kept}, func(file string) bool {
		_, err := os.Lstat(file)
		return err == nil
	})
}

// open starts the root side and receives the raw socket from it.
func open(ctx context.Context, background bool, op, iface string, operands ...string) (*os.File, *net.UnixConn, error) {
	var random [16]byte
	rand.Read(random[:]) // never fails
	name := "crashcart-" + hex.EncodeToString(random[:])
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + name, Net: "unix"})
	if err != nil {
		return nil, nil, fmt.Errorf("listen for the root side: %w", err)
	}
	defer l.Close()
	if err := sudo(ctx, background, op, append([]string{iface, name}, operands...)...); err != nil {
		return nil, nil, err
	}
	return receive(l, 0)
}

// receive accepts the root side's connection, which must come from uid, and
// takes the raw socket from it.
func receive(l *net.UnixListener, uid uint32) (*os.File, *net.UnixConn, error) {
	l.SetDeadline(time.Now().Add(answerTimeout))
	for {
		channel, err := l.AcceptUnix()
		if err != nil {
			return nil, nil, fmt.Errorf("the root side didn't answer: %w", err)
		}
		if peer, err := peerUID(channel); err != nil || peer != uid {
			channel.Close() // someone else on this laptop
			continue
		}
		sock, err := receiveFrom(channel)
		if err != nil {
			channel.Close()
			return nil, nil, err
		}
		return sock, channel, nil
	}
}

func receiveFrom(channel *net.UnixConn) (*os.File, error) {
	channel.SetDeadline(time.Now().Add(answerTimeout))
	oob := make([]byte, syscall.CmsgSpace(4))
	_, n, _, _, err := channel.ReadMsgUnix(make([]byte, 1), oob)
	if err != nil {
		return nil, fmt.Errorf("receive the raw socket: %w", err)
	}
	messages, err := syscall.ParseSocketControlMessage(oob[:n])
	if err != nil || len(messages) != 1 {
		return nil, errors.New("the root side sent no raw socket")
	}
	fds, err := syscall.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		return nil, errors.New("the root side sent no raw socket")
	}
	// Reads must be interruptible, which takes a non-blocking socket.
	if err := syscall.SetNonblock(fds[0], true); err != nil {
		syscall.Close(fds[0])
		return nil, fmt.Errorf("receive the raw socket: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "packet"), nil
}
