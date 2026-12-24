package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/grunclepug/rig/tty"
	"github.com/grunclepug/rig/xdg"

	"github.com/grunclepug/crashcart/internal/shell"
)

// shellDir is where a boot session keeps the way into its machine.
func shellDir() (string, error) {
	dir, err := xdg.StateDir("crashcart")
	return filepath.Join(dir, "shell"), err
}

// logIn is 'crashcart shell'. ssh takes this process's place, so it returns
// only if that fails.
func logIn(command []string) error {
	if err := needs(ssh); err != nil {
		return err
	}
	dir, err := shellDir()
	if err != nil {
		return err
	}
	args, err := shell.Command(dir, tty.IsTerminal(os.Stdin) && tty.IsTerminal(os.Stdout), command)
	if err != nil {
		return err
	}
	program, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	return os.NewSyscallError("start ssh", syscall.Exec(program, args, os.Environ()))
}
