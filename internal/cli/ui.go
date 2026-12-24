package cli

import (
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/grunclepug/rig/tty"

	"github.com/grunclepug/crashcart/internal/record"
)

// ui prints lines, and on a terminal also a status line below them that keeps
// changing.
type ui struct {
	mu     sync.Mutex
	out    io.Writer
	live   bool // out is a terminal
	status string

	rec     *record.Recorder // nil if this command isn't recorded
	recFile *os.File         // nil until there is something in it
	recLast string           // the last format of a status line
}

func newUI() *ui {
	return &ui{out: tty.NewSafeWriter(os.Stdout), live: tty.IsTerminal(os.Stdout)}
}

// say prints a line.
func (u *ui) say(format string, args ...any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.erase()
	fmt.Fprintf(u.out, format+"\n", args...)
	u.rec.Say(format, args...)
	u.draw()
}

// doing replaces the status line. An empty one removes it.
func (u *ui) doing(format string, args ...any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.erase()
	u.status = ""
	if u.live && format != "" {
		u.status = fmt.Sprintf(format, args...)
	}
	if format != "" && format != u.recLast { // not every percent of a download
		u.rec.Say(format, args...)
		u.recLast = format
	}
	u.draw()
}

func (u *ui) erase() {
	if u.status != "" {
		fmt.Fprint(u.out, "\r\x1b[K")
	}
}

func (u *ui) draw() {
	if u.status != "" {
		// Without wrapping, or the next erase would leave a line behind.
		fmt.Fprint(u.out, "\x1b[?7l"+u.status+"\x1b[?7h")
	}
}

func megabytes(n int64) string { return fmt.Sprintf("%.0f MB", float64(n)/1e6) }
