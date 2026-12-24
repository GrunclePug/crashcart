package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/grunclepug/rig/xdg"

	"github.com/grunclepug/crashcart/internal/record"
)

// Recordings of the last sessions are kept, for finding out what went wrong in
// one.
const maxRecordings = 10

var recordingName = regexp.MustCompile(`^[a-z]+-\d{8}-\d{6}\.pcapng$`)

func recordings() (string, error) {
	dir, err := xdg.StateDir("crashcart")
	return filepath.Join(dir, "recordings"), err
}

// startRecording records what the command says, and once it has a port also
// what goes over the cable.
func (u *ui) startRecording(version string, args []string) {
	u.rec = record.New("crashcart "+version, func() (io.Writer, error) {
		dir, err := recordings()
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		name := fmt.Sprintf("%s-%s.pcapng", args[0], time.Now().Format("20060102-150405"))
		// The names of the machines on a network are nobody else's business.
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		u.recFile = f
		return f, nil
	})
	u.rec.Say("crashcart %s %s", version, strings.Join(args, " "))
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	u.rec.Say("%s, Linux %s", release("PRETTY_NAME"), strings.TrimSpace(string(kernel)))
}

// endRecording records how the command ended, and returns a line that says
// where all this is, if anywhere.
func (u *ui) endRecording(err error) string {
	if err != nil {
		u.rec.Say("Ended: %v", err)
	} else {
		u.rec.Say("Ended.")
	}
	if u.recFile == nil {
		return ""
	}
	u.recFile.Close()
	dir := filepath.Dir(u.recFile.Name())
	entries, _ := os.ReadDir(dir)
	var ours []string
	for _, e := range entries {
		if recordingName.MatchString(e.Name()) {
			ours = append(ours, e.Name())
		}
	}
	started := func(name string) string { _, t, _ := strings.Cut(name, "-"); return t }
	slices.SortFunc(ours, func(a, b string) int { return strings.Compare(started(a), started(b)) })
	for _, name := range ours[:max(0, len(ours)-maxRecordings)] {
		os.Remove(filepath.Join(dir, name))
	}
	return fmt.Sprintf("A recording of this session is in %s\n", u.recFile.Name())
}
