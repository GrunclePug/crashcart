// Package netboot fetches the Arch ISO and arcus, and serves them to a machine
// that boots over the cable.
package netboot

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/grunclepug/rig/selfupdate"
)

// Mirror has the current ISO.
const Mirror = "https://geo.mirror.pkgbuild.com/iso/latest/"

// The files of the ISO that a network boot needs, by their path in it. The
// signature is missing from images that weren't built for network boot.
const (
	kernelFile    = "arch/boot/x86_64/vmlinuz-linux"
	initramfsFile = "arch/boot/x86_64/initramfs-linux.img"
	rootFile      = "arch/x86_64/airootfs.sfs"
	rootSigFile   = "arch/x86_64/airootfs.sfs.cms.sig"
)

// keyrings are where Arch, and Debian and Ubuntu, have pacman's keyring: its
// keys sign the ISO too.
var keyrings = []string{"/usr/share/pacman/keyrings/archlinux.gpg", "/usr/share/keyrings/archlinux.gpg"}

// Keyring returns the installed keyring.
func Keyring() (string, error) {
	for _, k := range keyrings {
		if exists(k) {
			return k, nil
		}
	}
	return "", errors.New("the archlinux-keyring package isn't installed")
}

var isoName = regexp.MustCompile(`archlinux-\d{4}\.\d{2}\.\d{2}-x86_64\.iso`)

// The directories crashcart makes in its cache. It deletes only those, as
// somebody may keep an ISO there.
var (
	isoDir   = regexp.MustCompile(`^archlinux-\d{4}\.\d{2}\.\d{2}-x86_64$`)
	newDir   = regexp.MustCompile(`^\.new-\d+$`)
	givenDir = regexp.MustCompile(`^given-\d+$`)
)

// directories returns the directories in dir with such a name.
func directories(dir string, name *regexp.Regexp) []string {
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if e.IsDir() && name.MatchString(e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// Progress reports a download or a check: done of total bytes, total 0 if
// unknown.
type Progress func(what string, done, total int64)

// Fetcher keeps the ISO and arcus in a cache directory.
type Fetcher struct {
	Dir      string // the cache
	Mirror   string
	Release  selfupdate.Config // of arcus
	Client   *http.Client
	Progress Progress
	Say      func(format string, args ...any)
}

// ISO is LatestISO, but if that fails the newest cached one will do: it was
// checked when it came.
func (f *Fetcher) ISO(ctx context.Context) (string, error) {
	dir, err := f.LatestISO(ctx)
	if err == nil {
		return dir, nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	cached := newest(filepath.Join(f.Dir, "iso"))
	if cached == "" {
		return "", err
	}
	f.Say("Can't %v. Using the cached %s instead.", err, filepath.Base(cached))
	return cached, nil
}

// LatestISO returns a directory with the current ISO's network boot files. It
// downloads and checks the ISO if the cache doesn't have it.
func (f *Fetcher) LatestISO(ctx context.Context) (string, error) {
	dir, err := f.latestISO(ctx, filepath.Join(f.Dir, "iso"))
	if err != nil {
		return "", fmt.Errorf("get the current Arch ISO: %w", err)
	}
	return dir, nil
}

func (f *Fetcher) latestISO(ctx context.Context, images string) (string, error) {
	name, err := f.currentISO(ctx)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(images, strings.TrimSuffix(name, ".iso"))
	if exists(dir) {
		return dir, nil
	}
	if err := os.MkdirAll(images, 0o755); err != nil {
		return "", err
	}
	work, err := os.MkdirTemp(images, ".new-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	iso, sig := filepath.Join(work, name), filepath.Join(work, name+".sig")
	if err := f.download(ctx, f.Mirror+name+".sig", sig, ""); err != nil {
		return "", err
	}
	if err := f.download(ctx, f.Mirror+name, iso, name); err != nil {
		return "", err
	}
	f.Progress("checking the signature", 0, 0)
	signer, err := verify(ctx, iso, sig)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	f.Say("%s has a good signature from %s.", name, signer)
	f.Progress("extracting", 0, 0)
	files := filepath.Join(work, "files")
	if err := extract(ctx, iso, files); err != nil {
		return "", err
	}
	if err := os.Rename(files, dir); err != nil {
		return "", err
	}
	for _, o := range directories(images, isoDir) {
		if o != dir {
			os.RemoveAll(o)
		}
	}
	return dir, nil
}

// Clean deletes the unfinished and temporary files of a killed session from a
// cache directory, and reports whether there were any.
func Clean(dir string) (bool, error) {
	left := append(directories(filepath.Join(dir, "iso"), newDir), directories(dir, givenDir)...)
	for _, d := range left {
		if err := os.RemoveAll(d); err != nil {
			return true, err
		}
	}
	return len(left) > 0, nil
}

// GivenISO extracts an image the user chose into the cache. Its signature is
// checked if there is one next to it. remove deletes the files again.
func (f *Fetcher) GivenISO(ctx context.Context, iso string) (dir string, remove func(), err error) {
	if exists(iso + ".sig") {
		f.Progress("checking the signature", 0, 0)
		signer, err := verify(ctx, iso, iso+".sig")
		if err != nil {
			return "", nil, fmt.Errorf("%s: %w", iso, err)
		}
		f.Say("%s has a good signature from %s.", filepath.Base(iso), signer)
	} else {
		f.Say("There is no %s.sig, so its signature isn't checked.", filepath.Base(iso))
	}
	if err := os.MkdirAll(f.Dir, 0o755); err != nil {
		return "", nil, err
	}
	dir, err = os.MkdirTemp(f.Dir, "given-")
	if err != nil {
		return "", nil, err
	}
	remove = func() { os.RemoveAll(dir) }
	f.Progress("extracting", 0, 0)
	if err := extract(ctx, iso, dir); err != nil {
		remove()
		return "", nil, err
	}
	return dir, remove, nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// newest returns the last directory in dir by name, which for ISOs is the
// newest.
func newest(dir string) string {
	dirs := directories(dir, isoDir)
	if len(dirs) == 0 {
		return ""
	}
	return slices.Max(dirs)
}

// currentISO asks the mirror which ISO is current.
func (f *Fetcher) currentISO(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := f.get(ctx, f.Mirror+"sha256sums.txt", 0)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return "", err
	}
	name := isoName.Find(b)
	if name == nil {
		return "", fmt.Errorf("%ssha256sums.txt lists no ISO", f.Mirror)
	}
	return string(name), nil
}

// get asks for url, from an offset on.
func (f *Fetcher) get(ctx context.Context, url string, from int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "crashcart")
	if from > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", from))
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case from > 0 && resp.StatusCode == http.StatusPartialContent &&
		strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", from)):
	default:
		resp.Body.Close()
		err := fmt.Errorf("%s: %s", url, resp.Status)
		switch code := resp.StatusCode; {
		case code >= 500, code == http.StatusRequestTimeout, code == http.StatusTooManyRequests:
			return nil, err
		}
		return nil, finalError{err}
	}
	return resp, nil
}

// finalError is one that trying again doesn't help with.
type finalError struct{ error }

func (e finalError) Unwrap() error { return e.error }

// Tests shorten these.
var (
	retryTime = 2 * time.Second // the pause before another try
	patience  = 2 * time.Minute // with tries that bring nothing: Wi-Fi may take a while to come back
)

// download saves url as path, showing progress as what unless that is empty. A
// connection that breaks or stalls is made again, for the rest of the file.
func (f *Fetcher) download(ctx context.Context, url, path, what string) error {
	out, err := os.Create(path)
	if err != nil {
		return err
	}
	defer out.Close()
	var failing time.Time // since when
	for {
		before, err := out.Seek(0, io.SeekEnd)
		if err != nil {
			return err
		}
		if err = f.part(ctx, url, out, before, what); err == nil {
			return out.Close()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if after, _ := out.Seek(0, io.SeekEnd); after > before {
			failing = time.Time{}
		}
		var final finalError
		if errors.As(err, &final) || !failing.IsZero() && time.Since(failing) > patience {
			return fmt.Errorf("download: %w", err)
		}
		if failing.IsZero() {
			failing = time.Now()
			f.Say("Trying again: %v", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(retryTime):
		}
	}
}

// part downloads what is missing of url, from an offset on.
func (f *Fetcher) part(ctx context.Context, url string, out *os.File, from int64, what string) error {
	resp, err := f.get(ctx, url, from)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK && from > 0 { // the whole file again
		if from, err = 0, out.Truncate(0); err != nil {
			return finalError{err}
		}
	}
	if _, err := out.Seek(from, io.SeekStart); err != nil {
		return finalError{err}
	}
	size := resp.ContentLength
	if resp.StatusCode == http.StatusPartialContent { // maybe not up to the end
		_, all, _ := strings.Cut(resp.Header.Get("Content-Range"), "/")
		if size, err = strconv.ParseInt(all, 10, 64); err != nil {
			size = -1
		}
	}
	w := &counter{w: out, n: from, report: func(n int64) {
		if what != "" {
			f.Progress("downloading "+what, n, size)
		}
	}}
	if _, err = io.Copy(w, resp.Body); err == nil {
		if w.n < size {
			return fmt.Errorf("%s: only %d of %d bytes came", url, w.n, size)
		}
		return nil
	}
	if w.err != nil {
		return finalError{w.err}
	}
	return fmt.Errorf("%s: %w", url, err)
}

// counter reports what was written, a few times per second.
type counter struct {
	w      io.Writer
	n      int64
	err    error // the writer's
	last   time.Time
	report func(int64)
}

func (c *counter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	c.err = err
	if time.Since(c.last) > 250*time.Millisecond {
		c.last = time.Now()
		c.report(c.n)
	}
	return n, err
}

// verify checks a detached signature against the pacman keyring and returns
// who made it.
func verify(ctx context.Context, file, sig string) (string, error) {
	keyring, err := Keyring()
	if err != nil {
		return "", fmt.Errorf("check the signature: %w", err)
	}
	return verifyWith(ctx, file, sig, keyring, filepath.Join(filepath.Dir(keyring), "archlinux-revoked"))
}

func verifyWith(ctx context.Context, file, sig, keyring, revoked string) (string, error) {
	armored, err := os.ReadFile(keyring)
	if err != nil {
		return "", fmt.Errorf("check the signature: %w", err)
	}
	keys, err := dearmor(armored)
	if err != nil {
		return "", fmt.Errorf("check the signature: %s: %w", keyring, err)
	}
	dir, err := os.MkdirTemp("", "crashcart-")
	if err != nil {
		return "", fmt.Errorf("check the signature: %w", err)
	}
	defer os.RemoveAll(dir)
	ring := filepath.Join(dir, "keyring.gpg")
	if err := os.WriteFile(ring, keys, 0o600); err != nil {
		return "", fmt.Errorf("check the signature: %w", err)
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "gpgv", "--homedir", dir, "--status-fd", "1", "--keyring", ring, "--", sig, file)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", fmt.Errorf("the signature is not good: %w\n%s", err, strings.TrimSpace(stderr.String()))
	}
	signer, key := parseStatus(string(out))
	if key == "" || signer == "" { // gpgv doesn't fail for an expired or revoked key
		return "", errors.New("the signature is not good: gpgv named no valid key")
	}
	// pacman keeps revocations in a list of its own.
	list, err := os.ReadFile(revoked)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("check the signature: %w", err)
	}
	if slices.Contains(strings.Fields(string(list)), key) {
		return "", fmt.Errorf("the signature is by a revoked key: %s", key)
	}
	return signer, nil
}

// parseStatus reads gpgv's status lines: who signed, and the fingerprint of
// their primary key.
func parseStatus(out string) (signer, key string) {
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "[GNUPG:]" {
			continue
		}
		switch fields[1] {
		case "GOODSIG":
			signer = strings.Join(fields[3:], " ")
		case "VALIDSIG":
			key = fields[len(fields)-1]
		}
	}
	return signer, key
}

// dearmor decodes an ASCII-armored keyring, which gpgv doesn't read. A binary
// one is returned as it is.
func dearmor(b []byte) ([]byte, error) {
	if len(b) > 0 && b[0]&0x80 != 0 {
		return b, nil
	}
	var out []byte
	var body strings.Builder
	inside := false
	lines := bufio.NewScanner(bytes.NewReader(b))
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		switch {
		case strings.HasPrefix(line, "-----BEGIN "):
			inside = true
			body.Reset()
		case strings.HasPrefix(line, "-----END "):
			keys, err := base64.StdEncoding.DecodeString(body.String())
			if err != nil {
				return nil, fmt.Errorf("decode the keyring: %w", err)
			}
			out = append(out, keys...)
			inside = false
		case !inside, strings.HasPrefix(line, "="), strings.Contains(line, ":"): // a checksum, a header
		default:
			body.WriteString(line)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("decode the keyring: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("no keys in it")
	}
	return out, nil
}

// notFound matches what bsdtar says if a file isn't in the image and nothing
// else is wrong.
var notFound = regexp.MustCompile(`^bsdtar: \S+: Not found in archive\n(bsdtar: Error exit delayed [^\n]*\n)?$`)

// extract writes the network boot files of an ISO into dir, under their paths
// in it. It takes their contents only: the ISO's own modes would make the
// directories read-only.
func extract(ctx context.Context, iso, dir string) error {
	for _, name := range []string{kernelFile, initramfsFile, rootFile, rootSigFile} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		out, err := os.Create(path)
		if err != nil {
			return err
		}
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, "bsdtar", "-x", "-O", "-f", iso, name)
		cmd.Env = append(cmd.Environ(), "LC_ALL=C")
		cmd.Stdout, cmd.Stderr = out, &stderr
		err = errors.Join(cmd.Run(), out.Close())
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil && name == rootSigFile && notFound.MatchString(stderr.String()) { // not built for network boot
			return os.Remove(path)
		}
		if err != nil {
			return fmt.Errorf("get %s out of %s: is that an Arch ISO? %w\n%s", name, iso, err, strings.TrimSpace(stderr.String()))
		}
	}
	return nil
}
