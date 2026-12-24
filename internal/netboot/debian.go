package netboot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// DebianMirror has the current stable release.
const DebianMirror = "https://deb.debian.org/debian/dists/stable/"

// The installer's files for a network boot, by their path in its images.
var debianFiles = []string{"linux", "initrd.gz"}

const (
	debianImages  = "main/installer-amd64/current/images/"
	debianNetboot = "netboot/debian-installer/amd64/"
)

// debianKeyring is in the same place on every system. Tests replace it.
var debianKeyring = "/usr/share/keyrings/debian-archive-keyring.gpg"

// HasDebianKeyring reports whether the keyring is installed.
func HasDebianKeyring() bool { return exists(debianKeyring) }

var (
	debianVersion = regexp.MustCompile(`^\d+(\.\d+)*$`)
	stableSuite   = regexp.MustCompile(`(?m)^Suite: stable$`)
	suiteVersion  = regexp.MustCompile(`(?m)^Version: (\S+)$`)
)

// Debian returns a directory with the installer of Debian's stable release,
// downloading it if the cache doesn't have it. If that fails, the cached one
// will do.
func (f *Fetcher) Debian(ctx context.Context) (string, error) {
	releases := filepath.Join(f.Dir, "debian")
	dir, err := f.latestDebian(ctx, releases)
	if err == nil {
		return dir, nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	err = fmt.Errorf("get Debian's current installer: %w", err)
	cached := cachedDebian(releases)
	if cached == "" {
		return "", err
	}
	f.Say("Can't %v. Using the cached one of Debian %s instead.", err, filepath.Base(cached))
	return cached, nil
}

// cachedDebian returns the newest one, or "". There are more if a killed session
// didn't get to delete an older one.
func cachedDebian(releases string) (newest string) {
	for _, dir := range directories(releases, debianVersion) {
		if newest == "" || newer(filepath.Base(dir), filepath.Base(newest)) {
			newest = dir
		}
	}
	return newest
}

// latestDebian follows Debian's chain of trust: the signature is for a list with
// the checksum of a list with the checksums of the files.
func (f *Fetcher) latestDebian(ctx context.Context, releases string) (string, error) {
	f.Progress("looking for Debian's current installer", 0, 0)
	if err := os.MkdirAll(releases, 0o755); err != nil {
		return "", err
	}
	work, err := os.MkdirTemp(releases, ".new-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	// get puts one of the lists in there, and returns it.
	get := func(path, name string) (string, error) {
		b, err := f.list(ctx, f.DebianMirror+path+name)
		if err != nil {
			return "", err
		}
		return string(b), os.WriteFile(filepath.Join(work, name), b, 0o644)
	}
	release, err := get("", "Release")
	if err != nil {
		return "", err
	}
	if _, err := get("", "Release.gpg"); err != nil {
		return "", err
	}
	file := filepath.Join(work, "Release")
	signer, err := verifyWith(ctx, file, file+".gpg", debianKeyring, "")
	if err != nil {
		return "", err
	}
	match := suiteVersion.FindStringSubmatch(release)
	if match == nil || !debianVersion.MatchString(match[1]) || !stableSuite.MatchString(release) {
		return "", errors.New("the mirror has something else than Debian's stable release")
	}
	version := match[1]
	if have := cachedDebian(releases); have != "" && newer(filepath.Base(have), version) {
		return have, nil // the mirror is behind
	}
	sums, err := get(debianImages, "SHA256SUMS")
	if err != nil {
		return "", err
	}
	if err := check(filepath.Join(work, "SHA256SUMS"), release, debianImages+"SHA256SUMS"); err != nil {
		return "", err
	}
	dir := filepath.Join(releases, version)
	current := func(name string) bool {
		return check(filepath.Join(dir, name), sums, "./"+debianNetboot+name) == nil
	}
	if !slices.ContainsFunc(debianFiles, func(name string) bool { return !current(name) }) {
		return dir, nil
	}
	files := filepath.Join(work, "files")
	if err := os.Mkdir(files, 0o755); err != nil {
		return "", err
	}
	for _, name := range debianFiles {
		path := filepath.Join(files, name)
		if err := f.download(ctx, f.DebianMirror+debianImages+debianNetboot+name, path, "Debian's installer ("+name+")"); err != nil {
			return "", err
		}
		if err := check(path, sums, "./"+debianNetboot+name); err != nil {
			return "", err
		}
	}
	if err := errors.Join(os.RemoveAll(dir), os.Rename(files, dir)); err != nil {
		return "", err
	}
	for _, old := range directories(releases, debianVersion) {
		if old != dir {
			os.RemoveAll(old)
		}
	}
	f.Say("Debian %s's installer has a good signature from %s.", version, signer)
	return dir, nil
}

// newer reports whether version a comes after b.
func newer(a, b string) bool {
	numbers := func(version string) (out []int) {
		for part := range strings.SplitSeq(version, ".") {
			n, _ := strconv.Atoi(part)
			out = append(out, n)
		}
		return out
	}
	return slices.Compare(numbers(a), numbers(b)) > 0
}

// check compares a file with its SHA-256 checksum in a list, where the name
// comes last on the line.
func check(path, list, name string) error {
	want := ""
	for line := range strings.Lines(list) {
		if f := strings.Fields(line); len(f) >= 2 && f[len(f)-1] == name && len(f[0]) == 2*sha256.Size {
			want = f[0]
		}
	}
	if want == "" {
		return fmt.Errorf("there is no checksum for %s", name)
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s has a wrong checksum", name)
	}
	return nil
}
