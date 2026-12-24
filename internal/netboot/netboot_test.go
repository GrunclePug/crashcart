package netboot

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grunclepug/rig/selfupdate"
	"github.com/grunclepug/rig/teststub"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fetcher(t *testing.T, mirror string) (*Fetcher, *[]string) {
	said := &[]string{}
	return &Fetcher{
		Dir: t.TempDir(), Mirror: mirror, Client: http.DefaultClient, Progress: func(string, int64, int64) {},
		Say: func(format string, args ...any) { *said = append(*said, fmt.Sprintf(format, args...)) },
	}, said
}

// makeISO packs a stand-in for the Arch ISO. bsdtar reads any archive.
func makeISO(t *testing.T, path string, files ...string) {
	t.Helper()
	src := t.TempDir()
	for _, f := range files {
		write(t, filepath.Join(src, f), "content of "+f)
	}
	if out, err := exec.Command("bsdtar", "-c", "-f", path, "-C", src, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	// Archives name their files without the leading "./" that this gives them.
	args := append([]string{"-c", "-f", path, "-C", src}, files...)
	if out, err := exec.Command("bsdtar", args...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestGivenISO(t *testing.T) {
	f, said := fetcher(t, "")
	iso := filepath.Join(t.TempDir(), "my.iso")
	makeISO(t, iso, kernelFile, initramfsFile, rootFile)
	dir, remove, err := f.GivenISO(context.Background(), iso)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, rootFile)); err != nil || string(b) != "content of "+rootFile {
		t.Errorf("got %q, %v", b, err)
	}
	if exists(filepath.Join(dir, rootSigFile)) || exists(filepath.Join(dir, memtestFile)) {
		t.Error("files out of nowhere")
	}
	if len(*said) != 1 || !strings.Contains((*said)[0], "signature isn't checked") {
		t.Errorf("said %q", *said)
	}
	remove()
	if exists(dir) {
		t.Error("still there after remove")
	}

	makeISO(t, iso, kernelFile)
	if _, _, err := f.GivenISO(context.Background(), iso); err == nil || !strings.Contains(err.Error(), "is that an Arch ISO?") {
		t.Errorf("another image: %v", err)
	}
	makeISO(t, iso, kernelFile, initramfsFile, rootFile)
	write(t, iso+".sig", "not a signature")
	if _, _, err := f.GivenISO(context.Background(), iso); err == nil || !strings.Contains(err.Error(), "signature is not good") {
		t.Errorf("bad signature: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(f.Dir, "given-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// TestUnreadableSignature doesn't take a signature it can't read for a missing
// one.
func TestUnreadableSignature(t *testing.T) {
	f, _ := fetcher(t, "")
	iso := filepath.Join(t.TempDir(), "my.iso")
	makeISO(t, iso, kernelFile, initramfsFile, rootFile)
	bsdtar, err := exec.LookPath("bsdtar")
	if err != nil {
		t.Skip(err)
	}
	e := teststub.New(t)
	e.WriteLogged("bsdtar", `case "$*" in
*`+rootSigFile+`*)
	echo "bsdtar: Truncated input file" >&2
	echo "bsdtar: `+rootSigFile+`: Not found in archive" >&2
	echo "bsdtar: Error exit delayed from previous errors." >&2
	exit 1 ;;
esac
exec `+bsdtar+` "$@"`)
	e.PrependPATH()
	if _, _, err := f.GivenISO(context.Background(), iso); err == nil || !strings.Contains(err.Error(), "Truncated") {
		t.Errorf("got %v", err)
	}
}

func TestClean(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache[1]")
	if found, err := Clean(dir); found || err != nil {
		t.Errorf("empty: %v, %v", found, err)
	}
	kept := filepath.Join(dir, "iso", "archlinux-2026.12.01-x86_64", kernelFile)
	own, other := filepath.Join(dir, "given-local.iso"), filepath.Join(filepath.Dir(dir), "cache1", "given-1", "x")
	debian, half := filepath.Join(dir, "debian", "13.8", "linux"), filepath.Join(dir, "debian", ".new-1", "x")
	fresh, given := filepath.Join(dir, "iso", ".new-1", "x"), filepath.Join(dir, "given-1", "x")
	for _, f := range []string{kept, own, other, debian, half, fresh, given} {
		write(t, f, "")
	}
	if found, err := Clean(dir); !found || err != nil || !exists(kept) || !exists(own) || !exists(other) || !exists(debian) ||
		exists(filepath.Dir(half)) || exists(filepath.Dir(fresh)) || exists(filepath.Dir(given)) {
		t.Errorf("got %v, %v", found, err)
	}
}

func TestISOOffline(t *testing.T) {
	gone := httptest.NewServer(nil)
	gone.Close()
	f, said := fetcher(t, gone.URL+"/")
	if _, err := f.ISO(context.Background()); err == nil {
		t.Error("an ISO out of nowhere")
	}
	for _, name := range []string{"archlinux-2026.11.01-x86_64", "archlinux-2026.12.01-x86_64", ".new-1"} {
		write(t, filepath.Join(f.Dir, "iso", name, kernelFile), "")
	}
	dir, err := f.ISO(context.Background())
	if err != nil || filepath.Base(dir) != "archlinux-2026.12.01-x86_64" || len(*said) != 1 {
		t.Errorf("got %s, %v, said %q", dir, err, *said)
	}
	if dir, err := f.LatestISO(context.Background()); err == nil {
		t.Errorf("%s is not the latest", dir)
	}
}

// TestDownload goes on after a connection that breaks or stalls.
func TestDownload(t *testing.T) {
	defer func(a, b, c time.Duration) { stallTime, retryTime, patience = a, b, c }(stallTime, retryTime, patience)
	stallTime, retryTime, patience = 200*time.Millisecond, time.Millisecond, 300*time.Millisecond
	content := strings.Repeat("0123456789", 100_000)
	half := len(content) / 2
	for _, tt := range []struct {
		name  string
		serve func(w http.ResponseWriter, r *http.Request, try int)
		tries int
		err   string
	}{
		{"at once", func(w http.ResponseWriter, r *http.Request, _ int) {
			http.ServeContent(w, r, "", time.Time{}, strings.NewReader(content))
		}, 1, ""},
		{"broken", func(w http.ResponseWriter, r *http.Request, try int) {
			if try == 1 {
				w.Header().Set("Content-Length", fmt.Sprint(len(content)))
				io.WriteString(w, content[:half])
				return // too early, so the server cuts the connection
			}
			if want := fmt.Sprintf("bytes=%d-", half); r.Header.Get("Range") != want {
				t.Errorf("asked for %q, not %q", r.Header.Get("Range"), want)
			}
			http.ServeContent(w, r, "", time.Time{}, strings.NewReader(content))
		}, 2, ""},
		{"stalled, and from the start", func(w http.ResponseWriter, r *http.Request, try int) {
			w.Header().Set("Content-Length", fmt.Sprint(len(content)))
			if try == 1 {
				io.WriteString(w, content[:half])
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			io.WriteString(w, content) // a server that knows no ranges
		}, 2, ""},
		{"no answer", func(w http.ResponseWriter, r *http.Request, _ int) { <-r.Context().Done() }, 3, "no data for 200ms"},
		{"part of the rest", func(w http.ResponseWriter, r *http.Request, try int) {
			if try == 1 {
				w.Header().Set("Content-Length", fmt.Sprint(len(content)))
				io.WriteString(w, content[:half])
				return
			}
			from := 0
			fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-", &from)
			end := min(from+half/2, len(content))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, end-1, len(content)))
			w.WriteHeader(http.StatusPartialContent)
			io.WriteString(w, content[from:end])
		}, 3, ""},
		{"overloaded", func(w http.ResponseWriter, r *http.Request, try int) {
			if try < 3 {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, content)
		}, 3, ""},
		{"not there", func(w http.ResponseWriter, r *http.Request, _ int) { http.NotFound(w, r) }, 1, "404"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var tries atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tt.serve(w, r, int(tries.Add(1)))
			}))
			defer s.Close()
			f, _ := fetcher(t, "")
			f.Client = NewClient()
			f.Progress = func(_ string, done, total int64) {
				if total >= 0 && done > total {
					t.Errorf("%d of %d", done, total)
				}
			}
			file := filepath.Join(t.TempDir(), "x")
			err := f.download(context.Background(), s.URL, file, "x")
			if (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) || int(tries.Load()) != tt.tries {
				t.Errorf("%d tries, %v", tries.Load(), err)
			}
			if b, _ := os.ReadFile(file); err == nil && string(b) != content {
				t.Errorf("got %d bytes", len(b))
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f, _ := fetcher(t, "")
	if err := f.download(ctx, "http://192.0.2.1/", filepath.Join(t.TempDir(), "x"), ""); err != context.Canceled {
		t.Errorf("cancelled: %v", err)
	}
	if _, err := os.Stat("/dev/full"); err == nil {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, content) }))
		defer s.Close()
		if err := f.download(context.Background(), s.URL, "/dev/full", ""); err == nil || !strings.Contains(err.Error(), "no space") {
			t.Errorf("a full disk: %v", err)
		}
	}
}

// TestDeadConnection makes a new connection after one that went silent, also to
// a server that would do several requests over one.
func TestDeadConnection(t *testing.T) {
	defer func(a, b time.Duration) { stallTime, retryTime = a, b }(stallTime, retryTime)
	stallTime, retryTime = 500*time.Millisecond, time.Millisecond
	content := strings.Repeat("0123456789", 400_000)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(content))
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()

	// The way to it, on which the first connection dies after a megabyte.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for n := 1; ; n++ {
			near, err := l.Accept()
			if err != nil {
				return
			}
			defer near.Close()
			far, err := net.Dial("tcp", s.Listener.Addr().String())
			if err != nil {
				return
			}
			defer far.Close()
			go io.Copy(far, near)
			if n == 1 {
				go io.CopyN(near, far, 1<<20)
			} else {
				go io.Copy(near, far)
			}
		}
	}()
	f, _ := fetcher(t, "")
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = s.Client().Transport // which trusts the server
	f.Client = NewClient()
	file := filepath.Join(t.TempDir(), "x")
	if err := f.download(t.Context(), "https://"+l.Addr().String()+"/", file, ""); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != content {
		t.Errorf("got %d bytes", len(b))
	}
}

// TestLatestISO downloads an ISO only if it is new, or the cache doesn't have
// all that crashcart keeps of one.
func TestLatestISO(t *testing.T) {
	home := signingKey(t, "Tester <tester@example.org>")
	old := keyrings
	defer func() { keyrings = old }()
	keyrings = []string{filepath.Join(t.TempDir(), "archlinux.gpg")}
	gpg(t, home, "--output", keyrings[0], "--export")

	mirror, name := t.TempDir(), ""
	publish := func(date string, files ...string) {
		name = "archlinux-" + date + "-x86_64.iso"
		iso := filepath.Join(mirror, name)
		makeISO(t, iso, files...)
		gpg(t, home, "--output", iso+".sig", "--detach-sign", iso)
		write(t, filepath.Join(mirror, "sha256sums.txt"), fmt.Sprintf("%064d  %s\n", 0, name))
	}
	downloads := 0
	files := http.FileServer(http.Dir(mirror))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".iso") {
			downloads++
		}
		files.ServeHTTP(w, r)
	}))
	defer s.Close()
	f, _ := fetcher(t, s.URL+"/")
	get := func(what string, want int, memtest bool) {
		t.Helper()
		downloads = 0
		for range 2 {
			dir, err := f.LatestISO(t.Context())
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if filepath.Base(dir)+".iso" != name || !exists(filepath.Join(dir, rootFile)) || exists(filepath.Join(dir, memtestFile)) != memtest {
				t.Errorf("%s: got %s", what, dir)
			}
		}
		if left, _ := os.ReadDir(filepath.Join(f.Dir, "iso")); downloads != want || len(left) != 1 {
			t.Errorf("%s: %d downloads, left %v", what, downloads, left)
		}
	}
	publish("2026.11.01", kernelFile, initramfsFile, rootFile, rootSigFile, memtestFile)
	write(t, filepath.Join(f.Dir, "iso", "archlinux-2026.11.01-x86_64", rootFile), "")
	get("from crashcart 0.3", 1, true)
	get("still the same", 0, true)
	publish("2026.12.01", kernelFile, initramfsFile, rootFile)
	get("a new one, without a memory test", 1, false)
	if _, err := Memtest(filepath.Join(f.Dir, "iso", strings.TrimSuffix(name, ".iso"))); err == nil || !strings.Contains(err.Error(), "has no memory test") {
		t.Errorf("without a memory test: %v", err)
	}
	publish("2099.01.01", kernelFile, initramfsFile, rootFile, memtestFile)
	get("a wrong date", 1, true)
	publish("2027.01.01", kernelFile, initramfsFile, rootFile, memtestFile)
	get("the right one again", 1, true)
}

func TestISORefusesBadSignature(t *testing.T) {
	const name = "archlinux-2026.12.01-x86_64.iso"
	iso := filepath.Join(t.TempDir(), name)
	makeISO(t, iso, kernelFile, initramfsFile, rootFile)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sha256sums.txt":
			fmt.Fprintf(w, "%064d  %s\n", 0, name)
		case "/" + name:
			http.ServeFile(w, r, iso)
		case "/" + name + ".sig":
			io.WriteString(w, "not a signature")
		default:
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	f, _ := fetcher(t, s.URL+"/")
	if _, err := f.ISO(context.Background()); err == nil || !strings.Contains(err.Error(), "signature is not good") {
		t.Errorf("got %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(f.Dir, "iso")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// gpg runs GnuPG with a keyring of its own.
func gpg(t *testing.T, home string, args ...string) string {
	t.Helper()
	cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gpg %v: %v", args, err)
	}
	return string(out)
}

// signingKey makes a key in a keyring of its own, and returns that.
func signingKey(t *testing.T, name string) (home string) {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("no gpg")
	}
	// The agent's socket needs a short path.
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	gpg(t, home, "--quick-generate-key", name, "ed25519", "sign")
	return home
}

// TestVerify makes a key, signs with it, and revokes it.
func TestVerify(t *testing.T) {
	home := signingKey(t, "Tester <tester@example.org>")
	gpg := func(args ...string) string { t.Helper(); return gpg(t, home, args...) }
	dir := t.TempDir()
	file, ring, revoked := filepath.Join(dir, "file"), filepath.Join(dir, "ring"), filepath.Join(dir, "revoked")
	write(t, file, "data")
	write(t, ring, gpg("--armor", "--export"))
	write(t, revoked, "")
	gpg("--output", file+".sig", "--detach-sign", file)

	signer, err := verifyWith(context.Background(), file, file+".sig", ring, revoked)
	if err != nil || signer != "Tester <tester@example.org>" {
		t.Errorf("got %q, %v", signer, err)
	}
	if _, err := verify(context.Background(), file, file+".sig"); err == nil {
		t.Error("a key that isn't Arch's was accepted")
	}
	for line := range strings.Lines(gpg("--with-colons", "--list-keys")) {
		if f := strings.Split(line, ":"); f[0] == "fpr" {
			write(t, revoked, f[9]+"\n")
		}
	}
	if _, err := verifyWith(context.Background(), file, file+".sig", ring, revoked); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Errorf("revoked key: %v", err)
	}
	write(t, revoked, "")
	write(t, file, "other data")
	if _, err := verifyWith(context.Background(), file, file+".sig", ring, revoked); err == nil {
		t.Error("changed data was accepted")
	}

	// The same key, revoked by its owner.
	write(t, file, "data")
	certs, _ := filepath.Glob(filepath.Join(home, "openpgp-revocs.d", "*.rev"))
	if len(certs) != 1 {
		t.Fatalf("revocation certificates: %q", certs)
	}
	b, err := os.ReadFile(certs[0])
	if err != nil {
		t.Fatal(err)
	}
	write(t, certs[0], strings.Replace(string(b), ":-----BEGIN", "-----BEGIN", 1))
	gpg("--import", certs[0])
	write(t, ring, gpg("--armor", "--export"))
	if _, err := verifyWith(context.Background(), file, file+".sig", ring, revoked); err == nil || !strings.Contains(err.Error(), "signature is not good") {
		t.Errorf("key revoked by its owner: %v", err)
	}
}

// TestArcusRateLimited gets both files when GitHub's API refuses to answer.
func TestArcusRateLimited(t *testing.T) {
	const releases = "https://github.com/grunclepug/arcus/releases/"
	f, _ := fetcher(t, "")
	f.Release = ArcusRelease
	f.Client = &http.Client{Transport: roundTrip(func(r *http.Request) *http.Response {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r}
		body := ""
		switch url, name := r.URL.String(), filepath.Base(r.URL.Path); {
		case url == ArcusRelease.ReleaseURL:
			resp.StatusCode = http.StatusTooManyRequests
		case url == releases+"latest":
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", releases+"tag/v0.9.0")
		case url == releases+"download/v0.9.0/sha256sums.txt":
			for _, name := range arcusFiles {
				body += fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(name)), name)
			}
		case url == releases+"download/v0.9.0/"+name:
			body = name
		default:
			resp.StatusCode = http.StatusNotFound
		}
		resp.Body = io.NopCloser(strings.NewReader(body))
		return resp
	})}
	dir, err := f.LatestArcus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "arcus")); string(b) != "arcus" {
		t.Errorf("got %q", b)
	}
}

type roundTrip func(*http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func TestParseStatus(t *testing.T) {
	const good, valid = "[GNUPG:] GOODSIG 1111222233334444 Tester <t@example.org>\n",
		"[GNUPG:] VALIDSIG AAAA1111222233334444 2026-12-01 1 0 4 0 1 8 00 BBBB\n"
	for name, tt := range map[string]struct{ out, want string }{
		"good":                 {"[GNUPG:] NEWSIG\n" + good + valid, "[{Tester <t@example.org> BBBB}]"},
		"one we can't check":   {good + valid + "[GNUPG:] ERRSIG 9999 1 8 00 1 9 X\n[GNUPG:] NO_PUBKEY 9999\n", "[{Tester <t@example.org> BBBB}]"},
		"one is bad":           {good + valid + "[GNUPG:] BADSIG 9999 Someone\n", "[]"},
		"expired":              {"[GNUPG:] EXPKEYSIG 1111222233334444 Tester\n" + valid, "[]"},
		"of different keys":    {good + strings.ReplaceAll(valid, "4444", "5555"), "[]"},
		"a name that pretends": {"gpgv: " + good + valid, "[]"},
	} {
		if got := fmt.Sprint(parseStatus(tt.out)); got != tt.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestDebian(t *testing.T) {
	home, other := signingKey(t, "Debian <debian@example.org>"), signingKey(t, "Newer <newer@example.org>")
	old := debianKeyring
	t.Cleanup(func() { debianKeyring = old })
	debianKeyring = filepath.Join(t.TempDir(), "keyring.gpg")
	gpg(t, home, "--output", debianKeyring, "--export")

	files := map[string]string{} // what the mirror has
	downloads, suite := 0, "stable"
	publish := func(version, content string) {
		sums := ""
		for _, name := range debianFiles {
			files[debianImages+debianNetboot+name] = content + name
			sums += fmt.Sprintf("%x  ./%s%s\n", sha256.Sum256([]byte(content+name)), debianNetboot, name)
		}
		files[debianImages+"SHA256SUMS"] = sums
		files["Release"] = fmt.Sprintf("Suite: %s\nVersion: %s\nMD5Sum:\n %032d 1 %sSHA256SUMS\nSHA256:\n %x %d %sSHA256SUMS\n",
			suite, version, 0, debianImages, sha256.Sum256([]byte(sums)), len(sums), debianImages)
		dir := t.TempDir()
		release := filepath.Join(dir, "Release")
		write(t, release, files["Release"])
		files["Release.gpg"] = ""
		for _, home := range []string{home, other} { // the laptop's keyring is too old for one of them
			gpg(t, home, "--output", release+".gpg", "--detach-sign", release)
			b, err := os.ReadFile(release + ".gpg")
			if err != nil {
				t.Fatal(err)
			}
			files["Release.gpg"] += string(b)
		}
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, ok := files[r.URL.Path[1:]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".gz") {
			downloads++
		}
		io.WriteString(w, content)
	}))
	defer s.Close()
	f, said := fetcher(t, "")
	f.DebianMirror = s.URL + "/"
	get := func(want, content, says string) {
		t.Helper()
		dir, err := f.Debian(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "initrd.gz"))
		if filepath.Base(dir) != want || string(b) != content+"initrd.gz" || !strings.Contains(strings.Join(*said, "\n"), says) {
			t.Errorf("got %s with %q, said %q", dir, b, *said)
		}
		*said = nil
		if left, _ := os.ReadDir(filepath.Dir(dir)); len(left) != 1 {
			t.Errorf("left: %v", left)
		}
	}
	if _, err := f.Debian(t.Context()); err == nil {
		t.Error("an installer out of nowhere")
	}
	publish("13.8", "a")
	get("13.8", "a", "Debian 13.8's installer has a good signature from Debian <debian@example.org>")
	get("13.8", "a", "")
	if downloads != 1 {
		t.Errorf("downloaded %d times", downloads)
	}
	publish("13.8", "b") // the same version with a new installer
	get("13.8", "b", "good signature")
	publish("13.9", "c")
	get("13.9", "c", "13.9")

	kept := files["Release"]
	files["Release"] = strings.Replace(kept, "13.9", "14.0", 1)
	get("13.9", "c", "signature is not good")
	files["Release"] = kept
	files[debianImages+"SHA256SUMS"] += "\n"
	get("13.9", "c", "wrong checksum")
	publish("14", "d")
	files[debianImages+debianNetboot+"linux"] = "something else"
	get("13.9", "c", "wrong checksum")
	gpg(t, other, "--output", debianKeyring, "--export")
	publish("14", "d")
	get("14", "d", "Newer")
	publish("13.10", "e")
	get("14", "d", "") // the mirror is behind
	partly := filepath.Join(f.Dir, "debian", "13.11")
	if err := os.Mkdir(partly, 0o755); err != nil {
		t.Fatal(err)
	}
	if dir, err := f.Debian(t.Context()); err != nil || filepath.Base(dir) != "14" {
		t.Errorf("next to a half deleted one: %s, %v", dir, err)
	}
	os.Remove(partly)
	if !newer("13.10", "13.9") || newer("13.9", "13.10") || !newer("14.1", "14") || newer("14", "14") {
		t.Error("versions out of order")
	}
	suite = "oldstable"
	publish("14.1", "f")
	get("14", "d", "something else than Debian's stable release")
	delete(files, "Release")
	get("14", "d", "Using the cached one of Debian 14 instead")
	s.Close() // and with no connection at all, at once
	started := time.Now()
	get("14", "d", "Using the cached one of Debian 14 instead")
	if took := time.Since(started); took > patience/4 {
		t.Errorf("that took %v", took)
	}
}

func TestArcus(t *testing.T) {
	assets := map[string]string{"arcus": "the manager", "arcus-install": "the installer"}
	sums, tag, up := "", "v0.9.0", true
	for name, content := range assets {
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(content)), name)
	}
	var s *httptest.Server
	s = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		switch {
		case !up:
			http.Error(w, "down", http.StatusServiceUnavailable)
		case name == "latest":
			fmt.Fprintf(w, `{"tag_name":%q,"assets":[`, tag)
			for _, a := range []string{"arcus", "arcus-install", "sha256sums.txt"} {
				fmt.Fprintf(w, `{"name":%q,"browser_download_url":%q},`, a, s.URL+"/"+a)
			}
			io.WriteString(w, `{"name":"x","browser_download_url":"`+s.URL+`/x"}]}`)
		case name == "sha256sums.txt":
			io.WriteString(w, sums)
		default:
			io.WriteString(w, assets[name])
		}
	}))
	defer s.Close()
	f, said := fetcher(t, "")
	f.Release = selfupdate.Config{ReleaseURL: s.URL + "/latest", ChecksumsName: "sha256sums.txt", AllowHTTP: true, HTTPClient: s.Client()}
	get := func() (string, error) { return f.Arcus(context.Background()) }

	dir, err := get()
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "arcus-install")); string(b) != "the installer" || filepath.Base(dir) != "0.9.0" {
		t.Errorf("got %s with %q", dir, b)
	}
	tag = "v0.10.0"
	if dir, err = get(); err != nil || filepath.Base(dir) != "0.10.0" || exists(filepath.Join(f.Dir, "arcus", "0.9.0")) {
		t.Errorf("update: %s, %v", dir, err)
	}
	up = false
	if dir, err = get(); err != nil || filepath.Base(dir) != "0.10.0" || !strings.Contains((*said)[len(*said)-1], "Using the cached 0.10.0") {
		t.Errorf("offline: %s, %v, said %q", dir, err, *said)
	}
	if dir, err = f.LatestArcus(context.Background()); err == nil {
		t.Errorf("offline: %s is not the latest", dir)
	}
	up, tag, assets["arcus"] = true, "v0.11.0", "something else"
	if dir, err = get(); err != nil || filepath.Base(dir) != "0.10.0" || !strings.Contains((*said)[len(*said)-1], "checksum") {
		t.Errorf("wrong checksum: %s, %v, said %q", dir, err, *said)
	}
	f.Dir = t.TempDir()
	if _, err = get(); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("wrong checksum, nothing cached: %v", err)
	}
}

func TestHandler(t *testing.T) {
	iso, arcus := t.TempDir(), t.TempDir()
	for _, f := range []string{kernelFile, initramfsFile, rootFile, rootSigFile, memtestFile} {
		write(t, filepath.Join(iso, f), "content of "+f)
	}
	write(t, filepath.Join(iso, "arch/secret"), "no")
	for _, f := range arcusFiles {
		write(t, filepath.Join(arcus, f), "content of "+f)
	}
	var stages []string
	var last Stage
	base := netip.MustParseAddrPort("10.42.0.1:40000")
	hostKey := ""
	report := func(s Stage) {
		if s.What != "" {
			stages = append(stages, s.What)
		} else if s.Total > 0 {
			last = s
		}
	}
	image := func(arcus string) *Image {
		return Arch(iso, arcus, "ssh-ed25519 AAAABASE crashcart", func(machine netip.Addr, key string) error {
			if key == "bad" {
				return errors.New("no")
			}
			hostKey = machine.String() + " " + key
			return nil
		})
	}
	h, err := image(arcus).Handler(base, report)
	if err != nil {
		t.Fatal(err)
	}
	get := func(method, path, ranges string) (int, string) {
		r := httptest.NewRequest(method, path, nil)
		if ranges != "" {
			r.Header.Set("Range", ranges)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, f := range append([]string{kernelFile, initramfsFile, rootFile, rootSigFile}, arcusFiles...) {
		if code, body := get("GET", "/"+f, ""); code != 200 || body != "content of "+f {
			t.Errorf("%s: %d %q", f, code, body)
		}
	}
	if last.Total == 0 || last.Done != last.Total {
		t.Errorf("the last progress is %+v", last)
	}
	if code, body := get("GET", "/"+rootFile, "bytes=0-0"); code != 206 || body != "c" {
		t.Errorf("one byte: %d %q", code, body)
	}
	for _, path := range []string{"/", "/arch/secret", "/arch/", "/arch/boot/x86_64/", "/etc/passwd", "/memtest"} {
		if code, _ := get("GET", path, ""); code != 404 {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _ := get("POST", "/boot.ipxe", ""); code != 405 {
		t.Errorf("POST: %d", code)
	}
	code, script := get("GET", "/boot.ipxe", "")
	if code != 200 || !strings.HasPrefix(script, "#!ipxe\n") || !strings.Contains(script, " cms_verify=y ") ||
		!strings.Contains(script, "kernel http://10.42.0.1:40000/"+kernelFile+" ") || strings.Contains(script, "@") {
		t.Errorf("iPXE script: %d\n%s", code, script)
	}
	code, script = get("GET", "/start.sh", "")
	if code != 200 || !strings.Contains(script, `"http://10.42.0.1:40000/$f"`) || !strings.Contains(script, "\n./arcus-install\n") ||
		!strings.Contains(script, "echo 'ssh-ed25519 AAAABASE crashcart' >.ssh/authorized_keys") {
		t.Errorf("start script: %d\n%s", code, script)
	}
	if strings.Contains(script, "-yes") || strings.Contains(script, " run") {
		t.Errorf("the start script installs by itself:\n%s", script)
	}
	want := "loading the kernel|loading the initramfs|Linux is up; loading the ISO's root filesystem|" +
		"downloading arcus-install; it starts on the target's screen|iPXE is loaded|the Arch ISO is up"
	if got := strings.Join(stages, "|"); got != want {
		t.Errorf("stages:\n%s", got)
	}

	for body, want := range map[string]int{"key": 200, "bad": 400, strings.Repeat("x", 5000): 400} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("PUT", "/hostkey", strings.NewReader(body)))
		if w.Code != want {
			t.Errorf("host key %.5q: %d", body, w.Code)
		}
	}
	if hostKey != "192.0.2.1 key" {
		t.Errorf("host key %q", hostKey)
	}

	os.Remove(filepath.Join(iso, rootSigFile))
	if h, err = image(arcus).Handler(base, report); err != nil {
		t.Fatal(err)
	}
	if _, script := get("GET", "/boot.ipxe", ""); strings.Contains(script, "cms_verify") {
		t.Error("asks for a signature the ISO doesn't have")
	}
	os.Remove(filepath.Join(arcus, "arcus"))
	if _, err := image(arcus).Handler(base, report); err == nil {
		t.Error("a missing file went unnoticed")
	}
	if h, err = image("").Handler(base, report); err != nil {
		t.Fatal(err)
	}
	if _, script := get("GET", "/start.sh", ""); strings.Contains(script, "arcus") || !strings.Contains(script, "/hostkey") {
		t.Errorf("without arcus:\n%s", script)
	}
	if code, _ := get("GET", "/arcus-install", ""); code != 404 {
		t.Errorf("without arcus: %d", code)
	}

	for _, f := range debianFiles {
		write(t, filepath.Join(iso, f), "content of "+f)
	}
	memtest, err := Memtest(iso)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		image *Image
		files []string
		want  string
	}{
		"memtest": {memtest, []string{"memtest"}, "\nkernel http://10.42.0.1:40000/memtest || goto failed\nboot "},
		"debian": {Debian(iso), debianFiles, "\nkernel http://10.42.0.1:40000/linux initrd=initrd.gz BOOTIF=01-${netX/mac:hexhyp} netcfg/dhcp_timeout=60 || goto failed\n" +
			"initrd http://10.42.0.1:40000/initrd.gz || goto failed\nboot "},
	} {
		if h, err = tt.image.Handler(base, report); err != nil {
			t.Fatal(err)
		}
		if code, script := get("GET", "/boot.ipxe", ""); code != 200 || !strings.Contains(script, tt.want) {
			t.Errorf("%s: %d\n%s", name, code, script)
		}
		for _, f := range tt.files {
			if code, body := get("GET", "/"+f, ""); code != 200 || !strings.Contains(body, "content of") {
				t.Errorf("%s: %s: %d", name, f, code)
			}
		}
		for _, f := range []string{"/start.sh", "/" + kernelFile, "/hostkey"} {
			if code, _ := get("GET", f, ""); code != 404 {
				t.Errorf("%s: %s: %d", name, f, code)
			}
		}
	}
}

// TestStartScript has bash check the scripts.
func TestStartScript(t *testing.T) {
	for _, arcus := range []bool{true, false} {
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(startScript("ssh-ed25519 AAAA crashcart", arcus))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v: %s", err, out)
		}
	}
}

func TestListen(t *testing.T) {
	// An address this machine doesn't have, on the one interface everybody has.
	l, err := Listen(context.Background(), "lo", netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if a := netip.MustParseAddrPort(l.Addr().String()); a.Addr() != netip.MustParseAddr("192.0.2.1") || a.Port() < 1024 {
		t.Errorf("listens on %v", a)
	}
}
