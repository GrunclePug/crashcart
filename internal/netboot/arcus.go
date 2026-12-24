package netboot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/grunclepug/rig/atomicfile"
	"github.com/grunclepug/rig/selfupdate"
)

// The programs the target downloads from its startup script.
var arcusFiles = []string{"arcus-install", "arcus"}

// ArcusRelease is where arcus comes from.
var ArcusRelease = selfupdate.Config{
	ReleaseURL:    selfupdate.GitHubLatestURL("grunclepug", "arcus"),
	ChecksumsName: "sha256sums.txt",
	UserAgent:     "crashcart",
}

// Arcus is LatestArcus, but if that fails the newest cached release will do.
func (f *Fetcher) Arcus(ctx context.Context) (string, error) {
	dir, err := f.LatestArcus(ctx)
	if err == nil {
		return dir, nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	cached := newestRelease(filepath.Join(f.Dir, "arcus"))
	if cached == "" {
		return "", err
	}
	f.Say("Can't %v. Using the cached %s instead.", err, filepath.Base(cached))
	return cached, nil
}

// LatestArcus returns a directory with the latest release's installer and
// manager, checked against the release's checksums. It downloads them if the
// cache doesn't have them.
func (f *Fetcher) LatestArcus(ctx context.Context) (string, error) {
	dir, err := f.latestArcus(ctx, f.Release, filepath.Join(f.Dir, "arcus"))
	if err != nil {
		return "", fmt.Errorf("get the latest arcus release: %w", err)
	}
	return dir, nil
}

func (f *Fetcher) latestArcus(ctx context.Context, cfg selfupdate.Config, releases string) (string, error) {
	cfg.AssetName, cfg.HTTPClient = arcusFiles[0], f.Client
	u, err := selfupdate.New(cfg)
	if err != nil {
		return "", err
	}
	f.Progress("looking for the latest arcus release", 0, 0)
	release, err := u.Latest(ctx)
	if err != nil {
		return "", err
	}
	version, ok := release.Version()
	if !ok {
		return "", fmt.Errorf("the latest arcus release has no version: %q", release.TagName)
	}
	dir := filepath.Join(releases, version.String())
	if complete(dir) {
		return dir, nil
	}
	for _, name := range arcusFiles {
		cfg.AssetName = name
		u, err := selfupdate.New(cfg)
		if err != nil {
			return "", err
		}
		f.Progress(fmt.Sprintf("downloading %s %s", name, version), 0, 0)
		b, _, err := u.Download(ctx, release)
		if err != nil {
			return "", fmt.Errorf("download %s %s: %w", name, version, err)
		}
		if err := atomicfile.Write(filepath.Join(dir, name), b, 0o644); err != nil {
			return "", err
		}
	}
	f.Say("Downloaded arcus %s.", version)
	others, _ := os.ReadDir(releases)
	for _, o := range others {
		if _, ok := selfupdate.ParseVersion(o.Name()); ok && o.Name() != version.String() {
			os.RemoveAll(filepath.Join(releases, o.Name()))
		}
	}
	return dir, nil
}

func complete(dir string) bool {
	for _, name := range arcusFiles {
		if !exists(filepath.Join(dir, name)) {
			return false
		}
	}
	return true
}

func newestRelease(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var best selfupdate.Version
	path := ""
	for _, e := range entries {
		v, ok := selfupdate.ParseVersion(e.Name())
		if ok && complete(filepath.Join(dir, e.Name())) && (path == "" || v.Compare(best) > 0) {
			best, path = v, filepath.Join(dir, e.Name())
		}
	}
	return path
}
