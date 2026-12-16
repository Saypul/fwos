// Package update replaces an installed fwos with a newer GitHub release:
// the fwctl binary, the systemd units and the README from the release
// tarball, verified against its .sha256 file. Configuration, state and the
// active ruleset are left alone.
package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// Updater talks to the GitHub releases API. Token may be empty for a
// public repository.
type Updater struct {
	Repo   string // owner/name
	Token  string
	API    string // https://api.github.com
	Client *http.Client
}

type Asset struct {
	Name string `json:"name"`
	URL  string `json:"url"` // API URL, works for private repositories
	Size int64  `json:"size"`
}

type Release struct {
	Tag    string  `json:"tag_name"`
	Assets []Asset `json:"assets"`
}

// Version is the release tag without the leading "v".
func (r *Release) Version() string { return strings.TrimPrefix(r.Tag, "v") }

func (r *Release) asset(name string) (Asset, error) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, nil
		}
	}
	return Asset{}, fmt.Errorf("release %s has no %s", r.Tag, name)
}

func (u *Updater) get(ctx context.Context, url, accept string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if u.Token != "" {
		req.Header.Set("Authorization", "Bearer "+u.Token)
	}
	// Asset downloads redirect to GitHub's object storage: never send the
	// token to another host (net/http would keep it for a same-domain one).
	c := *u.Client
	c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if r.URL.Host != via[0].URL.Host {
			r.Header.Del("Authorization")
		}
		return nil
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound && u.Token == "":
		return nil, errors.New("not found: the repository is private, store a GitHub token with 'fwctl update -set-token'")
	case resp.StatusCode == http.StatusNotFound:
		return nil, errors.New("not found: no such release, or the token cannot read the repository")
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, errors.New("GitHub rejected the token (expired or wrong?)")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GitHub: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", url, limit)
	}
	return b, nil
}

// Release fetches a release by tag ("v0.10.1"), or the latest one when
// tag is empty.
func (u *Updater) Release(ctx context.Context, tag string) (*Release, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", u.API, u.Repo)
	if tag != "" {
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		url = fmt.Sprintf("%s/repos/%s/releases/tags/%s", u.API, u.Repo, tag)
	}
	b, err := u.get(ctx, url, "application/vnd.github+json", 4<<20)
	if err != nil {
		return nil, err
	}
	var r Release
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("release JSON: %w", err)
	}
	if r.Tag == "" {
		return nil, errors.New("release without a tag")
	}
	return &r, nil
}

// Tarball downloads fwos-<version>.tar.gz and checks it against the
// release's .sha256 file.
func (u *Updater) Tarball(ctx context.Context, r *Release) ([]byte, error) {
	name := fmt.Sprintf("fwos-%s.tar.gz", r.Version())
	tgz, err := r.asset(name)
	if err != nil {
		return nil, err
	}
	sum, err := r.asset(name + ".sha256")
	if err != nil {
		return nil, err
	}
	sumFile, err := u.get(ctx, sum.URL, "application/octet-stream", 4096)
	if err != nil {
		return nil, err
	}
	want := strings.Fields(string(sumFile))
	if len(want) == 0 || len(want[0]) != 64 {
		return nil, fmt.Errorf("%s: unexpected content", sum.Name)
	}
	data, err := u.get(ctx, tgz.URL, "application/octet-stream", 256<<20)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != strings.ToLower(want[0]) {
		return nil, fmt.Errorf("%s: checksum mismatch", name)
	}
	return data, nil
}

// Install unpacks the files fwos owns from a release tarball under root
// ("/" on a real system). Every file is written next to its target and
// renamed into place, so a running fwctl keeps working until restarted.
func Install(tarball []byte, root string) ([]string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(tarball))
	if err != nil {
		return nil, err
	}
	targets := map[string]struct {
		dst  string
		mode os.FileMode
	}{"bin/fwctl": {"usr/local/bin/fwctl", 0o755}, "README.md": {"usr/share/doc/fwos/README.md", 0o644}}
	files := map[string][]byte{}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if h.Typeflag != tar.TypeReg {
			continue
		}
		_, known := targets[name]
		unit := path.Dir(name) == "deploy" && strings.HasSuffix(name, ".service")
		if !known && !unit {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 128<<20))
		if err != nil {
			return nil, err
		}
		files[name] = b
		if unit {
			targets[name] = struct {
				dst  string
				mode os.FileMode
			}{"etc/systemd/system/" + path.Base(name), 0o644}
		}
	}
	if len(files["bin/fwctl"]) == 0 {
		return nil, errors.New("tarball has no bin/fwctl")
	}
	var written []string
	for name, b := range files {
		t := targets[name]
		dst := filepath.Join(root, t.dst)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return written, err
		}
		tmp := dst + ".fwos-new"
		if err := os.WriteFile(tmp, b, t.mode); err != nil {
			return written, err
		}
		if err := os.Chmod(tmp, t.mode); err != nil {
			return written, err
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return written, err
		}
		written = append(written, "/"+t.dst)
	}
	return written, nil
}

// Newer reports whether version a is newer than b ("0.10.1" > "0.9.0").
// Anything unparsable, such as "dev", is older than a real version.
func Newer(a, b string) bool {
	pa, oka := parse(a)
	pb, okb := parse(b)
	if !oka {
		return false
	}
	if !okb {
		return true
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parse(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// TokenPath is where the GitHub token for a private repository is kept.
func TokenPath(stateDir string) string { return filepath.Join(stateDir, "github-token") }

// LoadToken returns $FWOS_GITHUB_TOKEN, else the stored token, else "".
func LoadToken(stateDir string) string {
	if t := os.Getenv("FWOS_GITHUB_TOKEN"); t != "" {
		return t
	}
	b, _ := os.ReadFile(TokenPath(stateDir))
	return strings.TrimSpace(string(b))
}

// SaveToken stores the token readable by root only; an empty token removes
// it.
func SaveToken(stateDir, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		err := os.Remove(TokenPath(stateDir))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return errors.New("token must be a single word")
	}
	return os.WriteFile(TokenPath(stateDir), []byte(token+"\n"), 0o600)
}

// Upgrade downloads release r, verifies it and installs it under root.
func (u *Updater) Upgrade(ctx context.Context, r *Release, root string) ([]string, error) {
	data, err := u.Tarball(ctx, r)
	if err != nil {
		return nil, err
	}
	if root == "" {
		root = "/"
	}
	return Install(data, root)
}
