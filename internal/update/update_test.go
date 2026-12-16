package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

// fakeGitHub serves one private release; the asset host differs from the
// API host like GitHub's redirect to its object storage.
func fakeGitHub(t *testing.T, tgz []byte, sum string) *httptest.Server {
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("token leaked to the storage host")
		}
		switch r.URL.Path {
		case "/tgz":
			w.Write(tgz)
		case "/sum":
			fmt.Fprintf(w, "%s  fwos-0.11.0.tar.gz\n", sum)
		}
	}))
	t.Cleanup(storage.Close)
	var api *httptest.Server
	api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.NotFound(w, r) // GitHub hides private repos
			return
		}
		switch r.URL.Path {
		case "/repos/o/fwos/releases/latest", "/repos/o/fwos/releases/tags/v0.11.0":
			fmt.Fprintf(w, `{"tag_name":"v0.11.0","assets":[
				{"name":"fwos-0.11.0.tar.gz","url":"%[1]s/assets/1"},
				{"name":"fwos-0.11.0.tar.gz.sha256","url":"%[1]s/assets/2"}]}`, api.URL)
		case "/assets/1", "/assets/2":
			if r.Header.Get("Accept") != "application/octet-stream" {
				t.Errorf("asset requested with Accept %q", r.Header.Get("Accept"))
			}
			target := map[string]string{"/assets/1": "/tgz", "/assets/2": "/sum"}[r.URL.Path]
			http.Redirect(w, r, storage.URL+target, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)
	return api
}

func TestUpdateFromPrivateRelease(t *testing.T) {
	tgz := tarball(t, map[string]string{
		"bin/fwctl": "new-binary", "deploy/fwos-web.service": "[Unit]\n", "deploy/install.sh": "#!/bin/sh\n",
		"README.md": "docs", "examples/config.yaml": "x: 1\n", "../../etc/passwd": "evil",
	})
	h := sha256.Sum256(tgz)
	api := fakeGitHub(t, tgz, hex.EncodeToString(h[:]))
	ctx := context.Background()

	anon := &Updater{Repo: "o/fwos", API: api.URL, Client: api.Client()}
	if _, err := anon.Release(ctx, ""); err == nil || !strings.Contains(err.Error(), "private") {
		t.Errorf("no token: %v", err)
	}
	u := &Updater{Repo: "o/fwos", Token: "secret", API: api.URL, Client: http.DefaultClient}
	r, err := u.Release(ctx, "0.11.0")
	if err != nil {
		t.Fatal(err)
	}
	if r.Version() != "0.11.0" {
		t.Errorf("version %q", r.Version())
	}
	data, err := u.Tarball(ctx, r)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "usr/local/bin"), 0o755)
	os.WriteFile(filepath.Join(root, "usr/local/bin/fwctl"), []byte("old"), 0o755)
	written, err := Install(data, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 3 {
		t.Errorf("written = %v", written)
	}
	for path, want := range map[string]string{
		"usr/local/bin/fwctl": "new-binary", "etc/systemd/system/fwos-web.service": "[Unit]\n", "usr/share/doc/fwos/README.md": "docs",
	} {
		if b, _ := os.ReadFile(filepath.Join(root, path)); string(b) != want {
			t.Errorf("%s = %q", path, b)
		}
	}
	if st, _ := os.Stat(filepath.Join(root, "usr/local/bin/fwctl")); st.Mode().Perm() != 0o755 {
		t.Errorf("fwctl mode %v", st.Mode())
	}
	for _, p := range []string{"etc/systemd/system/install.sh", "etc/passwd", "../etc/passwd"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			t.Errorf("%s must not be written", p)
		}
	}
}

func TestChecksumMismatch(t *testing.T) {
	tgz := tarball(t, map[string]string{"bin/fwctl": "x"})
	api := fakeGitHub(t, tgz, strings.Repeat("0", 64))
	u := &Updater{Repo: "o/fwos", Token: "secret", API: api.URL, Client: http.DefaultClient}
	r, err := u.Release(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.Tarball(context.Background(), r); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("want checksum error, got %v", err)
	}
	if _, err := Install(tarball(t, map[string]string{"README.md": "x"}), t.TempDir()); err == nil {
		t.Error("tarball without fwctl must be refused")
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.10.1", "0.9.0", true}, {"0.10.0", "0.10.0", false}, {"0.9.9", "0.10.0", false},
		{"1.0.0", "dev", true}, {"dev", "0.1.0", false}, {"v0.11.0", "0.10.1", true},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
