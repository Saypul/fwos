package web

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"fwos/internal/update"
)

// fakeRelease serves release v0.13.0 of o/fwos to requests with token "t".
func fakeRelease(t *testing.T) *httptest.Server {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	tw.WriteHeader(&tar.Header{Name: "bin/fwctl", Mode: 0o755, Size: 3, Typeflag: tar.TypeReg})
	tw.Write([]byte("new"))
	tw.Close()
	zw.Close()
	tgz := buf.Bytes()
	sum := sha256.Sum256(tgz)
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/repos/o/fwos/releases/latest":
			fmt.Fprintf(w, `{"tag_name":"v0.13.0","assets":[{"name":"fwos-0.13.0.tar.gz","url":"%[1]s/a/1"},
				{"name":"fwos-0.13.0.tar.gz.sha256","url":"%[1]s/a/2"}]}`, ts.URL)
		case "/a/1":
			w.Write(tgz)
		case "/a/2":
			fmt.Fprintf(w, "%s  fwos-0.13.0.tar.gz\n", hex.EncodeToString(sum[:]))
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestUpdateFromPanel(t *testing.T) {
	gh := fakeRelease(t)
	var mu sync.Mutex
	var ran []string
	ts, cl, a := newTestServerWith(t, func(s *Server) {
		s.Version, s.UpdateRepo, s.UpdateAPI = "0.12.1", "o/fwos", gh.URL
		s.a.Run = func(name string, args ...string) error {
			mu.Lock()
			defer mu.Unlock()
			ran = append(ran, name+" "+strings.Join(args, " "))
			return nil
		}
	})
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	if strings.Contains(page, "Update tersedia") {
		t.Error("notice before any check")
	}

	page = body(t)(cl.PostForm(ts.URL+"/system/check", url.Values{"csrf": {csrf}}))
	if !strings.Contains(page, "Gagal mengecek") || !strings.Contains(page, "token") {
		t.Errorf("check without token should explain the token")
	}
	page = body(t)(cl.PostForm(ts.URL+"/system/token", url.Values{"csrf": {csrf}, "token": {" t \n"}}))
	if !strings.Contains(page, "Update tersedia: fwos 0.13.0") || !strings.Contains(page, "Pasang 0.13.0") {
		t.Errorf("no update notice after saving the token")
	}
	if update.LoadToken(a.StateDir()) != "t" {
		t.Error("token not stored")
	}
	if st, _ := os.Stat(update.TokenPath(a.StateDir())); st.Mode().Perm() != 0o600 {
		t.Errorf("token mode %v", st.Mode())
	}
	// The notice is on every page, top right.
	if page = body(t)(cl.Get(ts.URL + "/rules")); !strings.Contains(page, `class="update-note"`) {
		t.Error("notice missing on other pages")
	}

	page = body(t)(cl.PostForm(ts.URL+"/system/update", url.Values{"csrf": {csrf}}))
	if !strings.Contains(page, "0.13.0 terpasang") {
		t.Errorf("update result: %s", page)
	}
	if b, _ := os.ReadFile(filepath.Join(a.Root, "usr/local/bin/fwctl")); string(b) != "new" {
		t.Errorf("fwctl = %q", b)
	}
	mu.Lock()
	if len(ran) == 0 || ran[0] != "systemctl daemon-reload" {
		t.Errorf("ran %v", ran)
	}
	mu.Unlock()
}

func TestBackTo(t *testing.T) {
	for back, want := range map[string]string{
		"/blocklist": "/blocklist", "": "/apply", "//evil.example": "/apply", "https://evil.example/": "/apply",
		"/\\evil.example": "/apply", "/rules?x=1": "/apply",
	} {
		r := httptest.NewRequest("POST", "/apply", strings.NewReader(url.Values{"back": {back}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if got := backTo(r, "/apply"); got != want {
			t.Errorf("backTo(%q) = %q, want %q", back, got, want)
		}
	}
}

func TestApplyReturnsToPage(t *testing.T) {
	ts, cl, _ := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	resp, err := cl.PostForm(ts.URL+"/apply", url.Values{"csrf": {csrf}, "confirm": {"120"}, "back": {"/blocklist"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Request.URL.Path != "/blocklist" {
		t.Errorf("landed on %s", resp.Request.URL.Path)
	}
}
