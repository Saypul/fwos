package web

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"fwos/internal/backup"
	"fwos/internal/config"
)

func TestBackupPanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]

	// Encrypted full backup.
	resp, err := cl.PostForm(ts.URL+"/backup/download", url.Values{"csrf": {csrf}, "what": {"full"}, "password": {"backup-rahasia"}})
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !backup.Encrypted(enc) || !strings.Contains(resp.Header.Get("Content-Disposition"), ".bbk") {
		t.Fatalf("not an encrypted backup: %q", resp.Header.Get("Content-Disposition"))
	}
	m, files, err := backup.Contents(enc, "backup-rahasia")
	if err != nil || files["admin.pass"] == nil || files["running.yaml"] == nil {
		t.Fatalf("backup contents: %v %+v", err, m)
	}
	if page := body(t)(cl.PostForm(ts.URL+"/backup/download", url.Values{"csrf": {csrf}, "what": {"full"}, "password": {"pendek"}})); !strings.Contains(page, "minimal 8") {
		t.Error("short backup password accepted")
	}

	// Change the candidate, then restore the backup: the old config returns.
	c, _ := config.Load(a.CandidatePath())
	c.System.Hostname = "diubah"
	c.Save(a.CandidatePath())
	upload := func(name string, data []byte, fields map[string]string) string {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("csrf", csrf)
		for k, v := range fields {
			mw.WriteField(k, v)
		}
		fw, _ := mw.CreateFormFile("file", name)
		fw.Write(data)
		mw.Close()
		req, _ := http.NewRequest("POST", ts.URL+"/backup/restore", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		return body(t)(cl.Do(req))
	}
	if page := upload("b.bbk", enc, map[string]string{"password": "salah"}); !strings.Contains(page, "password salah") {
		t.Error("wrong password not reported")
	}
	if page := upload("b.bbk", enc, map[string]string{"password": "backup-rahasia"}); !strings.Contains(page, "dipulihkan") {
		t.Fatalf("restore: %s", page)
	}
	if c, _ := config.Load(a.CandidatePath()); c.System.Hostname == "diubah" {
		t.Error("config not restored")
	}
	// A plain config.yaml upload, valid and invalid.
	yamlBytes, _ := os.ReadFile(a.RunningPath())
	if page := upload("config.yaml", bytes.Replace(yamlBytes, []byte("hostname: bentara"), []byte("hostname: dariyaml"), 1), nil); !strings.Contains(page, "config.yaml dipulihkan") {
		t.Errorf("yaml restore: %s", page)
	}
	if page := upload("config.yaml", []byte("system: {hostname: 'x y'}\n"), nil); !strings.Contains(page, "config tidak valid") {
		t.Error("invalid yaml accepted")
	}

	// History: apply from the panel records a version that can be restored.
	body(t)(cl.PostForm(ts.URL+"/apply", url.Values{"csrf": {csrf}, "confirm": {"60"}}))
	body(t)(cl.PostForm(ts.URL+"/confirm", url.Values{"csrf": {csrf}}))
	vs := a.Versions()
	if len(vs) < 2 || vs[0].Status != "confirmed" || !strings.HasPrefix(vs[0].Note, "panel ") {
		t.Fatalf("versions %+v", vs)
	}
	page = body(t)(cl.Get(ts.URL + "/backup?diff=" + vs[1].ID))
	for _, want := range []string{"Riwayat konfigurasi", "dikonfirmasi", "dibanding konfigurasi berjalan", "dariyaml"} {
		if !strings.Contains(page, want) {
			t.Errorf("backup page lacks %q", want)
		}
	}
	if page := body(t)(cl.PostForm(ts.URL+"/backup/versions/"+vs[1].ID+"/restore", url.Values{"csrf": {csrf}})); !strings.Contains(page, "menjadi konfigurasi kandidat") {
		t.Errorf("version restore: %s", page)
	}
}
