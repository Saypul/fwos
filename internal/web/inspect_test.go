package web

import (
	"io"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestInspectPanel(t *testing.T) {
	var srv *Server
	ts, cl, a := newTestServerWith(t, func(s *Server) { srv = s })
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	if page := body(t)(cl.PostForm(ts.URL+"/inspect/settings", url.Values{"csrf": {csrf}, "zones": {"core"}})); !strings.Contains(page, "internet-facing") {
		t.Error("inspecting the internet side accepted")
	}
	body(t)(cl.PostForm(ts.URL+"/inspect/settings", url.Values{"csrf": {csrf}, "zones": {"dist"}, "bypass": {"klikbca.com"},
		"block_urls": {"youtube.com/shorts\nsitus-judi.example"}, "block_quic": {"on"}, "log_urls": {"on"}}))
	c, _ := config.Load(a.CandidatePath())
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	pol := srv.inspectPolicy()
	if !pol.Bypass("www.klikbca.com") || pol.Bypass("klikbca.com.evil.example") {
		t.Error("bypass matching")
	}
	if r, ok := pol.Block("m.youtube.com", "/shorts/abc", netip.MustParseAddr("1.2.3.4")); !ok || !strings.Contains(r, "youtube.com/shorts") {
		t.Errorf("url rule: %q %v", r, ok)
	}
	if _, ok := pol.Block("youtube.com", "/watch", netip.MustParseAddr("1.2.3.4")); ok {
		t.Error("unrelated path blocked")
	}
	rec := httptest.NewRecorder()
	pol.BlockPage(rec, "situs-judi.example", "/promo", "uji")
	b, _ := io.ReadAll(rec.Body)
	if rec.Code != 403 || !strings.Contains(string(b), "https://situs-judi.example/promo") {
		t.Errorf("https block page: %d %s", rec.Code, b)
	}
	resp, _ := cl.PostForm(ts.URL+"/inspect/ca", url.Values{"csrf": {csrf}})
	ca, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(ca), "BEGIN CERTIFICATE") {
		t.Error("CA download")
	}
	page = body(t)(cl.Get(ts.URL + "/inspect"))
	for _, want := range []string{"UU PDP", "klikbca.com", "youtube.com/shorts", `href="/inspect" class="on"`, "diblokir"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}
