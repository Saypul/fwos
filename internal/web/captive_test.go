package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestCaptivePortalFlow(t *testing.T) {
	var srv *Server
	ts, cl, a := newTestServerWith(t, func(s *Server) { srv = s })
	var txs []string
	srv.captive.Nft = func(s string) error { txs = append(txs, s); return nil }
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	if page := post("/captive/settings", url.Values{"zones": {"dist"}, "mode": {"password"}, "minutes": {"60"}, "title": {"Wi-Fi Tamu"}}); !strings.Contains(page, "isi password tamu") {
		t.Error("password mode without a password accepted")
	}
	post("/captive/settings", url.Values{"zones": {"dist"}, "mode": {"voucher"}, "minutes": {"60"}, "title": {"Wi-Fi Kantor"}, "message": {"Patuhi aturan."}})
	post("/captive/vouchers", url.Values{"count": {"2"}, "minutes": {"30"}})
	c, _ := config.Load(a.CandidatePath())
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	vs := srv.captive.Vouchers()
	if len(vs) != 2 {
		t.Fatalf("vouchers %+v", vs)
	}

	portal := httptest.NewServer(srv.CaptiveHandler())
	defer portal.Close()
	resp, _ := http.Get(portal.URL + "/generate_204")
	if resp.StatusCode != http.StatusNetworkAuthenticationRequired {
		t.Errorf("portal status %d", resp.StatusCode)
	}
	if p := body(t)(http.Get(portal.URL + "/")); !strings.Contains(p, "Wi-Fi Kantor") || !strings.Contains(p, "Kode voucher") || !strings.Contains(p, "Patuhi aturan.") {
		t.Errorf("portal page:\n%s", p)
	}
	if p := body(t)(http.PostForm(portal.URL+"/.bentara-portal/login", url.Values{"code": {"AAAA-BBBB"}})); !strings.Contains(p, "tidak dikenal") {
		t.Error("bad voucher accepted")
	}
	p := body(t)(http.PostForm(portal.URL+"/.bentara-portal/login", url.Values{"code": {vs[0].Code}}))
	if !strings.Contains(p, "sudah tersambung") || len(txs) == 0 || !strings.Contains(txs[len(txs)-1], "captive_ok_v4 { 127.0.0.1 timeout 1800s }") {
		t.Fatalf("voucher login:\n%s\n%v", p, txs)
	}
	page = body(t)(cl.Get(ts.URL + "/captive"))
	for _, want := range []string{"127.0.0.1", "voucher:" + vs[0].Code, "belum dipakai", `href="/captive" class="on"`} {
		if !strings.Contains(page, want) {
			t.Errorf("admin page lacks %q", want)
		}
	}
	post("/captive/kick", url.Values{"ip": {"127.0.0.1"}})
	if len(srv.captive.Sessions()) != 0 {
		t.Error("kick did not end the session")
	}
}
