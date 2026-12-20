package web

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fwos/internal/config"
	"fwos/internal/inspect"
	"fwos/internal/render"
)

func TestServicesPanel(t *testing.T) {
	var srv *Server
	ts, cl, a := newTestServerWith(t, func(s *Server) {
		srv = s
		s.unitLog = func(unit, since string) []string {
			return []string{
				"2026-12-18T10:00:00+0700 bentara dnsmasq[1]: query[A] www.judi.example from 10.255.1.50",
				"2026-12-18T10:00:01+0700 bentara dnsmasq[1]: config www.judi.example is 10.255.1.1",
				"2026-12-18T10:00:02+0700 bentara dnsmasq[1]: query[AAAA] github.com from 10.255.1.51",
				"2026-12-18T10:00:03+0700 bentara dnsmasq[1]: query[A] github.com from 10.255.1.50",
			}
		}
	})
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	cand := func() *config.Config {
		t.Helper()
		c, err := config.Load(a.CandidatePath())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// DHCP on the downstream interface (10.255.1.1/30 is too small; widen it).
	c := cand()
	c.Interfaces[1].Addresses = []string{"10.255.1.1/24"}
	c.Save(a.CandidatePath())
	if page := post("/dhcp/servers/save", url.Values{"interface": {"downstream"}, "start": {"10.255.1.100"}, "end": {"10.255.1.150"}, "lease_hours": {"6"}, "domain": {"Kantor.LAN"}}); strings.Contains(page, "flash err") {
		t.Fatalf("dhcp: %s", page)
	}
	post("/dhcp/static", url.Values{"mac": {"AA:BB:CC:DD:EE:01"}, "ip": {"10.255.1.10"}, "name": {"printer"}})
	if s := cand().DHCP.Servers; len(s) != 1 || s[0].Domain != "kantor.lan" || len(s[0].Static) != 1 || s[0].Static[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("dhcp servers = %+v", s)
	}
	if page := post("/dhcp/static", url.Values{"mac": {"aa:bb:cc:dd:ee:02"}, "ip": {"192.168.77.5"}}); !strings.Contains(page, "tidak berada di subnet") {
		t.Error("reservation outside every subnet accepted")
	}
	os.MkdirAll(filepath.Dir(filepath.Join(a.Root, render.DHCPLeases)), 0o755)
	os.WriteFile(filepath.Join(a.Root, render.DHCPLeases), []byte("1893456000 aa:bb:cc:dd:ee:09 10.255.1.120 laptop-budi 01:aa\n1893456000 aa:bb:cc:dd:ee:01 10.255.1.10 printer *\n"), 0o644)
	page = body(t)(cl.Get(ts.URL + "/dhcp"))
	for _, want := range []string{"laptop-budi", "Jadikan reservasi", "reservasi", "10.255.1.100 – 10.255.1.150", `<summary class="group">Layanan`} {
		if !strings.Contains(page, want) {
			t.Errorf("dhcp page lacks %q", want)
		}
	}
	post("/dhcp/relay", url.Values{"interface": {"upstream"}, "server": {"10.255.0.1"}})
	if r := cand().DHCP.Relays; len(r) != 1 {
		t.Errorf("relays = %+v", r)
	}
	post("/dhcp/relay", url.Values{"interface": {"upstream"}, "delete": {"1"}})
	post("/dhcp/static/delete", url.Values{"mac": {"aa:bb:cc:dd:ee:01"}})
	if c := cand(); len(c.DHCP.Relays) != 0 || len(c.DHCP.Servers[0].Static) != 0 {
		t.Errorf("delete relay/static: %+v", c.DHCP)
	}

	// DNS resolver, filter, records.
	if page := post("/dns/settings", url.Values{"zones": {"dist"}, "cache_size": {"2000"}, "filter": {"on"}, "block_page": {"on"}, "force": {"on"}, "query_log": {"on"}, "update_hours": {"12"}}); strings.Contains(page, "flash err") {
		t.Fatalf("dns settings: %s", page)
	}
	post("/dns/domains/block", url.Values{"names": {"https://Judi.Example/promo, tiktok.com"}})
	post("/dns/domains/allow", url.Values{"names": {"ok.tiktok.com"}})
	post("/dns/records", url.Values{"name": {"nas.kantor.lan"}, "ip": {"10.255.1.20"}})
	post("/dns/lists", url.Values{"op": {"add"}, "name": {"iklan"}, "url": {"https://example.com/hosts"}})
	d := cand().DNS
	if d.CacheSize != 2000 || !d.Force || !d.Filter.Enabled || !d.Filter.BlockPage || d.Filter.UpdateHours != 12 ||
		strings.Join(d.Filter.Block, ",") != "judi.example,tiktok.com" || len(d.Filter.Allow) != 1 || len(d.Records) != 1 || len(d.Filter.Lists) != 1 {
		t.Fatalf("dns = %+v", d)
	}
	if page := post("/dns/domains/block", url.Values{"names": {"bad domain!"}}); !strings.Contains(page, "flash err") {
		t.Error("invalid domain accepted")
	}
	// Statistics come from the query log of the running config: apply first.
	c = cand()
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	srv.dnsf.Sync(t.Context(), c, false)
	page = body(t)(cl.Get(ts.URL + "/dns"))
	for _, want := range []string{"Resolver aktif di dist", "www.judi.example", "diblokir", "github.com", "iklan", "nas.kantor.lan"} {
		if !strings.Contains(page, want) {
			t.Errorf("dns page lacks %q", want)
		}
	}
	// Cek domain: blocked through a parent, blocked although allowed (its
	// parent wins), free, and a bad name.
	for q, wants := range map[string][]string{
		"https://WWW.Judi.Example/promo": {"pill bad", "<code>www.judi.example</code>", "<b>Blokir domain</b> (manual)", "lewat domain induk <code>judi.example</code>"},
		"ok.tiktok.com":                  {"pill bad", "lewat domain induk <code>tiktok.com</code>", "Selalu izinkan</i>, tetapi"},
		"github.com":                     {"pill ok", "tidak ada di daftar filter", `name="names" value="github.com"`},
		"bad domain!":                    {"flash err"},
	} {
		page := body(t)(cl.Get(ts.URL + "/dns?check=" + url.QueryEscape(q)))
		for _, want := range wants {
			if !strings.Contains(page, want) {
				t.Errorf("check %q lacks %q", q, want)
			}
		}
	}
	if st := srv.parseDNSLog(srv.unitLog("", "")); st.Queries != 3 || st.Blocked != 1 || st.TopClients[0].Key != "10.255.1.50" {
		t.Errorf("stats = %+v", st)
	}

	// The block page names the DNS filter.
	h := srv.BlockPageHandler()
	rec := newRecorder(h, "www.judi.example")
	if !strings.Contains(rec, "filter DNS") {
		t.Errorf("block page reason:\n%s", rec)
	}
	// Over HTTPS: a certificate for the asked name from the firewall CA,
	// trusted by a client that has that CA, and the same page.
	ca, err := inspect.LoadCA(srv.inspectCADir(), "bentara")
	if err != nil {
		t.Fatal(err)
	}
	tlsSrv := httptest.NewUnstartedServer(h)
	tlsSrv.TLS = srv.blockPageTLS()
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.PEM)
	tc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "www.judi.example"}}}
	req, _ := http.NewRequest("GET", tlsSrv.URL+"/promo", nil)
	req.Host = "www.judi.example"
	resp, err := tc.Do(req)
	if err != nil {
		t.Fatalf("https block page: %v", err)
	}
	page = body(t)(resp, nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "filter DNS") {
		t.Errorf("https block page %d:\n%s", resp.StatusCode, page)
	}

	post("/ntp/settings", url.Values{"zones": {"dist"}, "servers": {"id.pool.ntp.org"}})
	if n := cand().NTP; len(n.Zones) != 1 || n.Servers[0] != "id.pool.ntp.org" {
		t.Errorf("ntp = %+v", n)
	}
	if page := body(t)(cl.Get(ts.URL + "/ntp")); !strings.Contains(page, "Sumber waktu") {
		t.Error("ntp page broken")
	}
}
