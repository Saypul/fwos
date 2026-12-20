package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestDDoSPanel(t *testing.T) {
	ts, cl, a := newTestServerWith(t, func(s *Server) {
		nft := s.bl.Nft
		s.bl.Nft = func(stdin []byte, args ...string) ([]byte, error) {
			if slices.Contains(args, "ddos_off_v4") {
				return []byte(`{"nftables":[{"set":{"name":"ddos_off_v4","elem":[{"elem":{"val":"203.0.113.50","expires":300,"counter":{"packets":12,"bytes":720}}},{"elem":{"val":"203.0.113.51","expires":500,"counter":{"packets":9000,"bytes":540000}}}]}}]}`), nil
			}
			return nft(stdin, args...)
		}
	})
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	cand := func() config.DDoS {
		t.Helper()
		c, err := config.Load(a.CandidatePath())
		if err != nil {
			t.Fatal(err)
		}
		return c.DDoS
	}

	page = body(t)(cl.Get(ts.URL + "/ddos"))
	for _, want := range []string{"Aktif di zona core", `<summary class="group">Firewall`, `href="/ddos" class="on"`, "Paket ditahan hari ini", "sejak ruleset dimuat"} {
		if !strings.Contains(page, want) {
			t.Errorf("ddos page lacks %q", want)
		}
	}
	// Heaviest offender first.
	if i, j := strings.Index(page, "203.0.113.51"), strings.Index(page, "203.0.113.50"); i < 0 || j < 0 || i > j {
		t.Error("offenders missing or not sorted by packets")
	}

	post("/ddos/settings", url.Values{"zones": {"core"}, "syn_rate": {"50"}, "conn_limit": {"300"}, "udp_rate": {"800"},
		"icmp_rate": {"10"}, "ban_after": {"900"}, "conntrack_max": {"131072"}, "bad_tcp": {"on"}, "bogons": {"on"}, "ban": {"on"},
		"allow": {"198.51.100.0/24"}})
	d := cand()
	if !slices.Equal(d.Zones, []string{"core"}) || d.SynRate != 50 || d.ConnLimit != 300 || d.UDPRate != 800 || d.ICMPRate != 10 ||
		d.BanAfter != 900 || d.ConntrackMax != 131072 || !d.BadTCP || !d.Bogons || d.AntiSpoof || !d.Ban ||
		!slices.Equal(d.Allow, []string{"198.51.100.0/24"}) {
		t.Errorf("ddos = %+v", d)
	}
	if page := post("/ddos/settings", url.Values{"zones": {"core"}, "conntrack_max": {"5"}}); !strings.Contains(page, "flash err") {
		t.Error("invalid conntrack_max accepted")
	}

	post("/ddos/services/add", url.Values{"proto": {"tcp"}, "port": {"22"}, "rate": {"3"}, "comment": {"ssh"}})
	page = post("/ddos/services/add", url.Values{"proto": {"tcp"}, "port": {"443"}, "rate": {"200"}, "total": {"5000"}})
	if !strings.Contains(page, "/ddos/services/tcp-443/delete") {
		t.Error("service not listed")
	}
	if page := post("/ddos/services/add", url.Values{"proto": {"tcp"}, "port": {"22"}, "rate": {"9"}}); !strings.Contains(page, "defined twice") {
		t.Error("duplicate service accepted")
	}
	post("/ddos/services/tcp-22/delete", url.Values{})
	if s := cand().Services; len(s) != 1 || s[0].Port != "443" || s[0].Total != 5000 {
		t.Errorf("services = %+v", s)
	}

	post("/blocklist/settings", url.Values{"zones": {"core"}, "block_page": {"on"}})
	c, _ := config.Load(a.CandidatePath())
	if !c.Blocklist.BlockPage {
		t.Error("block page setting not saved")
	}

	if page := body(t)(cl.Get(ts.URL + "/")); !strings.Contains(page, "Anti-DDoS") || !strings.Contains(page, "Tabel koneksi") {
		t.Error("dashboard lacks the Anti-DDoS tiles")
	}
}

func TestBlockedPage(t *testing.T) {
	var srv *Server
	newTestServerWith(t, func(s *Server) {
		s.bl.Resolve = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, nil
		}
		srv = s
	})
	if _, err := srv.bl.AddDomain(context.Background(), "situs-judi.example", "kebijakan kantor", 0, nil); err != nil {
		t.Fatal(err)
	}
	h := srv.BlockPageHandler()
	get := func(host, path string) (int, string) {
		req := httptest.NewRequest("GET", "http://"+host+path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		b, _ := io.ReadAll(rec.Body)
		return rec.Code, string(b)
	}
	code, page := get("www.situs-judi.example", "/promo?x=<script>")
	if code != http.StatusForbidden {
		t.Errorf("status %d", code)
	}
	for _, want := range []string{"Situs ini diblokir", "www.situs-judi.example", "Domain situs-judi.example diblokir", "kebijakan kantor",
		blockPrefix + "style.css"} {
		if !strings.Contains(page, want) {
			t.Errorf("block page lacks %q", want)
		}
	}
	if strings.Contains(page, "<script>") {
		t.Error("request path not escaped")
	}
	if _, page := get("198.51.100.20", "/"); !strings.Contains(page, "Alamat IP ini ada di daftar blokir") {
		t.Error("IP host reason wrong")
	}
	if code, _ := get("x.example", blockPrefix+"style.css"); code != http.StatusOK {
		t.Errorf("block page css: %d", code)
	}
}

func newRecorder(h http.Handler, host string) string {
	req := httptest.NewRequest("GET", "http://"+host+"/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	b, _ := io.ReadAll(rec.Body)
	return string(b)
}

// Today's numbers add what the live counters gained since the last sample to
// the stored samples, also when an apply reset the counters in between.
func TestStatsToday(t *testing.T) {
	d := loadDailyStats(t.TempDir() + "/stats.json")
	d.day("2026-12-20").Counters["ddos-syn"] = 40
	d.last["c:ddos-syn"] = 10
	for _, c := range []struct {
		live uint64
		want uint64
	}{{15, 45}, {3, 43}, {10, 40}} {
		got := d.today("2026-12-20", map[string]counter{"ddos-syn": {Packets: c.live}})
		if got["ddos-syn"] != c.want {
			t.Errorf("live %d: today = %d, want %d", c.live, got["ddos-syn"], c.want)
		}
	}
	// Not sampled yet (fresh start): only what is stored.
	if got := d.today("2026-12-20", map[string]counter{"ddos-udp": {Packets: 7}}); got["ddos-udp"] != 0 {
		t.Errorf("unsampled counter counted: %d", got["ddos-udp"])
	}
	if got := d.today("2026-12-21", nil); got["ddos-syn"] != 0 {
		t.Errorf("other day: %+v", got)
	}
}
