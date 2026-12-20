package dnsfilter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
)

func TestParse(t *testing.T) {
	in := `# StevenBlack style
127.0.0.1 localhost
0.0.0.0 ads.example.com
0.0.0.0 Tracker.Example.NET.  # trailing comment
::1 ip6-localhost
plain.example.org
! adblock comment
||adblock.example^
||withpath.example/ads^
||thirdparty.example^$third-party
@@||exception.example^
10.0.0.1
not_a_domain!
ads.example.com
`
	got := Parse([]byte(in))
	want := []string{"ads.example.com", "tracker.example.net", "plain.example.org", "adblock.example"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

func testConfig(lists ...config.DNSList) *config.Config {
	return &config.Config{
		Interfaces: []config.Interface{{Name: "lan", Dev: "ens19", Zone: "lan", Addresses: []string{"10.10.1.1/24"}}},
		DNS: config.DNS{Zones: []string{"lan"}, Filter: config.DNSFilter{Enabled: true, BlockPage: true, UpdateHours: 24,
			Lists: lists, Block: []string{"judi.example"}, Allow: []string{"ok.ads.example.com", "plain.example.org"}}},
	}
}

func TestSync(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "down", 503)
			return
		}
		w.Write([]byte("0.0.0.0 ads.example.com\nplain.example.org\n"))
	}))
	defer srv.Close()
	reloads := 0
	m := New(t.TempDir(), func() error { reloads++; return nil })
	m.Client = srv.Client()
	c := testConfig(config.DNSList{Name: "ads", URL: srv.URL + "/hosts"})
	if err := m.Sync(context.Background(), c, false); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(m.FilterPath())
	for _, want := range []string{"address=/ads.example.com/10.10.1.1\naddress=/ads.example.com/::\nlocal=/ads.example.com/", "address=/judi.example/10.10.1.1",
		"server=/ok.ads.example.com/#"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("filter lacks %q:\n%s", want, conf)
		}
	}
	if strings.Contains(string(conf), "address=/plain.example.org/") || strings.Contains(string(conf), "local=/plain.example.org/") {
		t.Error("allowed domain still blocked")
	}
	if src, ok := m.Match("WWW.Ads.Example.com."); !ok || src != "ads" {
		t.Errorf("match subdomain: %q %v", src, ok)
	}
	if d, src, ok := m.Lookup("Promo.WWW.ads.example.com"); !ok || d != "ads.example.com" || src != "ads" {
		t.Errorf("lookup = %q %q %v", d, src, ok)
	}
	if src, _ := m.Match("judi.example"); src != "manual" {
		t.Errorf("manual source = %q", src)
	}
	if _, ok := m.Match("example.com"); ok {
		t.Error("parent of a blocked domain matched")
	}
	if st := m.Status(); st.Total != 2 || st.Lists["ads"].Count != 2 || st.Mode != "blockpage" || reloads != 1 {
		t.Errorf("status %+v reloads %d", st, reloads)
	}

	// Not due: no download, no reload. A failed forced download keeps the copy.
	fail = true
	if err := m.Sync(context.Background(), c, false); err != nil || reloads != 1 {
		t.Errorf("idle sync: %v, reloads %d", err, reloads)
	}
	if err := m.Sync(context.Background(), c, true); err == nil {
		t.Error("failed download not reported")
	}
	if st := m.Status(); st.Lists["ads"].Error == "" || st.Lists["ads"].Count != 2 || st.Total != 2 {
		t.Errorf("after failure: %+v", st)
	}

	// NXDOMAIN mode, and the list removed from the config is forgotten.
	c.DNS.Filter.BlockPage = false
	c.DNS.Filter.Lists = nil
	m.Now = func() time.Time { return time.Now().Add(time.Hour) }
	m.Sync(context.Background(), c, false)
	conf, _ = os.ReadFile(m.FilterPath())
	if !strings.Contains(string(conf), "local=/judi.example/") || strings.Contains(string(conf), "local=/ads.example.com/") {
		t.Errorf("nxdomain filter:\n%s", conf)
	}
	if _, ok := m.Status().Lists["ads"]; ok {
		t.Error("removed list still in state")
	}
}
