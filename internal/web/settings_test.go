package web

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestSettingsForms(t *testing.T) {
	ts, cl, a := newTestServer(t)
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

	// Every settings page has its form instead of a pointer to the YAML.
	for _, p := range []string{"/network", "/blocklist", "/wireguard", "/ids"} {
		if page := body(t)(cl.Get(ts.URL + p)); !strings.Contains(page, `/settings"`) && !strings.Contains(page, `/network/management"`) {
			t.Errorf("%s has no settings form", p)
		}
	}

	allow := strings.Join(cand().Management.Allow, ", ")
	if page := post("/network/management", url.Values{"allow": {allow}, "web_port": {"9443"}}); strings.Contains(page, "flash err") {
		t.Fatalf("management: %s", page)
	}
	if c := cand(); c.Management.WebPort != 9443 || c.Management.SSH {
		t.Errorf("management = %+v", c.Management)
	}
	if page := post("/network/management", url.Values{"allow": {"bogus"}}); !strings.Contains(page, "flash err") {
		t.Error("invalid management.allow accepted")
	}
	// Applying from the page shows up as a banner with an apply form there.
	if page := body(t)(cl.Get(ts.URL + "/network")); !strings.Contains(page, `name="back" value="/network"`) {
		t.Error("no apply button on the page after a change")
	}

	post("/blocklist/settings", url.Values{"zones": {"core"}, "auto": {"on"}, "threshold": {"30"}, "ban_minutes": {"15"},
		"update_hours": {"12"}, "allow": {"198.51.100.7"}})
	b := cand().Blocklist
	if !slices.Equal(b.Zones, []string{"core"}) || !b.Auto.Enabled || b.Auto.Threshold != 30 || b.Auto.BanMinutes != 15 ||
		b.UpdateHours != 12 || b.Outbound || !slices.Equal(b.Allow, []string{"198.51.100.7"}) {
		t.Errorf("blocklist = %+v", b)
	}
	post("/blocklist/feeds/add", url.Values{"name": {"extra"}, "url": {"https://example.net/list.txt"}})
	post("/blocklist/feeds/extra/toggle", url.Values{})
	if f := cand().Blocklist.Feeds; !slices.ContainsFunc(f, func(f config.Feed) bool { return f.Name == "extra" && f.Disabled }) {
		t.Errorf("feeds = %+v", f)
	}
	post("/blocklist/feeds/extra/delete", url.Values{})
	if slices.ContainsFunc(cand().Blocklist.Feeds, func(f config.Feed) bool { return f.Name == "extra" }) {
		t.Error("feed not deleted")
	}

	// Enabled without tunnel addresses and with a port-less endpoint: a
	// free /24 and the listen port are filled in.
	page = post("/wireguard/settings", url.Values{"enabled": {"on"}, "listen_zones": {"core"}, "endpoint": {"203.0.113.10"}})
	if g := cand().WireGuard; !g.Enabled || g.Endpoint != "203.0.113.10:51820" || len(g.Addresses) != 1 || !strings.Contains(page, "diisi otomatis: "+g.Addresses[0]) {
		t.Errorf("wireguard defaults = %+v", g)
	}
	post("/wireguard/settings", url.Values{"enabled": {"on"}, "listen_zones": {"core"}, "addresses": {"10.99.0.1/24"},
		"endpoint": {"203.0.113.10:51820"}, "allow_management": {"on"}})
	if g := cand().WireGuard; !g.Enabled || g.Endpoint != "203.0.113.10:51820" || !slices.Equal(g.ListenZones, []string{"core"}) || g.ListenPort != 51820 {
		t.Errorf("wireguard = %+v", g)
	}

	post("/ids/settings", url.Values{"enabled": {"on"}, "mode": {"ips"}, "zones": {"core"},
		"drop": {"group:emerging-malware.rules\r\nre:ET EXPLOIT foo\r\n"}})
	if d := cand().IDS; !d.Enabled || d.Mode != "ips" || !slices.Equal(d.Drop, []string{"group:emerging-malware.rules", "re:ET EXPLOIT foo"}) {
		t.Errorf("ids = %+v", d)
	}
	if page := post("/ids/settings", url.Values{"enabled": {"on"}, "mode": {"bogus"}, "zones": {"core"}}); !strings.Contains(page, "flash err") {
		t.Error("invalid IDS mode accepted")
	}
}

func TestBlockDomainFromPanel(t *testing.T) {
	ts, cl, _ := newTestServerWith(t, func(s *Server) {
		s.bl.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host != "situs-judi.example" {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("10.255.0.1")}, nil
		}
	})
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	add := func(addr string) string {
		return body(t)(cl.PostForm(ts.URL+"/blocklist/manual/add", url.Values{"csrf": {csrf}, "addr": {addr}, "duration": {"0"}}))
	}
	page = add("https://Situs-Judi.example/")
	for _, want := range []string{"Domain situs-judi.example diblokir (198.51.100.20)", "dilindungi", "<b>situs-judi.example</b>"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if page = add("tidak-ada.example"); !strings.Contains(page, "tidak ditemukan") {
		t.Error("unknown domain should be reported")
	}
	page = body(t)(cl.PostForm(ts.URL+"/blocklist/manual/remove", url.Values{"csrf": {csrf}, "addr": {"situs-judi.example"}}))
	if strings.Contains(page, "<b>situs-judi.example</b>") || !strings.Contains(page, "dicabut") {
		t.Error("domain not removed")
	}
}
