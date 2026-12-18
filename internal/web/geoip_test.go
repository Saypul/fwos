package web

import (
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestGeoIPPanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	if page := post("/geoip/settings", url.Values{"zones": {"core"}, "mode": {"block"}, "countries": {"cn, ru,KP"}, "outbound": {"on"}, "update_hours": {"72"}}); strings.Contains(page, "flash err") {
		t.Fatalf("settings: %s", page)
	}
	c, _ := config.Load(a.CandidatePath())
	if g := c.GeoIP; strings.Join(g.Countries, ",") != "CN,RU,KP" || !g.Outbound || g.UpdateHours != 72 || g.Mode != "block" {
		t.Errorf("geoip = %+v", g)
	}
	if g := c.GeoIP; g.SourceName() != "ipverse" {
		t.Errorf("default source = %s", g.Source)
	}
	// Source: a preset, a custom URL, and a custom URL without %s.
	post("/geoip/settings", url.Values{"zones": {"core"}, "mode": {"block"}, "countries": {"KP"}, "source": {"ipdeny"}})
	if c, _ := config.Load(a.CandidatePath()); c.GeoIP.SourceName() != "ipdeny" {
		t.Errorf("ipdeny not selected: %s", c.GeoIP.Source)
	}
	post("/geoip/settings", url.Values{"zones": {"core"}, "mode": {"block"}, "countries": {"KP"}, "source": {"custom"},
		"source_v4": {"https://geo.example/%s.v4"}, "source_v6": {"https://geo.example/%s.v6"}})
	if c, _ := config.Load(a.CandidatePath()); c.GeoIP.Source != "https://geo.example/%s.v4" || c.GeoIP.SourceName() != "custom" {
		t.Errorf("custom source: %s", c.GeoIP.Source)
	}
	if page := post("/geoip/settings", url.Values{"zones": {"core"}, "mode": {"block"}, "countries": {"KP"}, "source": {"custom"}, "source_v4": {"https://geo.example/all"}, "source_v6": {"https://geo.example/%s"}}); !strings.Contains(page, "one %s for the country code") {
		t.Error("custom source without a country placeholder accepted")
	}
	if page := body(t)(cl.Get(ts.URL + "/geoip")); !strings.Contains(page, `<option value="custom" selected>`) {
		t.Error("custom source not shown as selected")
	}
	if page := post("/geoip/settings", url.Values{"zones": {"core"}, "mode": {"allow"}, "countries": {"XX"}, "outbound": {"on"}}); !strings.Contains(page, "not an ISO 3166") || !strings.Contains(page, "only works in block mode") {
		t.Error("invalid geoip settings accepted")
	}
	page = body(t)(cl.Get(ts.URL + "/geoip?ip=45.0.0.3"))
	for _, want := range []string{"Geo-IP", "Tiongkok", `href="/geoip" class="on"`, "tidak termasuk negara yang dipilih"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}
