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
