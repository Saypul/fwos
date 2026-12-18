package web

import (
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestAppsPanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	if page := post("/apps/rules", url.Values{"name": {"kerja"}, "zones": {"dist"}, "apps": {"tiktok"}}); !strings.Contains(page, "must use the firewall") {
		t.Error("app rule for a zone without firewall DNS accepted")
	}
	c, _ := config.Load(a.CandidatePath())
	c.DNS = config.DNS{Zones: []string{"dist"}, Upstream: []string{"1.1.1.1"}}
	c.ApplyDefaults()
	if err := c.Save(a.CandidatePath()); err != nil {
		t.Fatal(err)
	}
	post("/apps/custom", url.Values{"id": {"judi-x"}, "name": {"Judi X"}, "domains": {"Judi-X.example, cdn.judi-x.example"}})
	all := url.Values{"name": {"kerja"}, "zones": {"dist"}, "apps": {"tiktok", "judi-x", "doh"}, "from": {"08:00"}, "to": {"17:00"}}
	for _, d := range config.Weekdays[:5] {
		all.Add("days", d)
	}
	post("/apps/rules", all)
	c, _ = config.Load(a.CandidatePath())
	if len(c.Apps.Rules) != 1 || len(c.Apps.Rules[0].Days) != 5 || c.Apps.Custom[0].Domains[0] != "judi-x.example" {
		t.Fatalf("apps: %+v", c.Apps)
	}
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	dns := string(mustRead(t, a.Root+"/etc/fwos/dnsmasq.conf"))
	if !strings.Contains(dns, "nftset=/judi-x.example/cdn.judi-x.example/4#inet#fwos#app_judi_x_v4") {
		t.Errorf("dnsmasq.conf:\n%s", dns)
	}
	page = body(t)(cl.Get(ts.URL + "/apps"))
	for _, want := range []string{"Sen Sel Rab Kam Jum · 08:00–17:00", "TikTok, Judi X, DNS terenkripsi", "paksa DNS", "Judi X", "(butuh IPS)"} {
		if !strings.Contains(page, want) {
			t.Errorf("apps page lacks %q", want)
		}
	}
	if page := post("/apps/custom/judi-x/delete", url.Values{}); !strings.Contains(page, "masih dipakai aturan kerja") {
		t.Error("custom app in use deleted")
	}
}
