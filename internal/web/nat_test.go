package web

import (
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestNATAndWANPanel(t *testing.T) {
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

	page = post("/nat/forwards/save", url.Values{"in": {"core"}, "proto": {"tcp"}, "port": {"8080"}, "to": {"10.10.1.5"}, "to_port": {"80"}, "comment": {"web"}})
	if strings.Contains(page, "flash err") {
		t.Fatalf("forward: %s", page)
	}
	f := cand().NAT.Forwards
	if len(f) != 1 || f[0].To != "10.10.1.5" || f[0].ToPort != "80" || f[0].ID == "" {
		t.Fatalf("forwards = %+v", f)
	}
	if page := post("/nat/forwards/save", url.Values{"in": {"core"}, "proto": {"tcp"}, "port": {"8080"}, "to": {"10.10.1.6"}}); !strings.Contains(page, "already forwarded") {
		t.Error("duplicate external port accepted")
	}
	// Edit keeps the id.
	post("/nat/forwards/save", url.Values{"id": {f[0].ID}, "in": {"core"}, "proto": {"tcp_udp"}, "port": {"8080"}, "to": {"10.10.1.7"}})
	if g := cand().NAT.Forwards; len(g) != 1 || g[0].To != "10.10.1.7" || g[0].Proto != "tcp_udp" {
		t.Errorf("edit: %+v", g)
	}
	post("/nat/source/save", url.Values{"out": {"core"}, "src": {"10.10.0.0/16"}})
	n := cand().NAT.Source
	if len(n) != 1 || n[0].To != "" {
		t.Fatalf("source = %+v", n)
	}
	if page := post("/nat/source/save", url.Values{"out": {"core"}, "src": {"10.10.0.0/16"}, "to": {"2001:db8::1"}}); !strings.Contains(page, "different IP families") {
		t.Error("mixed-family SNAT accepted")
	}
	page = body(t)(cl.Get(ts.URL + "/nat"))
	for _, want := range []string{"10.10.1.7", "masquerade", `href="/nat" class="on"`} {
		if !strings.Contains(page, want) {
			t.Errorf("nat page lacks %q", want)
		}
	}
	post("/nat/source/"+n[0].ID+"/toggle", url.Values{})
	post("/nat/forwards/"+f[0].ID+"/delete", url.Values{})
	if c := cand(); !c.NAT.Source[0].Disabled || len(c.NAT.Forwards) != 0 {
		t.Errorf("toggle/delete: %+v", c.NAT)
	}

	// Multi-WAN: a single static default route is listed and can be
	// monitored on its own.
	page = body(t)(cl.Get(ts.URL + "/wan"))
	if !strings.Contains(page, "tidak dipantau") || !strings.Contains(page, `name="via" value="10.255.0.1"`) {
		t.Fatalf("default route not listed on /wan")
	}
	page = post("/wan/adopt", url.Values{"via": {"10.255.0.1"}})
	if c := cand(); len(c.WAN.Gateways) != 1 || c.WAN.Gateways[0].Name != "utama" || c.WAN.Gateways[0].Via != "10.255.0.1" || !strings.Contains(page, "dipantau sebagai gateway") {
		t.Fatalf("adopt: %+v", c.WAN.Gateways)
	}
	post("/wan/gateways/utama/delete", url.Values{})
	// The first gateway turns the static default route into a gateway.
	page = post("/wan/gateways/save", url.Values{"name": {"isp2"}, "interface": {"upstream"}, "via": {"10.255.0.3"}, "monitor": {"8.8.8.8"}, "backup": {"on"}})
	if strings.Contains(page, "flash err") {
		t.Fatalf("gateway: %s", page)
	}
	c := cand()
	if len(c.WAN.Gateways) != 2 || c.WAN.Gateways[0].Name != "utama" || c.WAN.Gateways[0].Via != "10.255.0.1" ||
		c.WAN.Gateways[0].Monitor != "1.1.1.1" || c.WAN.Gateways[1].Priority != 2 || !c.WAN.Gateways[1].Backup {
		t.Fatalf("gateways = %+v", c.WAN.Gateways)
	}
	for _, r := range c.Routes {
		if r.To == "0.0.0.0/0" {
			t.Error("static default route kept next to the gateways")
		}
	}
	if !strings.Contains(page, `dijadikan gateway`) {
		t.Error("conversion not reported")
	}
	if page := post("/wan/gateways/save", url.Values{"name": {"isp3"}, "interface": {"upstream"}, "via": {"10.255.0.1"}, "monitor": {"8.8.8.8"}}); !strings.Contains(page, "used by another gateway") {
		t.Error("shared monitor accepted")
	}
	post("/wan/settings", url.Values{"mode": {"balance"}, "sticky": {"host"}, "interval": {"10"}, "down_after": {"4"}})
	if w := cand().WAN; w.Mode != "balance" || w.Sticky != "host" || w.Interval != 10 || w.DownAfter != 4 {
		t.Errorf("settings = %+v", w)
	}
	page = body(t)(cl.Get(ts.URL + "/wan"))
	for _, want := range []string{"utama", "isp2", "belum dicek", `href="/wan" class="on"`, `<option value="host" selected>`, `<span class="tag">cadangan</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("wan page lacks %q", want)
		}
	}
	// Removing every gateway restores a plain default route.
	post("/wan/gateways/isp2/delete", url.Values{})
	post("/wan/gateways/utama/delete", url.Values{})
	c = cand()
	found := false
	for _, r := range c.Routes {
		found = found || (r.To == "0.0.0.0/0" && r.Via == "10.255.0.1")
	}
	if c.WAN.Active() || !found {
		t.Errorf("after deleting all gateways: wan %+v routes %+v", c.WAN, c.Routes)
	}
}
