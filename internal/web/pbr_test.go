package web

import (
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestPolicyRoutingPanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	c, _ := config.Load(a.CandidatePath())
	wanIface := c.Interfaces[0]
	gw1, gw2 := "10.255.0.1", "10.255.0.3" // the example's upstream /30
	for _, g := range []url.Values{
		{"name": {"isp1"}, "interface": {wanIface.Name}, "via": {gw1}, "monitor": {"1.1.1.1"}, "priority": {"1"}},
		{"name": {"isp2"}, "interface": {wanIface.Name}, "via": {gw2}, "monitor": {"8.8.8.8"}, "priority": {"2"}},
	} {
		g.Set("csrf", csrf)
		if page := body(t)(cl.PostForm(ts.URL+"/wan/gateways/save", g)); strings.Contains(page, "flash err") {
			i := strings.Index(page, "flash err")
			t.Fatalf("%s: %s", g.Get("name"), page[i:i+300])
		}
	}
	zone := c.Interfaces[len(c.Interfaces)-1].Zone
	if page := body(t)(cl.PostForm(ts.URL+"/wan/policies/save", url.Values{"csrf": {csrf}, "name": {"salah"}, "proto": {"any"}, "gateway": {"isp2"}})); !strings.Contains(page, "source zone or addresses") {
		t.Error("policy without a source accepted")
	}
	for _, p := range []url.Values{
		{"name": {"tamu"}, "from": {zone}, "proto": {"any"}, "gateway": {"isp2"}},
		{"name": {"voip"}, "src": {"10.0.0.0/8"}, "proto": {"udp"}, "ports": {"5060"}, "gateway": {"isp1"}, "strict": {"on"}},
	} {
		p.Set("csrf", csrf)
		if page := body(t)(cl.PostForm(ts.URL+"/wan/policies/save", p)); strings.Contains(page, "flash err") {
			i := strings.Index(page, "flash err")
			t.Logf("%s: %s", p.Get("name"), page[i:i+300])
		}
	}
	body(t)(cl.PostForm(ts.URL+"/wan/policies/voip/up", url.Values{"csrf": {csrf}}))
	c, _ = config.Load(a.CandidatePath())
	if len(c.WAN.Policies) != 2 || c.WAN.Policies[0].Name != "voip" || !c.WAN.Policies[0].Strict || c.WAN.Policies[1].From != zone {
		t.Fatalf("policies: %+v", c.WAN.Policies)
	}
	page = body(t)(cl.Get(ts.URL + "/wan"))
	for _, want := range []string{"Kebijakan routing", "tetap (putus)", "ikut gateway utama", `action="/wan/policies/tamu/delete"`} {
		if !strings.Contains(page, want) {
			t.Errorf("wan page lacks %q", want)
		}
	}
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	// Deleting a gateway a policy uses is refused.
	if page := body(t)(cl.PostForm(ts.URL+"/wan/gateways/isp2/delete", url.Values{"csrf": {csrf}})); !strings.Contains(page, "masih dipakai kebijakan routing tamu") {
		i := strings.Index(page, "flash")
		t.Errorf("gateway in use deleted: %.300s", page[max(i, 0):])
	}
}
