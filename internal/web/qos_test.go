package web

import (
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestQoSPanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	if page := post("/qos/links", url.Values{"interface": {"upstream"}, "upload": {"45"}, "download": {"90"}}); strings.Contains(page, "flash err") {
		t.Fatalf("link: %s", page)
	}
	post("/qos/classes", url.Values{"name": {"voip"}, "priority": {"voice"}, "proto": {"udp"}, "ports": {"5060, 10000-20000"}})
	post("/qos/classes", url.Values{"name": {"backup"}, "priority": {"bulk"}, "proto": {"any"}, "dst": {"10.10.0.50"}})
	post("/qos/limits", url.Values{"name": {"tamu"}, "addresses": {"10.20.0.0/24"}, "download": {"5,5"}, "upload": {"2"}, "per_host": {"on"}})
	if page := post("/qos/classes", url.Values{"name": {"x"}, "priority": {"turbo"}, "proto": {"tcp"}, "ports": {"80"}}); !strings.Contains(page, "priority must be") {
		t.Error("bad priority accepted")
	}
	c, _ := config.Load(a.CandidatePath())
	q := c.QoS
	if len(q.Links) != 1 || q.Links[0].DownloadMbit != 90 || len(q.Classes) != 2 || q.Classes[1].Proto != "" ||
		len(q.Limits) != 1 || q.Limits[0].DownloadMbit != 5.5 || !q.Limits[0].PerHost {
		t.Fatalf("qos = %+v", q)
	}
	// Edit keeps the position; toggle and delete.
	post("/qos/classes", url.Values{"orig": {"voip"}, "name": {"voip"}, "priority": {"video"}, "proto": {"udp"}, "ports": {"5060"}})
	post("/qos/limits", url.Values{"name": {"tamu"}, "op": {"toggle"}})
	post("/qos/classes", url.Values{"orig": {"backup"}, "op": {"delete"}})
	c, _ = config.Load(a.CandidatePath())
	if c.QoS.Classes[0].Priority != "video" || len(c.QoS.Classes) != 1 || !c.QoS.Limits[0].Disabled {
		t.Errorf("after edit: %+v", c.QoS)
	}
	page = body(t)(cl.Get(ts.URL + "/qos?class=voip"))
	for _, want := range []string{"Link yang di-shape", "45 Mbit", "voip", "tamu", `href="/qos" class="on"`, `value="voip"`} {
		if !strings.Contains(page, want) {
			t.Errorf("qos page lacks %q", want)
		}
	}
}
