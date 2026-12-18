package web

import (
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestIPsecPanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	tun := url.Values{"name": {"cabang"}, "remote": {"203.0.113.5"}, "local_subnets": {"10.10.0.0/16"}, "remote_subnets": {"192.168.50.0/24"}, "zone": {"ipsec"}, "version": {"2"}}
	if page := post("/ipsec/save", tun); !strings.Contains(page, "isi pre-shared key") {
		t.Error("tunnel without PSK accepted")
	}
	tun.Set("psk", "kunci-rahasia-cabang-1")
	if page := post("/ipsec/save", tun); strings.Contains(page, "flash err") {
		t.Fatalf("save: %s", page)
	}
	c, _ := config.Load(a.CandidatePath())
	if len(c.IPsec.Tunnels) != 1 || c.IPsec.Tunnels[0].Proposals == "" || a.IPsecPSK()["cabang"] != "kunci-rahasia-cabang-1" {
		t.Fatalf("tunnel %+v", c.IPsec)
	}
	if strings.Contains(string(mustRead(t, a.CandidatePath())), "kunci-rahasia") {
		t.Error("PSK in config.yaml")
	}
	// The ipsec zone is usable in rules.
	if page := post("/rules/save", url.Values{"chain": {"forward"}, "from": {"ipsec"}, "to": {"dist"}, "proto": {"any"}, "action": {"accept"}}); strings.Contains(page, "flash err") {
		t.Errorf("rule with zone ipsec: %s", page)
	}
	page = body(t)(cl.Get(ts.URL + "/ipsec"))
	for _, want := range []string{"cabang", "ipsec0", "203.0.113.5", `href="/ipsec" class="on"`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	post("/ipsec/cabang/delete", url.Values{})
	if _, ok := a.IPsecPSK()["cabang"]; ok {
		t.Error("PSK kept after deleting the tunnel")
	}
}
