package web

import (
	"io"
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestOpenVPNPanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	if page := post("/openvpn/settings", url.Values{"enabled": {"on"}, "proto": {"tcp"}, "port": {"443"}, "network": {"10.98.0.0/24"},
		"endpoint": {"vpn.example.com"}, "listen_zones": {"core"}, "routes": {"10.10.0.0/16"}}); strings.Contains(page, "flash err") {
		t.Fatalf("settings: %s", page)
	}
	post("/openvpn/clients", url.Values{"op": {"add"}, "name": {"budi"}})
	post("/openvpn/clients", url.Values{"op": {"add"}, "name": {"sari"}})
	c, _ := config.Load(a.CandidatePath())
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	resp, err := cl.PostForm(ts.URL+"/openvpn/clients/budi/download", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	ovpn := string(b)
	for _, want := range []string{"proto tcp-client", "remote vpn.example.com 443", "<ca>", "BEGIN CERTIFICATE", "<tls-crypt>", "EC PRIVATE KEY"} {
		if !strings.Contains(ovpn, want) {
			t.Errorf(".ovpn lacks %q", want)
		}
	}
	// Disabling revokes: the profile is no longer offered.
	post("/openvpn/clients", url.Values{"op": {"toggle"}, "name": {"budi"}})
	c, _ = config.Load(a.CandidatePath())
	a.Apply(c, 0)
	if page := post("/openvpn/clients/budi/download", url.Values{}); !strings.Contains(page, "belum aktif") {
		t.Error("revoked client's profile still offered")
	}
	page = body(t)(cl.Get(ts.URL + "/openvpn"))
	for _, want := range []string{"dicabut", "sari", "tcp/443", `href="/openvpn" class="on"`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if !strings.Contains(string(mustRead(t, a.StateDir()+"/openvpn/server.conf")), "proto tcp-server") {
		t.Error("server.conf not installed")
	}
}
