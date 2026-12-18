package web

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"fwos/internal/config"
)

// Every list in the panel can be edited, not only added to and deleted
// from: the edit link fills the form with the item, saving replaces it.
func TestEditExistingItems(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		page := body(t)(cl.PostForm(ts.URL+path, v))
		if strings.Contains(page, "flash err") {
			t.Fatalf("%s %v: %s", path, v, page[strings.Index(page, "flash err"):][:300])
		}
		return page
	}
	get := func(path string, want ...string) {
		t.Helper()
		page := body(t)(cl.Get(ts.URL + path))
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
	}
	cand := func() *config.Config {
		c, err := config.Load(a.CandidatePath())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// DHCP reservation and relay.
	post("/network/interfaces/save", url.Values{"name": {"lan"}, "dev": {"ens20"}, "zone": {"lan"}, "addresses": {"10.30.0.1/24"}})
	post("/network/interfaces/save", url.Values{"name": {"tamu"}, "dev": {"ens21"}, "zone": {"tamu"}, "addresses": {"10.31.0.1/24"}})
	post("/dhcp/servers/save", url.Values{"interface": {"lan"}, "start": {"10.30.0.100"}, "end": {"10.30.0.150"}, "lease_hours": {"12"}})
	post("/dhcp/static", url.Values{"mac": {"aa:bb:cc:00:00:01"}, "ip": {"10.30.0.10"}, "name": {"printer"}})
	get("/dhcp?static=aa:bb:cc:00:00:01", `name="orig" value="aa:bb:cc:00:00:01"`, `value="printer"`, "Simpan reservasi")
	post("/dhcp/static", url.Values{"orig": {"aa:bb:cc:00:00:01"}, "mac": {"aa:bb:cc:00:00:02"}, "ip": {"10.30.0.11"}, "name": {"printer-2"}})
	if st := cand().DHCP.Servers[0].Static; len(st) != 1 || st[0].MAC != "aa:bb:cc:00:00:02" || st[0].IP != "10.30.0.11" {
		t.Errorf("reservation = %+v", st)
	}
	post("/dhcp/relay", url.Values{"interface": {"tamu"}, "server": {"10.20.0.5"}})
	get("/dhcp?relay=tamu", `name="orig" value="tamu"`, `value="10.20.0.5"`)
	post("/dhcp/relay", url.Values{"orig": {"tamu"}, "interface": {"tamu"}, "server": {"10.20.0.6"}})
	if rl := cand().DHCP.Relays; len(rl) != 1 || rl[0].Server != "10.20.0.6" {
		t.Errorf("relay = %+v", rl)
	}

	// DNS record and filter list.
	post("/dns/records", url.Values{"name": {"nas.kantor.lan"}, "ip": {"10.30.0.20"}})
	post("/dns/records", url.Values{"name": {"cctv.kantor.lan"}, "ip": {"10.30.0.21"}})
	get("/dns?record=nas.kantor.lan&ip=10.30.0.20", `name="orig_name" value="nas.kantor.lan"`, `value="10.30.0.20"`)
	post("/dns/records", url.Values{"orig_name": {"nas.kantor.lan"}, "orig_ip": {"10.30.0.20"}, "name": {"nas2.kantor.lan"}, "ip": {"10.30.0.22"}})
	if r := cand().DNS.Records; len(r) != 2 || r[0].Name != "nas2.kantor.lan" || r[0].IP != "10.30.0.22" {
		t.Errorf("records = %+v (edited in place)", r)
	}
	post("/dns/lists", url.Values{"op": {"add"}, "name": {"iklan"}, "url": {"https://lists.example/hosts"}})
	post("/dns/lists", url.Values{"op": {"toggle"}, "name": {"iklan"}})
	get("/dns?list=iklan", `name="orig" value="iklan"`, `value="https://lists.example/hosts"`)
	post("/dns/lists", url.Values{"op": {"add"}, "orig": {"iklan"}, "name": {"iklan2"}, "url": {"https://lists.example/hosts2"}})
	if l := cand().DNS.Filter.Lists; len(l) != 1 || l[0].Name != "iklan2" || l[0].URL != "https://lists.example/hosts2" || !l[0].Disabled {
		t.Errorf("lists = %+v (disabled state must stay)", l)
	}

	// QoS link and limit.
	post("/qos/links", url.Values{"interface": {"upstream"}, "upload": {"45"}, "download": {"90"}})
	get("/qos?link=upstream", `name="orig" value="upstream"`, `value="45"`, `value="90"`)
	post("/qos/links", url.Values{"orig": {"upstream"}, "interface": {"upstream"}, "upload": {"50"}, "download": {"100"}})
	if l := cand().QoS.Links; len(l) != 1 || l[0].UploadMbit != 50 || l[0].DownloadMbit != 100 {
		t.Errorf("links = %+v", l)
	}
	post("/qos/limits", url.Values{"name": {"tamu"}, "addresses": {"10.31.0.0/24"}, "download": {"5"}, "upload": {"2"}, "per_host": {"on"}})
	get("/qos?limit=tamu", `name="orig" value="tamu"`, `value="10.31.0.0/24"`)
	post("/qos/limits", url.Values{"orig": {"tamu"}, "name": {"guest"}, "addresses": {"10.31.0.0/24"}, "download": {"8"}, "upload": {"3"}})
	if l := cand().QoS.Limits; len(l) != 1 || l[0].Name != "guest" || l[0].DownloadMbit != 8 || l[0].PerHost {
		t.Errorf("limits = %+v", l)
	}

	// WireGuard peer: networks, keepalive and comment; key and address stay.
	post("/wireguard/settings", url.Values{"enabled": {"on"}, "listen_zones": {"core"}, "endpoint": {"203.0.113.10"}})
	body(t)(cl.PostForm(ts.URL+"/wireguard/peers/add", url.Values{"csrf": {csrf}, "name": {"hp-budi"}, "mode": {"generate"}}))
	before := cand().WireGuard.Peers[0]
	get("/wireguard?peer=hp-budi", "Ubah peer hp-budi", `action="/wireguard/peers/hp-budi/edit"`)
	post("/wireguard/peers/hp-budi/edit", url.Values{"networks": {"192.168.50.0/24"}, "keepalive": {"25"}, "comment": {"HP Budi"}})
	if p := cand().WireGuard.Peers[0]; p.Keepalive != 25 || p.Comment != "HP Budi" || len(p.Networks) != 1 || p.PublicKey != before.PublicKey || p.Address != before.Address {
		t.Errorf("peer = %+v", p)
	}

	// OpenVPN client comment.
	post("/openvpn/settings", url.Values{"enabled": {"on"}, "proto": {"udp"}, "port": {"1194"}, "network": {"10.98.0.0/24"}, "listen_zones": {"core"}, "endpoint": {"203.0.113.10"}})
	post("/openvpn/clients", url.Values{"op": {"add"}, "name": {"laptop"}, "comment": {"lama"}})
	get("/openvpn?client=laptop", `name="op" value="edit"`, `value="lama"`, "readonly")
	post("/openvpn/clients", url.Values{"op": {"edit"}, "name": {"laptop"}, "comment": {"baru"}})
	if c := cand().OpenVPN.Clients; len(c) != 1 || c[0].Comment != "baru" {
		t.Errorf("clients = %+v", c)
	}

	// Custom application.
	post("/apps/custom", url.Values{"id": {"judi-x"}, "name": {"Judi X"}, "domains": {"judi.example"}})
	get("/apps?custom=judi-x", "Ubah aplikasi judi-x", `value="judi.example"`)
	post("/apps/custom", url.Values{"id": {"judi-x"}, "name": {"Judi X2"}, "domains": {"judi.example, judi2.example"}})
	if c := cand().Apps.Custom; len(c) != 1 || c[0].Name != "Judi X2" || len(c[0].Domains) != 2 {
		t.Errorf("custom apps = %+v", c)
	}

	// DDoS service limit.
	post("/ddos/services/add", url.Values{"proto": {"tcp"}, "port": {"443"}, "rate": {"50"}, "comment": {"web"}})
	get("/ddos?svc=tcp-443", `name="orig" value="tcp-443"`, `value="50"`)
	post("/ddos/services/add", url.Values{"orig": {"tcp-443"}, "proto": {"tcp"}, "port": {"8443"}, "rate": {"30"}, "comment": {"panel"}})
	svc := cand().DDoS.Services
	if n := len(svc); n == 0 || svc[n-1].Port != "8443" || svc[n-1].Rate != 30 || slices.ContainsFunc(svc, func(x config.DDoSService) bool { return x.Port == "443" }) {
		t.Errorf("ddos services = %+v (edited in place, old port gone)", svc)
	}

	// Blocklist feed.
	post("/blocklist/feeds/add", url.Values{"name": {"firehol"}, "url": {"https://feeds.example/f1.netset"}})
	get("/blocklist?feed=firehol", `name="orig" value="firehol"`, `value="https://feeds.example/f1.netset"`)
	post("/blocklist/feeds/add", url.Values{"orig": {"firehol"}, "name": {"firehol"}, "url": {"https://feeds.example/f2.netset"}})
	n := 0
	for _, f := range cand().Blocklist.Feeds {
		if f.Name == "firehol" {
			n++
			if f.URL != "https://feeds.example/f2.netset" {
				t.Errorf("feed url = %s", f.URL)
			}
		}
	}
	if n != 1 {
		t.Errorf("feed firehol %d times", n)
	}

	// Syslog server.
	post("/notify/syslog", url.Values{"host": {"10.0.0.50"}, "port": {"514"}, "proto": {"udp"}, "format": {"rfc5424"}, "filter": {"firewall"}})
	get("/notify?syslog=0", `name="index" value="0"`, `value="10.0.0.50"`, `<option selected>firewall</option>`)
	post("/notify/syslog", url.Values{"index": {"0"}, "host": {"10.0.0.51"}, "port": {"1514"}, "proto": {"tcp"}, "format": {"rfc5424"}, "filter": {"all"}})
	if r := cand().Logging.Remote; len(r) != 1 || r[0].Host != "10.0.0.51" || r[0].Proto != "tcp" || r[0].Filter != "all" {
		t.Errorf("syslog = %+v", r)
	}
}
