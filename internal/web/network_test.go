package web

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestNetworkPage(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	cand := func() *config.Config {
		c, err := config.Load(a.CandidatePath())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	page = body(t)(cl.Get(ts.URL + "/network"))
	for _, want := range []string{"upstream", "ens18", "10.255.1.2", "upstream (ens18)", "Tambah interface", "Tambah route"} {
		if !strings.Contains(page, want) {
			t.Errorf("network page missing %q", want)
		}
	}

	// Renaming the only interface's zone carries every reference along.
	page = post("/network/interfaces/save", url.Values{"orig": {"upstream"}, "name": {"upstream"}, "dev": {"ens18"},
		"zone": {"wan"}, "addresses": {"10.255.0.2/30"}})
	if !strings.Contains(page, "Zona core diganti nama menjadi wan") {
		t.Fatalf("zone rename not reported")
	}
	c := cand()
	if c.Rules[0].From != "wan" || !slices.Equal(c.Blocklist.Zones, []string{"wan"}) || !slices.Equal(c.WireGuard.ListenZones, []string{"wan"}) {
		t.Errorf("references not renamed: rule0=%s bl=%v wg=%v", c.Rules[0].From, c.Blocklist.Zones, c.WireGuard.ListenZones)
	}

	// Moving it into an existing zone is not a rename and would orphan the
	// rules on "wan", so validation refuses it.
	page = post("/network/interfaces/save", url.Values{"orig": {"upstream"}, "name": {"upstream"}, "dev": {"ens18"},
		"zone": {"dist"}, "addresses": {"10.255.0.2/30"}})
	if !strings.Contains(page, `unknown zone &#34;wan&#34;`) {
		t.Errorf("merging zones must be refused while rules use the old one")
	}

	page = post("/network/interfaces/delete", url.Values{"name": {"downstream"}})
	if !strings.Contains(page, "zona dist masih dipakai oleh rule") {
		t.Errorf("deleting an interface whose zone is in use must be refused")
	}

	page = post("/network/interfaces/save", url.Values{"name": {"dmz"}, "dev": {"ens20"}, "vlan": {"30"}, "zone": {"dmz"}, "addresses": {"172.16.0.1/24"}})
	if !strings.Contains(page, "Tersimpan") || len(cand().Interfaces) != 3 {
		t.Fatalf("add interface failed")
	}
	if !strings.Contains(page, "VLAN 30 di ens20") {
		t.Error("VLAN not shown")
	}

	page = post("/network/routes/save", url.Values{"to": {"172.20.0.0/16"}, "via": {"192.0.2.1"}})
	if !strings.Contains(page, "gateway is not inside any interface subnet") {
		t.Error("route with unreachable gateway accepted")
	}
	page = post("/network/routes/save", url.Values{"to": {"10.10.0.5/16"}, "via": {"10.255.1.2"}})
	if !strings.Contains(page, "defined twice") {
		t.Error("duplicate route (after masking) accepted")
	}
	page = post("/network/routes/save", url.Values{"to": {"172.20.0.0/16"}, "via": {"172.16.0.254"}})
	if !strings.Contains(page, "dmz (ens20.30)") {
		t.Error("new route via dmz not shown")
	}
	post("/network/routes/save", url.Values{"orig": {"0.0.0.0/0"}, "to": {"0.0.0.0/0"}, "via": {"10.255.0.1"}})
	post("/network/routes/delete", url.Values{"to": {"172.20.0.0/16"}})
	if n := len(cand().Routes); n != 3 {
		t.Errorf("routes = %d, want 3", n)
	}

	post("/network/system", url.Values{"hostname": {"fw-rumah"}, "dns": {"10.255.0.1, 1.1.1.1"}})
	if c := cand(); c.System.Hostname != "fw-rumah" || len(c.System.DNS) != 2 {
		t.Errorf("system not saved: %+v", c.System)
	}
	page = post("/network/system", url.Values{"hostname": {"bad host"}})
	if !strings.Contains(page, "system.hostname") {
		t.Error("invalid hostname accepted")
	}
}

func TestNetworkMarksYourInterface(t *testing.T) {
	ts, cl, a := newTestServer(t)
	c, _ := config.Load(a.CandidatePath())
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "loopnet", Dev: "dummy0", Zone: "local", Addresses: []string{"127.0.0.2/8"}})
	c.Save(a.CandidatePath())
	body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))

	page := body(t)(cl.Get(ts.URL + "/network?edit=loopnet"))
	if !strings.Contains(page, "Anda terhubung lewat sini") || !strings.Contains(page, "Anda sedang terhubung ke panel lewat interface ini") {
		t.Error("the interface carrying this session is not flagged")
	}
	if !strings.Contains(page, "PERHATIAN: Anda terhubung lewat loopnet") {
		t.Error("delete confirm for your own interface lacks a warning")
	}
}
