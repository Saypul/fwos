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

func TestBondBridgePanel(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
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

	get("/network", "Bond &amp; bridge", "Belum ada bond atau bridge", "Tambah bond (LACP)")
	get("/network?add=bond", `name="name" value="bond0"`, "LACP (802.3ad)", `name="kind" value="bond"`)
	if p := post("/network/links/save", url.Values{"kind": {"bond"}, "name": {"bond0"}, "mode": {"802.3ad"},
		"members": {"ens20"}, "members_extra": {"ens21"}}); strings.Contains(p, "flash err") {
		t.Fatalf("add bond: %s", p[strings.Index(p, "flash err"):][:300])
	}
	if b := cand().Bonds; len(b) != 1 || b[0].Mode != "" || !slices.Equal(b[0].Members, []string{"ens20", "ens21"}) {
		t.Fatalf("bonds = %+v", b)
	}
	post("/network/interfaces/save", url.Values{"name": {"kantor"}, "dev": {"bond0"}, "vlan": {"20"}, "zone": {"kantor"}, "addresses": {"10.20.0.1/24"}})
	get("/network", "Bond LACP", "<code>ens21</code>", `<span class="tag">kantor</span>`)
	get("/network?add=bridge", `value="br0"`, "STP")

	// Rename and switch to active-backup: the interface follows.
	get("/network?link=bond0", "Edit bond0", `name="orig" value="bond0"`, `value="ens21" checked`)
	post("/network/links/save", url.Values{"kind": {"bond"}, "orig": {"bond0"}, "name": {"uplink0"}, "mode": {"active-backup"}, "members": {"ens20", "ens21"}})
	c := cand()
	if len(c.Bonds) != 1 || c.Bonds[0].Name != "uplink0" || c.Bonds[0].Mode != "active-backup" || c.Iface("kantor").Dev != "uplink0" {
		t.Fatalf("rename: bonds %+v, kantor %+v", c.Bonds, c.Iface("kantor"))
	}

	// The interface sits on the bond, so the bond cannot join a bridge.
	if p := post("/network/links/save", url.Values{"kind": {"bridge"}, "name": {"br0"}, "members": {"uplink0"}}); !strings.Contains(p, "member of br0") {
		t.Error("bridging a bond that carries an interface must be refused")
	}
	if p := post("/network/links/delete", url.Values{"name": {"uplink0"}}); !strings.Contains(p, "masih dipakai oleh kantor") {
		t.Error("deleting a bond in use must be refused")
	}
	post("/network/interfaces/delete", url.Values{"name": {"kantor"}})
	post("/network/links/save", url.Values{"kind": {"bridge"}, "name": {"br0"}, "members": {"uplink0"}, "stp": {"on"}})
	if b := cand().Bridges; len(b) != 1 || !b[0].STP {
		t.Fatalf("bridges = %+v", b)
	}
	if p := post("/network/links/delete", url.Values{"name": {"uplink0"}}); !strings.Contains(p, "masih dipakai oleh br0") {
		t.Error("deleting a bond inside a bridge must be refused")
	}
	post("/network/links/delete", url.Values{"name": {"br0"}})
	post("/network/links/delete", url.Values{"name": {"uplink0"}})
	if c := cand(); len(c.Bonds)+len(c.Bridges) != 0 {
		t.Errorf("left: %+v %+v", c.Bonds, c.Bridges)
	}
}
