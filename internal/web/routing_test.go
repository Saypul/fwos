package web

import (
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestRoutingPanel(t *testing.T) {
	old := vtysh
	defer func() { vtysh = old }()
	vtysh = func(cmd string) ([]byte, error) {
		if strings.Contains(cmd, "ospf") {
			return os.ReadFile("testdata/frr-ospf.json")
		}
		return os.ReadFile("testdata/frr-bgp.json")
	}
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	c, _ := config.Load(a.CandidatePath())
	in, lan := c.Interfaces[0].Name, c.Interfaces[len(c.Interfaces)-1].Name
	body(t)(cl.PostForm(ts.URL+"/routing", url.Values{"csrf": {csrf}, "ospf": {"on"}, "ospf_" + in: {"on"}, "area_" + in: {"0"}, "mtuign_" + in: {"on"},
		"ospf_" + lan: {"on"}, "passive_" + lan: {"on"}, "cost_" + lan: {"20"}, "redistribute": {"static"}, "asn": {"65001"}, "networks": {"10.10.1.0/24"}}))
	if page := body(t)(cl.PostForm(ts.URL+"/routing/neighbors", url.Values{"csrf": {csrf}, "address": {"bukan-ip"}, "remote_as": {"1"}})); !strings.Contains(page, "bukan IP") {
		t.Error("bad neighbor accepted")
	}
	body(t)(cl.PostForm(ts.URL+"/routing/neighbors", url.Values{"csrf": {csrf}, "address": {"10.255.0.1"}, "remote_as": {"65002"},
		"description": {"ISP uji"}, "password": {"md5-rahasia"}}))
	cand := string(mustRead(t, a.CandidatePath()))
	if strings.Contains(cand, "md5-rahasia") || !strings.Contains(cand, "remote_as: 65002") || !strings.Contains(cand, "passive: true") {
		t.Fatalf("candidate:\n%s", cand)
	}
	c, _ = config.Load(a.CandidatePath())
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	frr := string(mustRead(t, a.Root+"/etc/frr/frr.conf"))
	for _, want := range []string{"neighbor 10.255.0.1 password md5-rahasia", "ip ospf passive", "ip ospf cost 20", "ip ospf mtu-ignore", "redistribute static", "network 10.10.1.0/24"} {
		if !strings.Contains(frr, want) {
			t.Errorf("frr.conf lacks %q", want)
		}
	}
	if st, _ := os.Stat(a.Root + "/etc/frr/frr.conf"); st.Mode().Perm() != 0o600 {
		t.Errorf("frr.conf mode %v", st.Mode())
	}
	if d := string(mustRead(t, a.Root+"/etc/systemd/networkd.conf.d/90-fwos.conf")); !strings.Contains(d, "ManageForeignRoutes=no") {
		t.Error("networkd drop-in")
	}
	nft := string(mustRead(t, a.Root+"/etc/fwos/nftables.nft"))
	if !strings.Contains(nft, `ip saddr { 10.255.0.1 } tcp dport 179`) || !strings.Contains(nft, "ip protocol ospf") {
		t.Error("nft rules for routing")
	}
	page = body(t)(cl.Get(ts.URL + "/routing"))
	for _, want := range []string{"Full/DR", "Established", "ISP uji", ">MD5<", "172.31.250.20"} {
		if !strings.Contains(page, want) {
			t.Errorf("routing page lacks %q", want)
		}
	}
	if strings.Contains(page, "tertahan di ExStart") {
		t.Error("MTU hint shown for a Full neighbor")
	}
	// A neighbor stuck in ExStart (MTU mismatch) gets a hint.
	vtysh = func(cmd string) ([]byte, error) {
		if strings.Contains(cmd, "ospf") {
			return []byte(`{"neighbors":{"192.168.60.1":[{"nbrState":"ExStart/Backup","ifaceAddress":"192.168.60.1","ifaceName":"ens18:192.168.60.7"}]}}`), nil
		}
		return os.ReadFile("testdata/frr-bgp.json")
	}
	if page := body(t)(cl.Get(ts.URL + "/routing")); !strings.Contains(page, "tertahan di ExStart") {
		t.Error("no MTU hint for a neighbor in ExStart")
	}
	// Turning routing off removes FRR's files.
	body(t)(cl.PostForm(ts.URL+"/routing/neighbors/10.255.0.1/delete", url.Values{"csrf": {csrf}}))
	body(t)(cl.PostForm(ts.URL+"/routing", url.Values{"csrf": {csrf}}))
	c, _ = config.Load(a.CandidatePath())
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"/etc/frr/frr.conf", "/etc/systemd/networkd.conf.d/90-fwos.conf"} {
		if _, err := os.Stat(a.Root + f); err == nil {
			t.Errorf("%s left behind", f)
		}
	}
	if len(a.BGPPasswords()) != 0 {
		t.Error("password of a deleted neighbor kept")
	}
}

// Each step of the routing page saves only its own fields; a neighbor can
// be edited without retyping it and stays disabled when saved again.
func TestRoutingSteps(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	c, _ := config.Load(a.CandidatePath())
	in := c.Interfaces[0].Name
	post := func(path string, v url.Values) string {
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	page = body(t)(cl.Get(ts.URL + "/routing"))
	for _, want := range []string{"4 · Neighbor BGP", "Isi dan simpan <b>AS lokal</b>", "OSPF belum berjalan"} {
		if !strings.Contains(page, want) {
			t.Errorf("empty page lacks %q", want)
		}
	}
	post("/routing", url.Values{"part": {"bgp"}, "asn": {"65001"}, "networks": {"10.10.1.0/24"}})
	post("/routing", url.Values{"part": {"ospf"}, "ospf": {"on"}, "ospf_" + in: {"on"}})
	post("/routing", url.Values{"part": {"general"}, "router_id": {"10.255.0.2"}})
	c, _ = config.Load(a.CandidatePath())
	if rt := c.Routing; rt.BGP.ASN != 65001 || len(rt.BGP.Networks) != 1 || !rt.OSPF.Enabled || len(rt.OSPF.Interfaces) != 1 || rt.RouterID != "10.255.0.2" {
		t.Fatalf("one step overwrote another: %+v", rt)
	}
	post("/routing/neighbors", url.Values{"address": {"10.255.0.1"}, "remote_as": {"65002"}, "description": {"VyOS"}, "max_prefixes": {"500"}})
	post("/routing/neighbors/10.255.0.1/toggle", url.Values{})
	page = body(t)(cl.Get(ts.URL + "/routing?neighbor=10.255.0.1"))
	for _, want := range []string{"Ubah neighbor 10.255.0.1", `value="VyOS"`, `value="500"`, `name="disabled" checked`} {
		if !strings.Contains(page, want) {
			t.Errorf("edit form lacks %q", want)
		}
	}
	post("/routing/neighbors", url.Values{"address": {"10.255.0.1"}, "remote_as": {"65003"}, "description": {"VyOS"}, "disabled": {"on"}})
	c, _ = config.Load(a.CandidatePath())
	if n := c.Routing.BGP.Neighbors; len(n) != 1 || n[0].RemoteAS != 65003 || !n[0].Disabled {
		t.Errorf("neighbors = %+v", n)
	}
}

// With only BGP configured ospfd does not run and vtysh fails for OSPF
// questions (FRR 10.3 on Debian 13: "ospfd is not running", exit 1);
// that must not hide the BGP status.
func TestRoutingStatusOnlyConfigured(t *testing.T) {
	old := vtysh
	defer func() { vtysh = old }()
	var asked []string
	vtysh = func(cmd string) ([]byte, error) {
		asked = append(asked, cmd)
		if strings.Contains(cmd, "ospf") {
			return nil, errors.New("ospfd is not running")
		}
		return os.ReadFile("testdata/frr-bgp.json")
	}
	ospf, bgp, err := routingStatus(config.Routing{BGP: config.BGP{ASN: 65001}})
	if err != nil || len(ospf) != 0 || len(bgp) == 0 || len(asked) != 1 {
		t.Errorf("bgp only: ospf=%v bgp=%v err=%v asked=%v", ospf, bgp, err, asked)
	}
	_, _, err = routingStatus(config.Routing{OSPF: config.OSPF{Enabled: true}, BGP: config.BGP{ASN: 65001}})
	if err == nil || !strings.Contains(err.Error(), "ospfd is not running") {
		t.Errorf("daemon down must be reported with FRR's message: %v", err)
	}
}
