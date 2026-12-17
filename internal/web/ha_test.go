package web

import (
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"fwos/internal/apply"
	"fwos/internal/config"
	"fwos/internal/hasync"
)

// haNode gives a test server an HA config on a loopback "sync" link, so
// the two test servers reach each other as 127.0.0.1.
func haNode(t *testing.T, a *apply.Applier, role, host string) {
	t.Helper()
	c, err := config.Load(a.CandidatePath())
	if err != nil {
		t.Fatal(err)
	}
	own := "127.0.0.2/8"
	if role == "secondary" {
		own = "127.0.0.3/8"
	}
	c.System.Hostname = host
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "sync", Dev: "lo", Zone: "sync", Addresses: []string{own}})
	c.HA = config.HA{Enabled: true, Role: role, Peer: "127.0.0.1", SyncInterface: "sync", VRID: 51, ConfigSync: true,
		Virtual: []config.HAVirtual{{Interface: "downstream", Address: "10.255.1.3/24"}}}
	c.Interfaces[1].Addresses = []string{map[string]string{"primary": "10.255.1.1/24", "secondary": "10.255.1.2/24"}[role]}
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	c.Save(a.CandidatePath())
	hasync.SaveSecret(a.StateDir(), "rahasia-ha-bersama-1")
}

func TestHAConfigSync(t *testing.T) {
	var prim, sec *Server
	pts, pcl, pa := newTestServerWith(t, func(s *Server) { prim = s })
	sts, _, sa := newTestServerWith(t, func(s *Server) { sec = s })
	haNode(t, pa, "primary", "fw1")
	haNode(t, sa, "secondary", "fw2")
	u, _ := url.Parse(sts.URL)
	prim.haTestPort, _ = strconv.Atoi(u.Port())
	os.MkdirAll(pa.StateDir()+"/wireguard", 0o700)
	os.WriteFile(pa.StateDir()+"/wireguard/server.key", []byte("PRIMARYKEY"), 0o600)

	// A rule added and confirmed on the primary reaches the secondary.
	page := body(t)(pcl.PostForm(pts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	body(t)(pcl.PostForm(pts.URL+"/rules/save", url.Values{"csrf": {csrf}, "chain": {"input"}, "proto": {"tcp"}, "ports": {"2222"}, "action": {"accept"}, "comment": {"dari primary"}}))
	body(t)(pcl.PostForm(pts.URL+"/apply", url.Values{"csrf": {csrf}, "confirm": {"60"}}))
	body(t)(pcl.PostForm(pts.URL+"/confirm", url.Values{"csrf": {csrf}}))
	if err := prim.haPush(); err != nil { // the confirm pushes in the background; push again to wait for it
		t.Fatal(err)
	}
	got, err := config.Load(sa.RunningPath())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range got.Rules {
		found = found || r.Comment == "dari primary"
	}
	if !found {
		t.Error("rule not synced")
	}
	if got.System.Hostname != "fw2" || got.HA.Role != "secondary" || got.Interfaces[1].Addresses[0] != "10.255.1.2/24" {
		t.Errorf("node settings overwritten: %s %s %v", got.System.Hostname, got.HA.Role, got.Interfaces[1].Addresses)
	}
	if b, _ := os.ReadFile(sa.StateDir() + "/wireguard/server.key"); string(b) != "PRIMARYKEY" {
		t.Error("WireGuard keys not synced")
	}
	if vs := sa.Versions(); len(vs) == 0 || !strings.HasPrefix(vs[0].Note, "ha sync dari fw1") {
		t.Errorf("secondary history: %+v", vs)
	}
	sec.hasync.mu.Lock()
	recv := sec.hasync.received
	sec.hasync.mu.Unlock()
	if recv.IsZero() {
		t.Error("secondary did not record the sync")
	}

	// Wrong secret, or a node that is not secondary, refuses.
	msg, _ := hasync.Pack(pa.StateDir(), "fw1", []byte("system: {}\n"), "rahasia-yang-salah-1")
	resp, err := sts.Client().Post(sts.URL+hasync.Path, "application/octet-stream", strings.NewReader(string(msg)))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("wrong secret: %v %v", err, resp.StatusCode)
	}
	resp, _ = pts.Client().Post(pts.URL+hasync.Path, "application/octet-stream", strings.NewReader("x"))
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("primary accepted a sync: %d", resp.StatusCode)
	}
	// The HA page shows the pair.
	page = body(t)(pcl.Get(pts.URL + "/ha"))
	for _, want := range []string{"High availability", "10.255.1.3/24", "Sinkronkan konfigurasi sekarang", "tersimpan"} {
		if !strings.Contains(page, want) {
			t.Errorf("ha page lacks %q", want)
		}
	}
}
