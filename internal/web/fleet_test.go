package web

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"

	"fwos/internal/fleet"
	"fwos/internal/users"
)

// TestFleet: firewall A manages firewall B through B's API.
func TestFleet(t *testing.T) {
	var srvA *Server
	tsA, clA, aA := newTestServerWith(t, func(s *Server) { srvA = s })
	var srvB *Server
	tsB, _, aB := newTestServerWith(t, func(s *Server) { srvB = s })
	stB := users.New(aB.StateDir())
	stB.List()
	opTok, _ := stB.CreateToken("pusat", users.Operator, nil, 0)
	roTok, _ := stB.CreateToken("pantau", users.Viewer, nil, 0)

	page := body(t)(clA.PostForm(tsA.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		v.Set("csrf", csrf)
		return body(t)(clA.PostForm(tsA.URL+path, v))
	}
	if page := post("/fleet", url.Values{"name": {"cabang"}, "url": {tsB.URL}, "token": {"bnt_salah"}}); !strings.Contains(page, "API menolak") {
		t.Error("bad token accepted")
	}
	if page := post("/fleet", url.Values{"name": {"cabang"}, "url": {tsB.URL}, "token": {opTok}}); !strings.Contains(page, "ditambahkan") {
		i := strings.Index(page, "flash")
		t.Fatalf("add: %.400s", page[max(i, 0):])
	}
	post("/fleet", url.Values{"name": {"cabang-ro"}, "url": {tsB.URL}, "token": {roTok}})
	if st, _ := os.Stat(aA.StateDir() + "/fleet.json"); st == nil || st.Mode().Perm() != 0o600 {
		t.Error("fleet.json mode")
	}
	if strings.Contains(page, opTok) {
		t.Error("token shown")
	}
	page = body(t)(clA.Get(tsA.URL + "/fleet"))
	for _, want := range []string{"cabang", ">online<", "naik ", `action="/fleet/block"`} {
		if !strings.Contains(page, want) {
			t.Errorf("fleet page lacks %q", want)
		}
	}
	// Bulk block: works with the operator token, refused with the viewer one.
	page = post("/fleet/block", url.Values{"addr": {"203.0.113.9"}, "duration": {"24h"}, "comment": {"uji"}})
	if !strings.Contains(page, "203.0.113.9 diblokir di 1 perangkat") || !strings.Contains(page, "cabang-ro (403") {
		t.Errorf("bulk block:\n%.600s", page[strings.Index(page, "flash"):])
	}
	found := false
	for _, m := range srvB.bl.Status().Manual {
		if m.Addr == "203.0.113.9/32" || m.Addr == "203.0.113.9" {
			found = strings.Contains(m.Comment, "manajemen terpusat")
		}
	}
	if !found {
		t.Errorf("not blocked on B: %+v", srvB.bl.Status().Manual)
	}
	// Running config download.
	resp, _ := clA.PostForm(tsA.URL+"/fleet/cabang/config", url.Values{"csrf": {csrf}})
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "interfaces:") || !strings.Contains(resp.Header.Get("Content-Disposition"), "cabang-config-") {
		t.Errorf("config download: %s", b)
	}
	// A different certificate is refused until re-pinned.
	var devs []fleet.Device
	raw, _ := os.ReadFile(aA.StateDir() + "/fleet.json")
	json.Unmarshal(raw, &devs)
	devs[0].Fingerprint = strings.Repeat("0", 64)
	raw, _ = json.Marshal(devs)
	os.WriteFile(aA.StateDir()+"/fleet.json", raw, 0o600)
	srvA.fleet = fleet.New(aA.StateDir() + "/fleet.json")
	var events []string
	srvA.fleet.OnChange = func(d fleet.Device, st fleet.Status) { events = append(events, d.Name+":"+st.Error) }
	srvA.fleet.Round(t.Context())
	srvA.fleet.Round(t.Context())
	_, st := srvA.fleet.Devices()
	if st["cabang"].Online || st["cabang"].Error != fleet.ErrFingerprint.Error() || !st["cabang-ro"].Online {
		t.Errorf("pinning: %+v", st)
	}
	page = body(t)(clA.Get(tsA.URL + "/fleet"))
	if !strings.Contains(page, "Pin ulang") {
		t.Error("no re-pin button")
	}
	post("/fleet/cabang/repin", url.Values{})
	srvA.fleet.Round(t.Context())
	if _, st := srvA.fleet.Devices(); !st["cabang"].Online || len(events) != 1 {
		t.Errorf("after re-pin: %+v events %v", st["cabang"], events)
	}
	// Edit: rename keeping the token, then a new token; a bad one is refused.
	page = body(t)(clA.Get(tsA.URL + "/fleet?device=cabang-ro"))
	if !strings.Contains(page, "Ubah perangkat cabang-ro") || !strings.Contains(page, `name="orig" value="cabang-ro"`) || strings.Contains(page, roTok) {
		t.Error("edit form not filled (or token shown)")
	}
	fp := func(name string) string { d, _ := srvA.fleet.Device(name); return d.Fingerprint }
	old := fp("cabang-ro")
	if page := post("/fleet", url.Values{"orig": {"cabang-ro"}, "name": {"cabang-pantau"}, "url": {tsB.URL}}); !strings.Contains(page, "cabang-pantau") || !strings.Contains(page, "disimpan") {
		t.Errorf("rename: %.300s", page[strings.Index(page, "flash"):])
	}
	if _, ok := srvA.fleet.Device("cabang-ro"); ok || fp("cabang-pantau") != old {
		t.Error("rename kept the old entry or changed the pinned certificate")
	}
	if page := post("/fleet", url.Values{"orig": {"cabang-pantau"}, "name": {"cabang-pantau"}, "url": {tsB.URL}, "token": {"bnt_salah"}}); !strings.Contains(page, "menolak") {
		t.Error("bad token accepted on edit")
	}
	post("/fleet", url.Values{"orig": {"cabang-pantau"}, "name": {"cabang-pantau"}, "url": {tsB.URL}, "token": {opTok}})
	if d, _ := srvA.fleet.Device("cabang-pantau"); d.Token != opTok {
		t.Error("new token not stored")
	}
	// Only admins see the fleet.
	if !strings.Contains(strings.Join(adminOnly, " "), "/fleet") {
		t.Error("fleet is not admin-only")
	}
}
