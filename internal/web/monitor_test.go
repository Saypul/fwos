package web

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/wireguard"
)

const kernelDrop = "fwos drop forward: IN=ens19 OUT=ens18 MAC=52:54:00:aa:bb:cc SRC=10.10.1.5 DST=1.1.1.1 LEN=60 TOS=0x00 PREC=0x00 TTL=63 ID=4242 DF PROTO=TCP SPT=51234 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0 "

func TestParseLogLine(t *testing.T) {
	e, ok := parseLogLine(kernelDrop)
	if !ok {
		t.Fatal("not parsed")
	}
	want := logEntry{Rule: "default", Chain: "forward", Action: "drop", In: "ens19", Out: "ens18",
		Src: "10.10.1.5", Dst: "1.1.1.1", Proto: "tcp", SPort: "51234", DPort: "443", Len: "60"}
	if e != want {
		t.Errorf("got %+v\nwant %+v", e, want)
	}

	e, ok = parseLogLine("fwos pingin accept: IN=ens18 OUT=ens19 SRC=10.255.0.1 DST=10.10.0.5 LEN=84 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1 ")
	if !ok || e.Rule != "pingin" || e.Action != "accept" || e.Proto != "icmp" || e.Chain != "forward" {
		t.Errorf("per-rule line parsed wrong: %+v", e)
	}
	e, _ = parseLogLine("fwos drop input: IN=ens18 OUT= SRC=203.0.113.9 DST=10.255.0.2 LEN=40 PROTO=TCP SPT=4444 DPT=22 ")
	if e.Chain != "input" || e.Out != "" {
		t.Errorf("input drop parsed wrong: %+v", e)
	}
	for _, bad := range []string{"eth0: link up", "fwos without colon", "fwos a b c: SRC=1.2.3.4"} {
		if _, ok := parseLogLine(bad); ok {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func journalLine(cursor, msg string, usec int64) string {
	// journald encodes numeric fields as strings.
	b, _ := json.Marshal(map[string]any{"__CURSOR": cursor, "__REALTIME_TIMESTAMP": strconv.FormatInt(usec, 10), "MESSAGE": msg})
	return string(b)
}

func TestReadLogsCursorAndFiltering(t *testing.T) {
	var gotArgs []string
	j := func(args ...string) ([]byte, error) {
		gotArgs = args
		lines := []string{
			journalLine("c1", "e1000: eth0 NIC Link is Up", 1),
			journalLine("c2", kernelDrop, 1_700_000_000_000_000),
			// Non-UTF-8 messages arrive as byte arrays and must be skipped.
			`{"__CURSOR":"c3","__REALTIME_TIMESTAMP":"2","MESSAGE":[102,119,111,115]}`,
			"not json",
		}
		return []byte(strings.Join(lines, "\n")), nil
	}
	entries, next, err := readLogs(j, "c0")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Time != 1_700_000_000_000 {
		t.Fatalf("entries = %+v", entries)
	}
	if next != "c3" {
		t.Errorf("cursor should advance past non-fwos records, got %q", next)
	}
	if !strings.Contains(strings.Join(gotArgs, " "), "--after-cursor=c0") {
		t.Errorf("cursor not passed: %v", gotArgs)
	}
}

func TestSamplerRates(t *testing.T) {
	counters := map[string]uint64{"rx_bytes": 0, "tx_bytes": 0}
	s := &sampler{devices: func() []string { return []string{"ens18"} },
		read: func(dev, stat string) uint64 { return counters[stat] }, hist: map[string]*devHistory{}}

	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	s.sample(t0)
	counters["rx_bytes"], counters["tx_bytes"] = 1_250_000, 125_000 // over 5s: 2 Mb/s and 200 kb/s
	s.sample(t0.Add(5 * time.Second))
	pts := s.series("ens18", false)
	if len(pts) != 1 || pts[0][1] != 2_000_000 || pts[0][2] != 200_000 {
		t.Fatalf("rates wrong: %v", pts)
	}

	// A counter reset (interface recreated) must not produce a huge spike.
	counters["rx_bytes"], counters["tx_bytes"] = 10, 10
	s.sample(t0.Add(10 * time.Second))
	if len(s.series("ens18", false)) != 1 {
		t.Error("counter reset produced a sample")
	}

	// Crossing a minute boundary flushes the 1-minute average: the 10:00
	// bucket holds the 2 Mb/s sample plus nine 1 Mb/s samples.
	for i := 1; i <= 12; i++ {
		counters["rx_bytes"] += 625_000 // 1 Mb/s
		s.sample(t0.Add(time.Duration(10+5*i) * time.Second))
	}
	day := s.series("ens18", true)
	if len(day) != 1 || day[0][0] != float64(t0.Unix()) || day[0][1] != 1_100_000 || day[0][2] != 20_000 {
		t.Fatalf("coarse bucket wrong: %v", day)
	}
}

func TestMonitorAPIs(t *testing.T) {
	ts, cl, _ := newTestServerWith(t, func(s *Server) {
		s.journal = func(args ...string) ([]byte, error) {
			return []byte(journalLine("k9", strings.Replace(kernelDrop, "drop forward", "pingin accept", 1), 5_000_000)), nil
		}
	})
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	if !strings.Contains(page, `href="/traffic"`) || !strings.Contains(page, `href="/logs"`) {
		t.Fatal("nav links missing")
	}

	var logs struct {
		Cursor  string     `json:"cursor"`
		Entries []logEntry `json:"entries"`
	}
	json.Unmarshal([]byte(body(t)(cl.Get(ts.URL+"/api/logs"))), &logs)
	if logs.Cursor != "k9" || len(logs.Entries) != 1 || logs.Entries[0].Rule != "pingin" || logs.Entries[0].Chain != "forward" {
		t.Errorf("logs api: %+v", logs)
	}

	var tr struct {
		Step   int `json:"step"`
		Series []struct {
			Dev, Name string
			Points    [][3]float64
		} `json:"series"`
	}
	json.Unmarshal([]byte(body(t)(cl.Get(ts.URL+"/api/traffic?range=24h"))), &tr)
	if tr.Step != 60 || len(tr.Series) != 2 || tr.Series[0].Dev != "ens18" || tr.Series[0].Points == nil {
		t.Errorf("traffic api: %+v", tr)
	}

	for _, p := range []string{"/traffic", "/logs"} {
		if page := body(t)(cl.Get(ts.URL + p)); !strings.Contains(page, `class="on"`) {
			t.Errorf("%s did not render", p)
		}
	}
}

func TestBlocklistPages(t *testing.T) {
	ts, cl, _ := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]

	page = body(t)(cl.Get(ts.URL + "/blocklist"))
	for _, want := range []string{"spamhaus-drop", "belum diunduh", "192.0.2.7", "2m0s", `name="csrf" content="` + csrf} {
		if !strings.Contains(page, want) {
			t.Errorf("blocklist page missing %q", want)
		}
	}

	page = body(t)(cl.PostForm(ts.URL+"/blocklist/manual/add", url.Values{"csrf": {csrf}, "addr": {"10.255.0.1"}, "duration": {"1h"}}))
	if !strings.Contains(page, "dilindungi") {
		t.Error("blocking the VyOS gateway must be refused")
	}
	page = body(t)(cl.PostForm(ts.URL+"/blocklist/manual/add", url.Values{"csrf": {csrf}, "addr": {"203.0.113.9"}, "duration": {"0"}, "comment": {"scanner"}}))
	if !strings.Contains(page, "Diblokir: 203.0.113.9") || !strings.Contains(page, "203.0.113.9/32") || !strings.Contains(page, "permanen") {
		t.Errorf("manual block not shown")
	}

	r, err := cl.PostForm(ts.URL+"/api/block", url.Values{"csrf": {csrf}, "addr": {"10.10.0.5"}, "duration": {"24h"}})
	if err != nil || r.StatusCode != 400 {
		t.Errorf("api must refuse the management network, got %v %v", r.StatusCode, err)
	}
	if got := body(t)(cl.PostForm(ts.URL+"/api/block", url.Values{"csrf": {csrf}, "addr": {"198.51.100.4"}, "duration": {"24h"}})); !strings.Contains(got, `"ok":true`) {
		t.Errorf("api block: %s", got)
	}
	if r, _ := cl.PostForm(ts.URL+"/api/block", url.Values{"addr": {"198.51.100.5"}}); r.StatusCode != 403 {
		t.Error("api block without CSRF must be forbidden")
	}

	page = body(t)(cl.PostForm(ts.URL+"/blocklist/auto/promote", url.Values{"csrf": {csrf}, "addr": {"192.0.2.7"}}))
	if !strings.Contains(page, "OK: 192.0.2.7") || !strings.Contains(page, "dari auto-ban") {
		t.Error("promote auto-ban to permanent failed")
	}
	page = body(t)(cl.PostForm(ts.URL+"/blocklist/auto/unban", url.Values{"csrf": {csrf}, "addr": {"203.0.113.1"}}))
	if !strings.Contains(page, "tidak ada di daftar auto-ban") {
		t.Error("unban of unknown address should be refused")
	}
}

func TestBlocklistLogLines(t *testing.T) {
	e, ok := parseLogLine("fwos bl-feed drop: IN=ens18 OUT= SRC=1.19.0.5 DST=10.255.1.2 LEN=84 PROTO=ICMP ")
	if !ok || e.Rule != "bl-feed" || e.Chain != "blocklist" || e.Action != "drop" {
		t.Errorf("feed drop: %+v", e)
	}
	e, _ = parseLogLine("fwos bl-auto ban: IN=ens18 OUT=ens19 SRC=198.51.100.50 DST=10.255.1.2 PROTO=TCP DPT=1020 ")
	if e.Rule != "bl-auto" || e.Action != "ban" || e.Chain != "blocklist" {
		t.Errorf("auto ban: %+v", e)
	}
}

func TestWireGuardPages(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]

	page = body(t)(cl.Get(ts.URL + "/wireguard"))
	for _, want := range []string{"vpn.example.com:51820", "Belum ada peer", "10.99.0.2/32",
		"set protocols static route 10.99.0.0/24 next-hop", "destination port '51820'"} {
		if !strings.Contains(page, want) {
			t.Errorf("wireguard page missing %q", want)
		}
	}

	page = body(t)(cl.PostForm(ts.URL+"/wireguard/peers/add", url.Values{"csrf": {csrf}, "name": {"hp-budi"}, "mode": {"generate"}, "keepalive": {"0"}}))
	for _, want := range []string{"<svg class=\"qr\"", "PrivateKey = ", "Address = 10.99.0.2/32", "PresharedKey = ", "Endpoint = vpn.example.com:51820", "tidak akan ditampilkan lagi"} {
		if !strings.Contains(page, want) {
			t.Errorf("peer page missing %q", want)
		}
	}
	privLine := page[strings.Index(page, "PrivateKey = "):]
	privLine = privLine[:strings.Index(privLine, "\n")]
	cand, _ := config.Load(a.CandidatePath())
	if len(cand.WireGuard.Peers) != 1 || cand.WireGuard.Peers[0].Name != "hp-budi" {
		t.Fatalf("peer not in candidate: %+v", cand.WireGuard.Peers)
	}
	raw, _ := os.ReadFile(a.CandidatePath())
	if strings.Contains(string(raw), strings.TrimPrefix(privLine, "PrivateKey = ")) {
		t.Error("client private key must not be stored in config.yaml")
	}

	_, pub, _ := wireguard.GenerateKey()
	page = body(t)(cl.PostForm(ts.URL+"/wireguard/peers/add", url.Values{"csrf": {csrf}, "name": {"laptop"}, "mode": {"own"}, "public_key": {pub}, "full_tunnel": {"on"}}))
	if strings.Contains(page, "<svg class=\"qr\"") || !strings.Contains(page, "AllowedIPs = 0.0.0.0/0, ::/0") || !strings.Contains(page, "Address = 10.99.0.3/32") {
		t.Errorf("own-key full-tunnel peer page wrong")
	}
	page = body(t)(cl.PostForm(ts.URL+"/wireguard/peers/add", url.Values{"csrf": {csrf}, "name": {"bad"}, "mode": {"own"}, "public_key": {"nope"}}))
	if !strings.Contains(page, "public key tidak valid") {
		t.Error("invalid public key accepted")
	}
	page = body(t)(cl.PostForm(ts.URL+"/wireguard/peers/add", url.Values{"csrf": {csrf}, "name": {"hp-budi"}, "mode": {"generate"}}))
	if !strings.Contains(page, "name invalid or duplicated") {
		t.Error("duplicate peer name accepted")
	}

	page = body(t)(cl.PostForm(ts.URL+"/wireguard/peers/laptop/delete", url.Values{"csrf": {csrf}}))
	if !strings.Contains(page, "Tersimpan") || strings.Contains(page, "<b>laptop</b>") {
		t.Error("delete peer failed")
	}
	page = body(t)(cl.Get(ts.URL + "/wireguard"))
	if !strings.Contains(page, "belum diterapkan") {
		t.Error("unapplied peer should be marked")
	}
}

func TestQRSVG(t *testing.T) {
	svg, err := qrSVG(strings.Repeat("[Interface]\nPrivateKey = x\n", 12))
	if err != nil || !strings.HasPrefix(string(svg), "<svg class=\"qr\"") || !strings.Contains(string(svg), "h1v1h-1z") {
		t.Fatalf("qr: %v %.80s", err, svg)
	}
}

func TestIDSPages(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]

	page = body(t)(cl.Get(ts.URL + "/ids"))
	if !strings.Contains(page, "IDS belum aktif") || !strings.Contains(page, "650 MB RAM") {
		t.Error("disabled IDS page should explain RAM needs and setup")
	}

	c, _ := config.Load(a.RunningPath())
	c.IDS.Enabled = true
	c.Save(a.RunningPath())
	os.WriteFile(filepath.Join(a.Root, "eve.json"), []byte(
		`{"timestamp":"2026-12-16T12:29:01.100000+0000","event_type":"alert","src_ip":"198.51.100.9","src_port":51234,"dest_ip":"10.10.0.5","dest_port":445,"proto":"TCP","alert":{"action":"blocked","signature_id":2024217,"signature":"ET EXPLOIT Possible ETERNALBLUE","category":"Attempted Administrator Privilege Gain","severity":1}}`+"\n"+
			`{"timestamp":"2026-12-16T12:29:02.000000+0000","event_type":"stats","stats":{"uptime":60,"decoder":{"pkts":1234},"detect":{"alert":1},"ips":{"blocked":7}}}`+"\n"), 0o644)
	page = body(t)(cl.Get(ts.URL + "/ids"))
	for _, want := range []string{"mode ips", "zona core", `id="alert-body"`, "Perbarui rule sekarang", "/static/ids.js"} {
		if !strings.Contains(page, want) {
			t.Errorf("ids page missing %q", want)
		}
	}

	var res struct {
		Cursor string `json:"cursor"`
		Alerts []struct {
			SID    int    `json:"sid"`
			Action string `json:"action"`
			Dpt    int    `json:"dpt"`
		} `json:"alerts"`
		Stats struct {
			Packets, Blocked uint64
		} `json:"stats"`
	}
	json.Unmarshal([]byte(body(t)(cl.Get(ts.URL+"/api/ids/alerts"))), &res)
	if len(res.Alerts) != 1 || res.Alerts[0].SID != 2024217 || res.Alerts[0].Action != "blocked" || res.Stats.Blocked != 7 || res.Cursor == "" {
		t.Errorf("alerts api: %+v", res)
	}
	json.Unmarshal([]byte(body(t)(cl.Get(ts.URL+"/api/ids/alerts?after="+url.QueryEscape(res.Cursor)))), &res)
	if len(res.Alerts) != 0 {
		t.Error("cursor should return only new alerts")
	}

	if got := body(t)(cl.PostForm(ts.URL+"/api/ids/disable", url.Values{"csrf": {csrf}, "sid": {"2024217"}, "note": {"ET EXPLOIT Possible ETERNALBLUE"}})); !strings.Contains(got, `"ok":true`) {
		t.Fatalf("disable: %s", got)
	}
	if r, _ := cl.PostForm(ts.URL+"/api/ids/disable", url.Values{"sid": {"1"}}); r.StatusCode != 403 {
		t.Error("disable without CSRF must be forbidden")
	}
	page = body(t)(cl.Get(ts.URL + "/ids"))
	if !strings.Contains(page, "<code>2024217</code>") {
		t.Error("disabled SID not listed")
	}
	page = body(t)(cl.PostForm(ts.URL+"/ids/enable", url.Values{"csrf": {csrf}, "sid": {"2024217"}}))
	if !strings.Contains(page, "diaktifkan lagi") {
		t.Error("enable SID failed")
	}
}
