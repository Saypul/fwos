package web

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// emit records an event and sends it out if notifications want it.
func (s *Server) emit(kind, level, key, title, text string) {
	if s.notify != nil {
		s.notify.Emit(kind, level, key, title, text)
	}
}

// watchState is what alertLoop compares between rounds.
type watchState struct {
	idsCursor  string
	ddos       uint64
	bans       int // -1 until the first round
	ifaceUp    map[string]bool
	highCPU    int // rounds in a row above the threshold
	alertsSeen bool
	lastReport string // day the daily report went out
	haSeen     time.Time
}

const watchEvery = 30 * time.Second

// alertLoop turns state changes into events: IDS alerts, attacks, bans,
// load, memory, disk, interfaces and the connection table.
func (s *Server) alertLoop() {
	st := &watchState{ifaceUp: map[string]bool{}, bans: -1}
	for {
		s.watchRound(st, time.Now())
		time.Sleep(watchEvery)
	}
}

func (s *Server) watchRound(st *watchState, now time.Time) {
	c, err := s.running()
	if err != nil {
		return
	}
	// IDS: high-severity alerts (severity 1) are critical, the rest only
	// get recorded through the daily report.
	if c.IDS.Enabled {
		alerts, _, next, err := s.ids.ReadAlerts(st.idsCursor)
		if err == nil {
			if st.alertsSeen {
				for _, a := range alerts {
					if a.Severity == 1 {
						verb := "terdeteksi"
						if a.Action == "blocked" {
							verb = "diblokir"
						}
						s.emit("ids", "critical", fmt.Sprintf("ids:%d:%s", a.SID, a.Src), "Serangan "+verb+": "+a.Signature,
							fmt.Sprintf("%s:%d → %s:%d (%s), SID %d", a.Src, a.SrcPort, a.Dst, a.DstPort, a.Proto, a.SID))
					}
				}
			}
			st.idsCursor, st.alertsSeen = next, true
		}
	}
	// Anti-DDoS: a burst of drops or new bans.
	cnt := ruleCounters()
	var ddos uint64
	for _, k := range ddosKinds {
		ddos += cnt[k.ID].Packets
	}
	if c.DDoS.Active() && st.ddos > 0 && ddos > st.ddos {
		if d := ddos - st.ddos; d > 5000 {
			top := ""
			if offs := s.ddosOffenders(); len(offs) > 0 {
				top = fmt.Sprintf(" Sumber teratas: %s (%d paket).", offs[0].Addr, offs[0].Packets)
			}
			s.emit("ddos", "critical", "ddos-burst", "Serangan DDoS ditahan", fmt.Sprintf("%d paket ditahan dalam %s terakhir.%s", d, watchEvery, top))
		}
	}
	st.ddos = ddos // also after a ruleset reload restarted the counters
	bans := len(s.bl.AutoBans())
	if st.bans >= 0 && bans > st.bans {
		s.emit("ddos", "warning", "bans", "IP baru di-ban otomatis", fmt.Sprintf("%d alamat sedang di-ban (sebelumnya %d).", bans, st.bans))
	}
	st.bans = bans

	// System health.
	si := readSysInfo()
	if si.LoadPct >= 90 {
		st.highCPU++
		if st.highCPU == 10 { // 5 minutes
			s.emit("system", "warning", "cpu", "Beban CPU tinggi", fmt.Sprintf("Beban %d%% selama 5 menit (load %.2f, %d vCPU).", si.LoadPct, si.Load, si.CPUs))
		}
	} else {
		st.highCPU = 0
	}
	if si.MemPct >= 92 {
		s.emit("system", "warning", "mem", "Memori hampir habis", fmt.Sprintf("%d%% terpakai (%d / %d MB).", si.MemPct, si.MemUsedMB, si.MemTotMB))
	}
	if pct, free := diskUse("/"); pct >= 90 {
		s.emit("system", "warning", "disk", "Disk hampir penuh", fmt.Sprintf("%d%% terpakai, sisa %d MB.", pct, free>>20))
	}
	if n, max := conntrackUsage(); max > 0 && n*100/max >= 90 {
		s.emit("system", "critical", "conntrack", "Tabel koneksi hampir penuh", fmt.Sprintf("%d dari %d koneksi; koneksi baru bisa ditolak. Perbesar di Anti-DDoS.", n, max))
	}
	var devs []string
	for _, i := range c.Interfaces {
		devs = append(devs, i.Device())
	}
	for i, ist := range interfaceStatus(devs) {
		name := c.Interfaces[i].Name
		prev, known := st.ifaceUp[name]
		if known && prev != ist.Up {
			if ist.Up {
				s.emit("system", "info", "if:"+name, "Interface "+name+" up lagi", ist.Dev)
			} else {
				s.emit("system", "critical", "if:"+name, "Interface "+name+" down", "Link "+ist.Dev+" terputus.")
			}
		}
		st.ifaceUp[name] = ist.Up
	}

	// HA transitions (written by fwctl ha-notify).
	if c.HA.Enabled {
		if hs := readHAState(s.haStatePath); hs.State != "" && !hs.Time.Equal(st.haSeen) {
			if !st.haSeen.IsZero() {
				level := "warning"
				if hs.State == "FAULT" {
					level = "critical"
				}
				s.emit("ha", level, "", "HA: node ini sekarang "+hs.State, "Peran "+c.HA.Role+", peer "+c.HA.Peer+".")
			}
			st.haSeen = hs.Time
		}
	}

	// Daily report.
	if c.Notify.DailyReport && now.Hour() == c.Notify.ReportHour && st.lastReport != now.Format("2006-01-02") {
		st.lastReport = now.Format("2006-01-02")
		rep := s.buildReport(c, 24*time.Hour, now)
		s.emit("system", "critical", "daily-report", "Laporan harian "+now.Format("02/01/2006"), rep.Text())
	}
}

func diskUse(path string) (pct int, free uint64) {
	var fs syscall.Statfs_t
	if syscall.Statfs(path, &fs) != nil || fs.Blocks == 0 {
		return 0, 0
	}
	free = fs.Bavail * uint64(fs.Bsize)
	used := (fs.Blocks - fs.Bfree) * uint64(fs.Bsize)
	total := used + free
	if total == 0 {
		return 0, free
	}
	return int(used * 100 / total), free
}

// syslogLoop forwards the journal to the configured syslog servers.
func (s *Server) syslogLoop() {
	s.syslog.Run(context.Background())
}

// dailyStats accumulates per-day totals for reports beyond the 24-hour
// graphs: interface bytes and firewall counters.
type dailyStats struct {
	mu   sync.Mutex
	path string
	Days map[string]*dayTotals `json:"days"`
	last map[string]uint64
}

type dayTotals struct {
	Rx, Tx   map[string]uint64 // per interface name
	Counters map[string]uint64 // per rule comment id
}

var reportCounters = []string{"default-input", "default-forward", "bl-feed", "bl-manual", "bl-auto", "geoip-in", "geoip-out",
	"ddos-syn", "ddos-svc", "ddos-conn", "ddos-udp", "ddos-icmp", "ddos-badtcp", "ddos-bogon", "ddos-spoof", "ddos-ban", "blockpage", "dns-force"}

func (d *dailyStats) day(k string) *dayTotals {
	t := d.Days[k]
	if t == nil {
		t = &dayTotals{Rx: map[string]uint64{}, Tx: map[string]uint64{}, Counters: map[string]uint64{}}
		d.Days[k] = t
	}
	return t
}

// add records the growth of a monotonic counter since the last sample
// (a smaller value means it restarted, so all of it is new).
func (d *dailyStats) add(m map[string]uint64, key, id string, v uint64) {
	prev, ok := d.last[id]
	d.last[id] = v
	if !ok {
		return
	}
	if v >= prev {
		m[key] += v - prev
	} else {
		m[key] += v
	}
}

// today returns the day's totals of the report counters: what the samples
// stored plus what the live counters gained since the last sample. Unlike
// the live counters these survive the reset of every apply.
func (d *dailyStats) today(day string, live map[string]counter) map[string]uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string]uint64{}
	if t := d.Days[day]; t != nil {
		for k, v := range t.Counters {
			out[k] = v
		}
	}
	for _, id := range reportCounters {
		prev, ok := d.last["c:"+id]
		if !ok {
			continue
		}
		if v := live[id].Packets; v >= prev {
			out[id] += v - prev
		} else {
			out[id] += v
		}
	}
	return out
}

// rulesetLoaded is when the live counters started: the last time the
// ruleset was installed (apply, rollback) or the firewall booted.
func (s *Server) rulesetLoaded() time.Time {
	var t time.Time
	if fi, err := os.Stat(filepath.Join(s.a.Root, "etc/fwos/nftables.nft")); err == nil {
		t = fi.ModTime()
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if up, err := strconv.ParseFloat(f[0], 64); err == nil {
				if boot := time.Now().Add(-time.Duration(up * float64(time.Second))); boot.After(t) {
					t = boot
				}
			}
		}
	}
	return t
}

// sinceLabel names a moment for "since …" notes: the time today, the date
// otherwise.
func sinceLabel(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	if y, m, d := t.Date(); y == time.Now().Year() && m == time.Now().Month() && d == time.Now().Day() {
		return t.Format("15:04")
	}
	return t.Format("02/01 15:04")
}

func (s *Server) statsLoop() {
	for {
		s.collectStats(time.Now())
		time.Sleep(5 * time.Minute)
	}
}

func (s *Server) collectStats(now time.Time) {
	c, err := s.running()
	if err != nil {
		return
	}
	d := s.stats
	d.mu.Lock()
	defer d.mu.Unlock()
	t := d.day(now.Format("2006-01-02"))
	for _, i := range c.Interfaces {
		d.add(t.Rx, i.Name, "rx:"+i.Device(), readStat(i.Device(), "rx_bytes"))
		d.add(t.Tx, i.Name, "tx:"+i.Device(), readStat(i.Device(), "tx_bytes"))
	}
	cnt := ruleCounters()
	for _, id := range reportCounters {
		d.add(t.Counters, id, "c:"+id, cnt[id].Packets)
	}
	cut := now.AddDate(0, 0, -31).Format("2006-01-02")
	for k := range d.Days {
		if k < cut {
			delete(d.Days, k)
		}
	}
	d.saveLocked()
}

func (d *dailyStats) saveLocked() {
	b, err := jsonMarshal(d.Days)
	if err != nil {
		return
	}
	os.MkdirAll(filepath.Dir(d.path), 0o700)
	tmp := d.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, d.path)
	}
}

func loadDailyStats(path string) *dailyStats {
	d := &dailyStats{path: path, Days: map[string]*dayTotals{}, last: map[string]uint64{}}
	if b, err := os.ReadFile(path); err == nil {
		jsonUnmarshal(b, &d.Days)
	}
	return d
}

// journalSince reads kernel firewall log lines of a period for the report.
func journalSince(since time.Time) []string {
	out, err := execOutput("journalctl", "-k", "--since", since.Format("2006-01-02 15:04:05"), "-o", "cat", "--no-pager", "-n", "200000", "--grep", "^fwos ")
	if err != nil {
		return nil
	}
	return strings.Split(string(out), "\n")
}
