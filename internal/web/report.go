package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"fwos/internal/config"
	"fwos/internal/notify"
)

// report is one period's summary for the Laporan page and the daily
// notification.
type report struct {
	From, To   time.Time
	Period     string
	Host       string
	Traffic    []trafficTotal
	Counters   map[string]uint64
	TopSources []kv
	TopPorts   []kv
	IDS        reportIDS
	Events     []notify.Event
	EventsBy   map[string]int
	Offenders  []offender
	DNS        dnsStats
	HasDNS     bool
}

type trafficTotal struct {
	Name   string
	Rx, Tx uint64
}

type reportIDS struct {
	Total, High, Blocked int
	TopSig, TopSrc       []kv
}

func (r report) Drops() uint64 {
	return r.Counters["default-input"] + r.Counters["default-forward"]
}

func (r report) DDoS() uint64 {
	var n uint64
	for _, k := range ddosKinds {
		n += r.Counters[k.ID]
	}
	return n
}

func (r report) Blocklist() uint64 {
	return r.Counters["bl-feed"] + r.Counters["bl-manual"] + r.Counters["bl-auto"]
}

// Text is the plain-text version sent as the daily report.
func (r report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Ringkasan %s – %s\n\n", r.From.Format("02/01 15:04"), r.To.Format("02/01 15:04"))
	b.WriteString("Trafik:\n")
	for _, t := range r.Traffic {
		fmt.Fprintf(&b, "  %-12s masuk %s, keluar %s\n", t.Name, humanBytes(t.Rx), humanBytes(t.Tx))
	}
	fmt.Fprintf(&b, "\nDi-drop kebijakan default: %d paket\nAnti-DDoS menahan: %d paket\nBlocklist: %d paket\nGeo-IP: %d masuk, %d keluar\n",
		r.Drops(), r.DDoS(), r.Blocklist(), r.Counters["geoip-in"], r.Counters["geoip-out"])
	fmt.Fprintf(&b, "Alert IDS: %d (tinggi %d, diblokir %d)\n", r.IDS.Total, r.IDS.High, r.IDS.Blocked)
	if len(r.TopSources) > 0 {
		b.WriteString("\nSumber paling banyak di-drop:\n")
		for _, s := range r.TopSources[:min(5, len(r.TopSources))] {
			fmt.Fprintf(&b, "  %s (%d)\n", s.Key, s.N)
		}
	}
	if len(r.EventsBy) > 0 {
		b.WriteString("\nKejadian:")
		for _, k := range config.NotifyKinds {
			if n := r.EventsBy[k]; n > 0 {
				fmt.Fprintf(&b, " %s %d,", k, n)
			}
		}
		b.WriteString("\n")
	}
	return strings.TrimSuffix(b.String(), ",\n") + "\n"
}

var periods = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

func (s *Server) buildReport(c *config.Config, d time.Duration, now time.Time) report {
	r := report{From: now.Add(-d), To: now, Host: c.System.Hostname, Counters: map[string]uint64{}, EventsBy: map[string]int{}}
	// Daily totals: the days overlapping the period.
	s.stats.mu.Lock()
	rx, tx := map[string]uint64{}, map[string]uint64{}
	for day, t := range s.stats.Days {
		dt, err := time.ParseInLocation("2006-01-02", day, now.Location())
		if err != nil || dt.Add(24*time.Hour).Before(r.From) || dt.After(now) {
			continue
		}
		for k, v := range t.Rx {
			rx[k] += v
		}
		for k, v := range t.Tx {
			tx[k] += v
		}
		for k, v := range t.Counters {
			r.Counters[k] += v
		}
	}
	s.stats.mu.Unlock()
	for _, i := range c.Interfaces {
		r.Traffic = append(r.Traffic, trafficTotal{i.Name, rx[i.Name], tx[i.Name]})
	}
	// Dropped traffic from the kernel log.
	srcs, ports := map[string]int{}, map[string]int{}
	for _, l := range s.kernelLog(r.From) {
		if e, ok := parseLogLine(l); ok && e.Action == "drop" {
			srcs[e.Src]++
			if e.DPort != "" {
				ports[e.Proto+"/"+e.DPort]++
			}
		}
	}
	r.TopSources, r.TopPorts = top(srcs, 10), top(ports, 10)
	// IDS alerts in the period.
	if c.IDS.Enabled {
		if alerts, _, _, err := s.ids.ReadAlerts(""); err == nil {
			sig, src := map[string]int{}, map[string]int{}
			for _, a := range alerts {
				if time.UnixMilli(a.Time).Before(r.From) {
					continue
				}
				r.IDS.Total++
				if a.Severity == 1 {
					r.IDS.High++
				}
				if a.Action == "blocked" {
					r.IDS.Blocked++
				}
				sig[a.Signature]++
				src[a.Src]++
			}
			r.IDS.TopSig, r.IDS.TopSrc = top(sig, 10), top(src, 10)
		}
	}
	for _, e := range s.notify.History() {
		if e.Time.Before(r.From) || e.Kind == "test" {
			continue
		}
		r.Events = append(r.Events, e)
		r.EventsBy[e.Kind]++
	}
	sort.SliceStable(r.Events, func(i, j int) bool { return r.Events[i].Time.After(r.Events[j].Time) })
	if len(r.Events) > 100 {
		r.Events = r.Events[:100]
	}
	r.Offenders = s.ddosOffenders()
	if len(r.Offenders) > 10 {
		r.Offenders = r.Offenders[:10]
	}
	if c.DNS.QueryLog && d <= 24*time.Hour {
		r.DNS, r.HasDNS = s.parseDNSLog(s.unitLog("fwos-dns", "-24h")), true
	}
	return r
}

func (s *Server) reportPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	run, _ := s.running()
	if run == nil {
		run = c
	}
	p := r.URL.Query().Get("period")
	d, ok := periods[p]
	if !ok {
		p, d = "24h", periods["24h"]
	}
	rep := s.buildReport(run, d, time.Now())
	rep.Period = p
	s.render(w, r, "report", c, rep)
}
