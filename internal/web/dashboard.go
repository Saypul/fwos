package web

import (
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"fwos/internal/config"
	"fwos/internal/wireguard"
)

type dashRow struct {
	config.Interface
	Status ifaceStatus
}

// sysInfo is what the dashboard reads from /proc.
type sysInfo struct {
	Uptime              string
	Load                float64 // 1-minute load average
	CPUs                int
	LoadPct             int // load per CPU, capped at 100
	MemUsedMB, MemTotMB int
	MemPct              int
}

func readSysInfo() sysInfo {
	si := sysInfo{CPUs: runtime.NumCPU()}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f, err := strconv.ParseFloat(strings.Fields(string(b))[0], 64); err == nil {
			si.Uptime = humanUptime(time.Duration(f) * time.Second)
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f, err := strconv.ParseFloat(strings.Fields(string(b))[0], 64); err == nil {
			si.Load = f
			si.LoadPct = min(100, int(f/float64(si.CPUs)*100+0.5))
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, avail int
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "MemTotal:":
				total, _ = strconv.Atoi(f[1])
			case "MemAvailable:":
				avail, _ = strconv.Atoi(f[1])
			}
		}
		if total > 0 {
			si.MemTotMB, si.MemUsedMB = total/1024, (total-avail)/1024
			si.MemPct = (total - avail) * 100 / total
		}
	}
	return si
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var devs []string
	for _, i := range c.Interfaces {
		devs = append(devs, i.Device())
	}
	st := interfaceStatus(devs)
	rows := make([]dashRow, len(c.Interfaces))
	up := 0
	for i, iface := range c.Interfaces {
		rows[i] = dashRow{iface, st[i]}
		if st[i].Up {
			up++
		}
	}
	rules := 0
	for _, rule := range c.Rules {
		if !rule.Disabled {
			rules++
		}
	}
	run, _ := s.running()
	if run == nil {
		run = c
	}
	// VPN and IDS as they run, not as edited.
	vpn := map[string]any{"Enabled": run.WireGuard.Enabled}
	if run.WireGuard.Enabled {
		live := wireguard.Status()
		peers, online := 0, 0
		for _, p := range run.WireGuard.Peers {
			if p.Disabled {
				continue
			}
			peers++
			if live[p.PublicKey].Online() {
				online++
			}
		}
		vpn["Peers"], vpn["Online"] = peers, online
	}
	ids := map[string]any{"Enabled": run.IDS.Enabled, "Mode": run.IDS.Mode}
	if run.IDS.Enabled {
		ist := s.ids.Status(r.Context())
		ids["Active"], ids["Rules"] = ist.Active, ist.Rules
	}
	bl := s.bl.Status()
	cnt := ruleCounters()
	today := s.stats.today(time.Now().Format("2006-01-02"), cnt)
	var ddosDrops uint64
	for _, k := range ddosKinds {
		ddosDrops += today[k.ID]
	}
	ctCount, ctMax := conntrackUsage()
	ctPct := 0
	if ctMax > 0 {
		ctPct = min(100, ctCount*100/ctMax)
	}
	s.render(w, r, "dashboard", c, map[string]any{
		"Sys": readSysInfo(), "Interfaces": rows, "Up": up, "Rules": rules,
		"DropIn": cnt["default-input"], "DropFwd": cnt["default-forward"],
		"Manual": len(bl.Manual), "Domains": len(bl.Domains), "Bans": len(s.bl.AutoBans()),
		"BlockActive": run.Blocklist.Active(), "FeedDrops": cnt["bl-feed"].Packets,
		"VPN": vpn, "IDS": ids, "Routes": run.Routes,
		"DDoS": run.DDoS, "DDoSDrops": ddosDrops, "Attackers": len(s.ddosOffenders()),
		"CtCount": ctCount, "CtMax": ctMax, "CtPct": ctPct,
	})
}
