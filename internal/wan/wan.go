// Package wan watches the internet gateways of wan.gateways and points
// the default route at the healthy ones: the best by priority in failover
// mode, all of them (multipath, by weight) in balance mode.
//
// networkd installs one default route per gateway with metric
// render.WANMetricBase+priority as a fallback; the monitor's own route has
// the lower metric render.WANMetric, so it wins while the monitor runs and
// the fallback order applies if it stops. The route is re-asserted every
// round, which also undoes networkd removing it on a reload.
package wan

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
)

// GatewayState is what the monitor knows about one gateway.
type GatewayState struct {
	Name      string        `json:"name"`
	Interface string        `json:"interface"`
	Dev       string        `json:"dev"`
	Via       string        `json:"via"`
	Monitor   string        `json:"monitor"`
	Priority  int           `json:"priority"`
	Weight    int           `json:"weight"`
	Backup    bool          `json:"backup,omitempty"`
	Disabled  bool          `json:"disabled,omitempty"`
	Up        bool          `json:"up"`
	Checked   bool          `json:"checked"` // at least one probe done
	Active    bool          `json:"active"`  // carries the default route now
	RTT       time.Duration `json:"rtt"`
	Loss      int           `json:"loss"` // percent over the last probes
	Since     time.Time     `json:"since"`
	LastError string        `json:"last_error,omitempty"`
	fails     int
	oks       int
	history   []bool
}

type Event struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// State is the monitor's view, also written to StatePath for fwctl.
type State struct {
	Mode     string         `json:"mode"`
	Gateways []GatewayState `json:"gateways"`
	Route    string         `json:"route"` // the default route the monitor installed, "" = fallback
	Events   []Event        `json:"events"`
	Updated  time.Time      `json:"updated"`
}

const historyLen = 20

// StatePath is where the monitor publishes its state for fwctl.
const StatePath = "/run/fwos/wan.json"

type Monitor struct {
	// Config returns the running config.
	Config func() (*config.Config, error)
	// Probe pings target out of dev and returns the round trip time.
	Probe func(ctx context.Context, dev string, target netip.Addr, timeout time.Duration) (time.Duration, error)
	// Run executes a command (ip route ...).
	Run       func(name string, args ...string) error
	StatePath string
	Now       func() time.Time
	// OnEvent is told about state changes (level "critical" when a
	// gateway goes down or none is left, "info" otherwise).
	OnEvent func(level, text string)

	mu    sync.Mutex
	state State
	gws   map[string]*GatewayState
	route string
}

func New(cfg func() (*config.Config, error), statePath string) *Monitor {
	return &Monitor{Config: cfg, Probe: Ping, Run: run, StatePath: statePath, Now: time.Now, gws: map[string]*GatewayState{}}
}

// Status returns a copy of the current state.
func (m *Monitor) Status() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.state
	st.Gateways = slices.Clone(st.Gateways)
	st.Events = slices.Clone(st.Events)
	return st
}

// Loop runs rounds until ctx ends.
func (m *Monitor) Loop(ctx context.Context) {
	for {
		interval := 5 * time.Second
		if c, err := m.Config(); err == nil && c.WAN.Interval > 0 {
			interval = time.Duration(c.WAN.Interval) * time.Second
		}
		m.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// Round probes every gateway once and updates the default route.
func (m *Monitor) Round(ctx context.Context) {
	c, err := m.Config()
	if err != nil {
		return
	}
	w := c.WAN
	if !w.Active() {
		m.mu.Lock()
		had := m.route != ""
		m.gws, m.state = map[string]*GatewayState{}, State{Updated: m.Now()}
		m.mu.Unlock()
		if had {
			m.Run("ip", "route", "del", "default", "metric", fmt.Sprint(render.WANMetric))
			m.mu.Lock()
			m.route = ""
			m.mu.Unlock()
		}
		return
	}
	timeout := min(2*time.Second, time.Duration(w.Interval)*time.Second)

	type result struct {
		rtt time.Duration
		err error
	}
	results := make([]result, len(w.Gateways))
	var wg sync.WaitGroup
	for i, g := range w.Gateways {
		iface := c.Iface(g.Interface)
		mon, err := netip.ParseAddr(g.Monitor)
		if g.Disabled || iface == nil || err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			rtt, err := m.Probe(ctx, iface.Device(), mon, timeout)
			results[i] = result{rtt, err}
		}()
	}
	wg.Wait()

	m.mu.Lock()
	now := m.Now()
	seen := map[string]bool{}
	var list []GatewayState
	for i, g := range w.Gateways {
		seen[g.Name] = true
		st := m.gws[g.Name]
		if st == nil {
			st = &GatewayState{Name: g.Name, Since: now}
			m.gws[g.Name] = st
		}
		st.Interface, st.Via, st.Monitor, st.Priority, st.Weight, st.Backup, st.Disabled = g.Interface, g.Via, g.Monitor, g.Priority, g.Weight, g.Backup, g.Disabled
		if iface := c.Iface(g.Interface); iface != nil {
			st.Dev = iface.Device()
		}
		if g.Disabled {
			st.Up, st.Checked, st.fails, st.oks, st.history = false, false, 0, 0, nil
			list = append(list, *st)
			continue
		}
		res := results[i]
		ok := res.err == nil
		st.history = append(st.history, ok)
		if len(st.history) > historyLen {
			st.history = st.history[1:]
		}
		lost := 0
		for _, h := range st.history {
			if !h {
				lost++
			}
		}
		st.Loss = lost * 100 / len(st.history)
		if ok {
			st.RTT, st.LastError = res.rtt, ""
			st.oks, st.fails = st.oks+1, 0
		} else {
			st.LastError = res.err.Error()
			st.fails, st.oks = st.fails+1, 0
		}
		switch {
		case !st.Checked:
			// First result decides, so a dead link is not used at start.
			st.Checked, st.Up, st.Since = true, ok, now
			if !ok {
				m.event(now, "%s (%s) tidak merespons sejak monitor mulai: %s", g.Name, g.Via, st.LastError)
			}
		case st.Up && st.fails >= w.DownAfter:
			st.Up, st.Since = false, now
			m.event(now, "%s DOWN: %d probe ke %s gagal berturut-turut (%s)", g.Name, st.fails, g.Monitor, st.LastError)
			m.notify("critical", fmt.Sprintf("Gateway %s DOWN (%s tidak merespons: %s)", g.Name, g.Monitor, st.LastError))
		case !st.Up && st.oks >= 2:
			st.Up, st.Since = true, now
			m.event(now, "%s UP lagi (%s)", g.Name, st.RTT.Round(time.Millisecond))
			m.notify("info", fmt.Sprintf("Gateway %s UP lagi", g.Name))
		}
		list = append(list, *st)
	}
	for name := range m.gws {
		if !seen[name] {
			delete(m.gws, name)
		}
	}

	// Pick the gateways for the default route.
	var healthy []GatewayState
	for _, g := range list {
		if g.Up && !g.Disabled && g.Dev != "" {
			healthy = append(healthy, g)
		}
	}
	sort.SliceStable(healthy, func(i, j int) bool { return healthy[i].Priority < healthy[j].Priority })
	switch {
	case w.Mode != "balance" && len(healthy) > 1:
		healthy = healthy[:1]
	case w.Mode == "balance":
		// Backup gateways only while no other gateway is up.
		var main []GatewayState
		for _, g := range healthy {
			if !g.Backup {
				main = append(main, g)
			}
		}
		if len(main) > 0 {
			healthy = main
		}
	}
	active := map[string]bool{}
	var args []string
	desc := []string{}
	switch len(healthy) {
	case 0:
	case 1:
		g := healthy[0]
		args = []string{"route", "replace", "default", "via", g.Via, "dev", g.Dev, "metric", fmt.Sprint(render.WANMetric)}
		desc = append(desc, g.Name)
		active[g.Name] = true
	default:
		args = []string{"route", "replace", "default", "metric", fmt.Sprint(render.WANMetric)}
		for _, g := range healthy {
			args = append(args, "nexthop", "via", g.Via, "dev", g.Dev, "weight", fmt.Sprint(g.Weight))
			desc = append(desc, fmt.Sprintf("%s (bobot %d)", g.Name, g.Weight))
			active[g.Name] = true
		}
	}
	route := strings.Join(desc, " + ")
	prev := m.route
	m.mu.Unlock()

	// Policy-routing tables follow their gateway's health: without a
	// route a policy's traffic falls through to the default route
	// (strict policies use the other table, which networkd keeps).
	for i, g := range list {
		if g.Disabled || g.Dev == "" || !g.Checked {
			continue
		}
		table := fmt.Sprint(config.PBRTable + i)
		if g.Up {
			m.Run("ip", "route", "replace", "default", "via", g.Via, "dev", g.Dev, "table", table)
		} else {
			m.Run("ip", "route", "del", "default", "table", table)
		}
	}

	var err2 error
	if args != nil {
		err2 = m.Run("ip", args...)
	} else if prev != "" {
		m.Run("ip", "route", "del", "default", "metric", fmt.Sprint(render.WANMetric))
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err2 != nil {
		m.event(now, "gagal memasang route default: %v", err2)
		route = ""
	}
	if route != prev {
		switch {
		case route == "":
			m.event(now, "tidak ada gateway sehat: memakai route cadangan menurut prioritas")
			m.notify("critical", "Semua gateway internet DOWN")
		default:
			m.event(now, "route default lewat %s", route)
			if prev != "" {
				m.notify("warning", "Internet sekarang lewat "+route)
			}
		}
	}
	m.route = route
	for i := range list {
		list[i].Active = active[list[i].Name]
		if st := m.gws[list[i].Name]; st != nil {
			st.Active = list[i].Active
		}
	}
	m.state.Mode, m.state.Gateways, m.state.Route, m.state.Updated = w.Mode, list, route, now
	m.save()
}

func (m *Monitor) event(t time.Time, format string, a ...any) {
	text := fmt.Sprintf(format, a...)
	log.Printf("wan: %s", text)
	m.state.Events = append([]Event{{t, text}}, m.state.Events...)
	if len(m.state.Events) > 50 {
		m.state.Events = m.state.Events[:50]
	}
}

func (m *Monitor) save() {
	if m.StatePath == "" {
		return
	}
	b, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return
	}
	os.MkdirAll(filepath.Dir(m.StatePath), 0o755)
	tmp := m.StatePath + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		os.Rename(tmp, m.StatePath)
	}
}

// LoadState reads the state file written by a running monitor.
func LoadState(path string) (State, error) {
	var st State
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, &st)
}

// notify calls OnEvent outside the lock-sensitive paths' callers' locks.
func (m *Monitor) notify(level, text string) {
	if m.OnEvent != nil {
		go m.OnEvent(level, text)
	}
}
