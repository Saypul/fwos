package web

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"fwos/internal/blocklist"
	"fwos/internal/config"
	"fwos/internal/render"
)

// DHCP, DNS (resolver and filter) and NTP pages.

// dnsLoop keeps the DNS filter in line with the running config and
// refreshes its lists when they are due.
func (s *Server) dnsLoop() {
	for {
		if c, err := config.Load(s.a.RunningPath()); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			if err := s.dnsf.Sync(ctx, c, false); err != nil {
				log.Printf("dns filter: %v", err)
				s.emit("lists", "warning", "dnsfilter", "Daftar filter DNS gagal diperbarui", err.Error())
			}
			cancel()
		}
		time.Sleep(time.Minute)
	}
}

type lease struct {
	Expires time.Time
	MAC, IP string
	Name    string
	Static  bool
}

// leases reads dnsmasq's lease file ("expiry mac ip name clientid").
func (s *Server) leases(c *config.Config) []lease {
	f, err := os.Open(filepath.Join(s.a.Root, render.DHCPLeases))
	if err != nil {
		return nil
	}
	defer f.Close()
	static := map[string]bool{}
	for _, srv := range c.DHCP.Servers {
		for _, h := range srv.Static {
			static[strings.ToLower(h.MAC)] = true
		}
	}
	var out []lease
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 4 {
			continue
		}
		exp, _ := strconv.ParseInt(p[0], 10, 64)
		l := lease{MAC: p[1], IP: p[2], Name: p[3], Static: static[strings.ToLower(p[1])]}
		if l.Name == "*" {
			l.Name = ""
		}
		if exp > 0 {
			l.Expires = time.Unix(exp, 0)
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

func (s *Server) dhcpPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	edit := config.DHCPServer{LeaseHours: 12}
	if i := slices.IndexFunc(c.DHCP.Servers, func(x config.DHCPServer) bool { return x.Interface == r.URL.Query().Get("edit") }); i >= 0 {
		edit = c.DHCP.Servers[i]
	} else if r.URL.Query().Get("edit") != "" {
		edit.Interface = r.URL.Query().Get("edit")
	}
	s.render(w, r, "dhcp", c, map[string]any{"Leases": s.leases(c), "Edit": edit, "Counters": ruleCounters()})
}

func (s *Server) dhcpServerSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/dhcp", func(c *config.Config) error {
		lh, err := formInt(r, "lease_hours", 12)
		if err != nil {
			return err
		}
		srv := config.DHCPServer{Interface: f("interface"), Start: strings.TrimSpace(f("start")), End: strings.TrimSpace(f("end")),
			LeaseHours: lh, Gateway: strings.TrimSpace(f("gateway")), DNS: fields(f("dns")), Domain: strings.ToLower(strings.TrimSpace(f("domain"))),
			Disabled: checked(r, "disabled")}
		if i := slices.IndexFunc(c.DHCP.Servers, func(x config.DHCPServer) bool { return x.Interface == srv.Interface }); i >= 0 {
			srv.Static = c.DHCP.Servers[i].Static
			c.DHCP.Servers[i] = srv
			return nil
		}
		c.DHCP.Servers = append(c.DHCP.Servers, srv)
		return nil
	})
}

func (s *Server) dhcpServerDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("iface")
	s.mutate(w, r, "/dhcp", func(c *config.Config) error {
		i := slices.IndexFunc(c.DHCP.Servers, func(x config.DHCPServer) bool { return x.Interface == name })
		if i < 0 {
			return fmt.Errorf("server DHCP %s tidak ada", name)
		}
		c.DHCP.Servers = slices.Delete(c.DHCP.Servers, i, i+1)
		return nil
	})
}

// dhcpStatic adds a reservation, from the form or from a lease.
func (s *Server) dhcpStatic(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	h := config.DHCPStatic{MAC: strings.ToLower(strings.TrimSpace(f("mac"))), IP: strings.TrimSpace(f("ip")), Name: strings.TrimSpace(f("name"))}
	orig := strings.ToLower(strings.TrimSpace(f("orig")))
	s.mutate(w, r, "/dhcp", func(c *config.Config) error {
		if orig != "" {
			for i := range c.DHCP.Servers {
				c.DHCP.Servers[i].Static = slices.DeleteFunc(c.DHCP.Servers[i].Static, func(x config.DHCPStatic) bool { return x.MAC == orig })
			}
		}
		for i, srv := range c.DHCP.Servers {
			iface := c.Iface(srv.Interface)
			if iface == nil {
				continue
			}
			p, ok := iface.Addr4()
			if a, err := netip.ParseAddr(h.IP); ok && err == nil && p.Masked().Contains(a) {
				c.DHCP.Servers[i].Static = slices.DeleteFunc(c.DHCP.Servers[i].Static, func(x config.DHCPStatic) bool { return x.MAC == h.MAC })
				c.DHCP.Servers[i].Static = append(c.DHCP.Servers[i].Static, h)
				return nil
			}
		}
		return fmt.Errorf("%s tidak berada di subnet server DHCP mana pun", h.IP)
	})
}

func (s *Server) dhcpStaticDelete(w http.ResponseWriter, r *http.Request) {
	mac := strings.ToLower(r.PostFormValue("mac"))
	s.mutate(w, r, "/dhcp", func(c *config.Config) error {
		for i := range c.DHCP.Servers {
			c.DHCP.Servers[i].Static = slices.DeleteFunc(c.DHCP.Servers[i].Static, func(x config.DHCPStatic) bool { return x.MAC == mac })
		}
		return nil
	})
}

func (s *Server) dhcpRelaySave(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/dhcp", func(c *config.Config) error {
		rl := config.DHCPRelay{Interface: r.PostFormValue("interface"), Server: strings.TrimSpace(r.PostFormValue("server"))}
		orig := r.PostFormValue("orig")
		c.DHCP.Relays = slices.DeleteFunc(c.DHCP.Relays, func(x config.DHCPRelay) bool { return x.Interface == rl.Interface || x.Interface == orig })
		if r.PostFormValue("delete") == "" {
			c.DHCP.Relays = append(c.DHCP.Relays, rl)
		}
		return nil
	})
}

// dnsStats summarises the resolver's query log of the last hour.
type dnsStats struct {
	Enabled           bool
	Queries, Blocked  int
	TopDomains, TopBl []kv
	TopClients        []kv
	Recent            []dnsQuery
}

type kv struct {
	Key string
	N   int
}

type dnsQuery struct {
	Time    string
	Client  string
	Name    string
	Type    string
	Blocked bool
}

func top(m map[string]int, n int) []kv {
	var out []kv
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || (out[i].N == out[j].N && out[i].Key < out[j].Key) })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// parseDNSLog reads dnsmasq "query[A] name from client" lines (journal
// short-iso output) and classifies them with the filter.
func (s *Server) parseDNSLog(lines []string) dnsStats {
	st := dnsStats{Enabled: true}
	doms, bl, clients := map[string]int{}, map[string]int{}, map[string]int{}
	for _, l := range lines {
		i := strings.Index(l, "query[")
		if i < 0 {
			continue
		}
		rest := l[i+len("query["):]
		typ, rest, ok := strings.Cut(rest, "] ")
		if !ok {
			continue
		}
		name, client, ok := strings.Cut(rest, " from ")
		if !ok {
			continue
		}
		st.Queries++
		_, blocked := s.dnsf.Match(name)
		if blocked {
			st.Blocked++
			bl[name]++
		} else {
			doms[name]++
		}
		clients[client]++
		ts := ""
		if f := strings.Fields(l); len(f) > 0 && strings.Contains(f[0], "T") {
			if t, err := time.Parse("2006-01-02T15:04:05-0700", f[0]); err == nil {
				ts = t.Local().Format("15:04:05")
			}
		}
		st.Recent = append(st.Recent, dnsQuery{ts, client, name, typ, blocked})
	}
	st.TopDomains, st.TopBl, st.TopClients = top(doms, 10), top(bl, 10), top(clients, 10)
	slices.Reverse(st.Recent)
	if len(st.Recent) > 200 {
		st.Recent = st.Recent[:200]
	}
	return st
}

func (s *Server) dnsPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	run, _ := s.running()
	if run == nil {
		run = c
	}
	var stats dnsStats
	if run.DNS.QueryLog {
		stats = s.parseDNSLog(s.unitLog("fwos-dns", "-1h"))
	}
	blockAddr, _ := c.DNSBlockAddr()
	data := map[string]any{"Filter": s.dnsf.Status(), "Stats": stats, "RunDNS": run.DNS, "BlockAddr": blockAddr,
		"Counters": ruleCounters()}
	if q := r.URL.Query().Get("check"); q != "" {
		data["Check"] = s.dnsCheck(q, run)
	}
	s.render(w, r, "dns", c, data)
}

// dnsCheck is the answer of "Cek domain": whether the running filter
// blocks the name, through which domain and which list.
type dnsCheck struct {
	Input, Name, Domain, Source, Err string
	Blocked, Allowed                 bool
}

func (s *Server) dnsCheck(q string, run *config.Config) dnsCheck {
	ch := dnsCheck{Input: q}
	name, err := blocklist.NormalizeDomain(q)
	if err != nil {
		ch.Err = err.Error()
		return ch
	}
	ch.Name = name
	ch.Domain, ch.Source, ch.Blocked = s.dnsf.Lookup(name)
	ch.Allowed = slices.Contains(run.DNS.Filter.Allow, name)
	return ch
}

func (s *Server) dnsSettings(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/dns", func(c *config.Config) error {
		d := &c.DNS
		var err error
		if d.CacheSize, err = formInt(r, "cache_size", d.CacheSize); err != nil {
			return err
		}
		if d.Filter.UpdateHours, err = formInt(r, "update_hours", d.Filter.UpdateHours); err != nil {
			return err
		}
		d.Zones = formZones(r, "zones")
		d.Upstream = fields(r.PostFormValue("upstream"))
		d.Force, d.QueryLog = checked(r, "force"), checked(r, "query_log")
		d.Filter.Enabled, d.Filter.BlockPage = checked(r, "filter"), checked(r, "block_page")
		return nil
	})
}

func (s *Server) dnsRecord(w http.ResponseWriter, r *http.Request) {
	name, ip := strings.ToLower(strings.TrimSpace(r.PostFormValue("name"))), strings.TrimSpace(r.PostFormValue("ip"))
	origName, origIP := r.PostFormValue("orig_name"), r.PostFormValue("orig_ip")
	s.mutate(w, r, "/dns", func(c *config.Config) error {
		if origName != "" {
			i := slices.IndexFunc(c.DNS.Records, func(x config.DNSRecord) bool { return x.Name == origName && x.IP == origIP })
			if i < 0 {
				return fmt.Errorf("record %s tidak ada", origName)
			}
			c.DNS.Records[i] = config.DNSRecord{Name: name, IP: ip}
			return nil
		}
		c.DNS.Records = slices.DeleteFunc(c.DNS.Records, func(x config.DNSRecord) bool { return x.Name == name && (ip == "" || x.IP == ip) })
		if r.PostFormValue("delete") == "" {
			c.DNS.Records = append(c.DNS.Records, config.DNSRecord{Name: name, IP: ip})
		}
		return nil
	})
}

// dnsDomain adds or removes a manual block or allow entry.
func (s *Server) dnsDomain(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	var names []string
	for _, n := range fields(r.PostFormValue("names")) {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if u, _, ok := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(n, "https://"), "http://"), "/"); ok || u != n {
			n = u
		}
		names = append(names, n)
	}
	s.mutate(w, r, "/dns", func(c *config.Config) error {
		list := &c.DNS.Filter.Block
		if kind == "allow" {
			list = &c.DNS.Filter.Allow
		} else if kind != "block" {
			return fmt.Errorf("jenis %q tidak dikenal", kind)
		}
		for _, n := range names {
			*list = slices.DeleteFunc(*list, func(x string) bool { return x == n })
			if r.PostFormValue("delete") == "" {
				*list = append(*list, n)
			}
		}
		return nil
	})
}

func (s *Server) dnsList(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/dns", func(c *config.Config) error {
		name := strings.TrimSpace(f("name"))
		i := slices.IndexFunc(c.DNS.Filter.Lists, func(x config.DNSList) bool { return x.Name == name })
		switch f("op") {
		case "add":
			if orig := f("orig"); orig != "" {
				j := slices.IndexFunc(c.DNS.Filter.Lists, func(x config.DNSList) bool { return x.Name == orig })
				if j < 0 {
					return fmt.Errorf("daftar %q tidak ada", orig)
				}
				if i >= 0 && i != j {
					return fmt.Errorf("daftar %q sudah ada", name)
				}
				c.DNS.Filter.Lists[j].Name, c.DNS.Filter.Lists[j].URL = name, strings.TrimSpace(f("url"))
				return nil
			}
			if i >= 0 {
				return fmt.Errorf("daftar %q sudah ada", name)
			}
			c.DNS.Filter.Lists = append(c.DNS.Filter.Lists, config.DNSList{Name: name, URL: strings.TrimSpace(f("url"))})
		case "toggle":
			if i < 0 {
				return fmt.Errorf("daftar %q tidak ada", name)
			}
			c.DNS.Filter.Lists[i].Disabled = !c.DNS.Filter.Lists[i].Disabled
		case "delete":
			if i < 0 {
				return fmt.Errorf("daftar %q tidak ada", name)
			}
			c.DNS.Filter.Lists = slices.Delete(c.DNS.Filter.Lists, i, i+1)
		default:
			return fmt.Errorf("operasi tidak dikenal")
		}
		return nil
	})
}

func (s *Server) dnsUpdate(w http.ResponseWriter, r *http.Request) {
	c, err := s.running()
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		err = s.dnsf.Sync(ctx, c, true)
		cancel()
	}
	if err != nil {
		redirect(w, r, "/dns", "err", err.Error())
		return
	}
	redirect(w, r, "/dns", "msg", "Daftar filter diperbarui.")
}

// ntpStatus is chrony's view of the clock.
type ntpStatus struct {
	Available bool
	Synced    bool
	Ref       string
	Stratum   string
	Offset    string
	Sources   []ntpSource
	Err       string
}

type ntpSource struct {
	Name, State, Stratum, Reach, Offset string
	Selected                            bool
}

func (s *Server) ntpStatus() ntpStatus {
	var st ntpStatus
	if s.a.Root != "/" {
		return st
	}
	if _, err := exec.LookPath("chronyc"); err != nil {
		st.Err = "chrony belum terpasang"
		return st
	}
	st.Available = true
	out, err := exec.Command("chronyc", "-n", "-c", "tracking").Output()
	if err != nil {
		st.Err = "chronyd tidak berjalan"
		return st
	}
	if rec, err := csv.NewReader(strings.NewReader(string(out))).Read(); err == nil && len(rec) > 13 {
		st.Ref, st.Stratum = rec[1], rec[2]
		if f, err := strconv.ParseFloat(rec[4], 64); err == nil {
			st.Offset = fmt.Sprintf("%.3f ms", f*1000)
		}
		st.Synced = rec[13] == "Normal" && rec[2] != "0" && rec[2] != "16"
	}
	if out, err := exec.Command("chronyc", "-n", "-c", "sources").Output(); err == nil {
		recs, _ := csv.NewReader(strings.NewReader(string(out))).ReadAll()
		for _, r := range recs {
			if len(r) < 9 {
				continue
			}
			src := ntpSource{Name: r[2], State: r[1], Stratum: r[3], Reach: r[5], Selected: r[1] == "*"}
			if f, err := strconv.ParseFloat(r[8], 64); err == nil {
				src.Offset = fmt.Sprintf("%.3f ms", f*1000)
			}
			st.Sources = append(st.Sources, src)
		}
	}
	return st
}

func (s *Server) ntpPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "ntp", c, map[string]any{"Status": s.ntpStatus(), "Now": time.Now(), "Counters": ruleCounters()})
}

func (s *Server) ntpSettings(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/ntp", func(c *config.Config) error {
		c.NTP.Zones = formZones(r, "zones")
		c.NTP.Servers = fields(r.PostFormValue("servers"))
		return nil
	})
}

// journal returns a unit's log lines since a journalctl --since value.
func journalLines(unit, since string) []string {
	out, err := exec.Command("journalctl", "-u", unit, "--since", since, "-o", "short-iso", "--no-pager", "-n", "100000").Output()
	if err != nil {
		return nil
	}
	return strings.Split(string(out), "\n")
}
