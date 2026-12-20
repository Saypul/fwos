package web

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"fwos/internal/blocklist"
	"fwos/internal/config"
	"fwos/internal/inspect"
)

// ddosKinds are the Anti-DDoS rule comments ("fwos:ddos-<kind>") with
// their labels, in the order the page lists them.
var ddosKinds = []struct{ ID, Label, Note string }{
	{"ddos-syn", "SYN flood", "koneksi TCP baru melebihi batas per IP"},
	{"ddos-svc", "Batas per layanan", "port dengan batas khusus"},
	{"ddos-conn", "Koneksi bersamaan", "melebihi batas koneksi aktif per IP"},
	{"ddos-udp", "UDP flood", "paket UDP tanpa balasan melebihi batas"},
	{"ddos-icmp", "ICMP flood", "ping/ICMP melebihi batas"},
	{"ddos-badtcp", "Paket TCP tidak valid", "kombinasi flag yang mustahil"},
	{"ddos-bogon", "Sumber bogon", "alamat sumber yang tidak mungkin dari internet"},
	{"ddos-spoof", "Spoofing", "sumber tidak sesuai jalur routing"},
	{"ddos-ban", "Sumber yang di-ban", "pelanggar berulang"},
}

type ddosKind struct {
	ID, Label, Note string
	counter
	Today uint64 // packets today, kept across applies
}

type offender struct {
	Addr    string
	Packets uint64
	Bytes   uint64
	Expires int // seconds until it leaves the list
}

// ddosOffenders lists the sources the limits dropped in the last 10
// minutes, most dropped packets first.
func (s *Server) ddosOffenders() []offender {
	var res []offender
	for _, set := range []string{"ddos_off_v4", "ddos_off_v6"} {
		out, err := s.bl.Nft(nil, "-j", "list", "set", "inet", "fwos", set)
		if err != nil {
			continue
		}
		var doc struct {
			Nftables []struct {
				Set *struct {
					Elem []struct {
						Elem struct {
							Val     string `json:"val"`
							Expires int    `json:"expires"`
							Counter struct {
								Packets uint64 `json:"packets"`
								Bytes   uint64 `json:"bytes"`
							} `json:"counter"`
						} `json:"elem"`
					} `json:"elem"`
				} `json:"set"`
			} `json:"nftables"`
		}
		if json.Unmarshal(out, &doc) != nil {
			continue
		}
		for _, it := range doc.Nftables {
			if it.Set == nil {
				continue
			}
			for _, e := range it.Set.Elem {
				if e.Elem.Val != "" {
					res = append(res, offender{e.Elem.Val, e.Elem.Counter.Packets, e.Elem.Counter.Bytes, e.Elem.Expires})
				}
			}
		}
	}
	sort.SliceStable(res, func(i, j int) bool { return res[i].Packets > res[j].Packets })
	return res
}

// conntrackUsage reads the kernel connection table fill.
func conntrackUsage() (count, max int) {
	read := func(name string) int {
		b, _ := os.ReadFile("/proc/sys/net/netfilter/" + name)
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n
	}
	return read("nf_conntrack_count"), read("nf_conntrack_max")
}

func (s *Server) ddosPage(w http.ResponseWriter, r *http.Request) {
	run, err := s.running()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	cand, _ := s.load()
	if cand == nil {
		cand = run
	}
	cnt := ruleCounters()
	today := s.stats.today(time.Now().Format("2006-01-02"), cnt)
	var kinds []ddosKind
	var total, totalToday uint64
	for _, k := range ddosKinds {
		kinds = append(kinds, ddosKind{k.ID, k.Label, k.Note, cnt[k.ID], today[k.ID]})
		total += cnt[k.ID].Packets
		totalToday += today[k.ID]
	}
	ctCount, ctMax := conntrackUsage()
	ctPct := 0
	if ctMax > 0 {
		ctPct = min(100, ctCount*100/ctMax)
	}
	offenders := s.ddosOffenders()
	if len(offenders) > 50 {
		offenders = offenders[:50]
	}
	s.render(w, r, "ddos", cand, map[string]any{
		"Run": run.DDoS, "Kinds": kinds, "Total": total, "Today": totalToday, "Loaded": sinceLabel(s.rulesetLoaded()), "Offenders": offenders,
		"CtCount": ctCount, "CtMax": ctMax, "CtPct": ctPct, "Bans": len(s.bl.AutoBans()),
		"BanMinutes": run.Blocklist.Auto.BanMinutes,
	})
}

func (s *Server) ddosSettings(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/ddos", func(c *config.Config) error {
		d := &c.DDoS
		for _, f := range []struct {
			name string
			v    *int
		}{{"syn_rate", &d.SynRate}, {"conn_limit", &d.ConnLimit}, {"udp_rate", &d.UDPRate},
			{"icmp_rate", &d.ICMPRate}, {"ban_after", &d.BanAfter}, {"conntrack_max", &d.ConntrackMax}} {
			n, err := formInt(r, f.name, *f.v)
			if err != nil {
				return err
			}
			*f.v = n
		}
		d.Zones = formZones(r, "zones")
		d.BadTCP, d.Bogons, d.AntiSpoof, d.Ban = checked(r, "bad_tcp"), checked(r, "bogons"), checked(r, "anti_spoof"), checked(r, "ban")
		d.Allow = fields(r.PostFormValue("allow"))
		return nil
	})
}

func (s *Server) ddosServiceAdd(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/ddos", func(c *config.Config) error {
		rate, err := formInt(r, "rate", 0)
		if err != nil {
			return err
		}
		total, err := formInt(r, "total", 0)
		if err != nil {
			return err
		}
		svc := config.DDoSService{Proto: r.PostFormValue("proto"), Port: strings.TrimSpace(r.PostFormValue("port")),
			Rate: rate, Total: total, Comment: strings.TrimSpace(r.PostFormValue("comment"))}
		if svc.Port == "" || svc.Rate == 0 {
			return fmt.Errorf("port dan batas per IP wajib diisi")
		}
		if orig := r.PostFormValue("orig"); orig != "" {
			i := slices.IndexFunc(c.DDoS.Services, func(x config.DDoSService) bool { return x.Proto+"-"+x.Port == orig })
			if i < 0 {
				return fmt.Errorf("layanan %s tidak ada", orig)
			}
			c.DDoS.Services[i] = svc
			return nil
		}
		c.DDoS.Services = append(c.DDoS.Services, svc)
		return nil
	})
}

func (s *Server) ddosServiceDelete(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/ddos", func(c *config.Config) error {
		key := r.PathValue("key") // proto-port
		i := slices.IndexFunc(c.DDoS.Services, func(v config.DDoSService) bool { return v.Proto+"-"+v.Port == key })
		if i < 0 {
			return fmt.Errorf("layanan %s tidak ada", key)
		}
		c.DDoS.Services = slices.Delete(c.DDoS.Services, i, i+1)
		return nil
	})
}

// ddosBlock blocks an offender manually from the offender table.
func (s *Server) ddosBlock(w http.ResponseWriter, r *http.Request) {
	if _, err := s.addBlock(r); err != nil {
		redirect(w, r, "/ddos", "err", err.Error())
		return
	}
	redirect(w, r, "/ddos", "msg", "Diblokir: "+r.PostFormValue("addr"))
}

// serveBlockPage answers the web requests the firewall redirects away from
// blocked destinations (blocklist.block_page). Only redirected connections
// reach the port: the input chain accepts it for DNAT'ed traffic alone.
func (s *Server) serveBlockPage() {
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", config.BlockPagePort),
		Handler:           s.BlockPageHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go s.serveBlockPageTLS()
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "block page: %v\n", err)
	}
}

// serveBlockPageTLS answers HTTPS to the DNS filter's block address with a
// certificate for the requested name from the firewall CA (the one SSL
// inspection uses): clients with that CA installed see the page directly,
// others after the certificate warning. Sites on the browsers' HSTS list
// allow no way past the warning.
func (s *Server) serveBlockPageTLS() {
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", config.BlockPageTLSPort),
		Handler:           s.BlockPageHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         s.blockPageTLS(),
		ErrorLog:          log.New(io.Discard, "", 0), // clients refusing the certificate
	}
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		fmt.Fprintf(os.Stderr, "block page tls: %v\n", err)
	}
}

// blockPageTLS issues the block page a certificate for each requested name;
// the CA is loaded (or created) on the first connection.
func (s *Server) blockPageTLS() *tls.Config {
	var (
		mu sync.Mutex
		ca *inspect.CA
	)
	cert := func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if ca == nil {
			name := "bentara"
			if c, _ := s.running(); c != nil {
				name = c.System.Hostname
			}
			var err error
			if ca, err = inspect.LoadCA(s.inspectCADir(), name); err != nil {
				return nil, err
			}
		}
		host := hello.ServerName
		if host == "" {
			host = "blocked.invalid"
		}
		return ca.For(host)
	}
	return &tls.Config{GetCertificate: cert, MinVersion: tls.VersionTLS12}
}

// blockPrefix keeps the block page's own assets clear of the blocked
// site's paths.
const blockPrefix = "/.bentara-blocked/"

func (s *Server) BlockPageHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+blockPrefix, http.StripPrefix(blockPrefix, http.FileServerFS(staticFS())))
	mux.HandleFunc("/", s.blockedPage)
	return secureHeaders(mux)
}

func (s *Server) blockedPage(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, ok := strings.Cut(host, ":"); ok && !strings.Contains(h, "]") && strings.Count(host, ":") == 1 {
		host = h
	}
	host = strings.Trim(host, "[]")
	reason := "Alamat IP situs ini ada di daftar blokir firewall."
	if blocklist.IsAddr(host) {
		reason = "Alamat IP ini ada di daftar blokir firewall."
	}
	st := s.bl.Status()
	for _, d := range st.Domains {
		if d.Name == strings.ToLower(host) || strings.HasSuffix(strings.ToLower(host), "."+d.Name) {
			reason = "Domain " + d.Name + " diblokir oleh administrator."
			if d.Comment != "" {
				reason += " Keterangan: " + d.Comment + "."
			}
			break
		}
	}
	if src, ok := s.dnsf.Match(host); ok {
		reason = "Domain ini diblokir oleh filter DNS"
		if src == "manual" {
			reason += " (daftar blokir administrator)."
		} else {
			reason += " (daftar " + src + ")."
		}
	}
	hostname := ""
	if c, err := s.running(); err == nil {
		hostname = c.System.Hostname
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if r.Method == http.MethodHead {
		return
	}
	if err := s.blockedTpl.Execute(w, map[string]any{
		"Host": host, "Path": r.URL.Path, "Reason": reason, "Hostname": hostname,
		"Time": time.Now().Format("02/01/2006 15:04:05"), "Static": blockPrefix,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "block page: %v\n", err)
	}
}
