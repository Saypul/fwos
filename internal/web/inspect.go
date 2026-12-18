package web

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"fwos/internal/config"
	"fwos/internal/inspect"
)

type urlLog struct {
	mu      sync.Mutex
	entries []urlEntry
}

type urlEntry struct {
	Time         time.Time
	Client, Host string
	Path         string
	Blocked      string
}

func (l *urlLog) add(e urlEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, e)
	if len(l.entries) > 500 {
		l.entries = l.entries[len(l.entries)-500:]
	}
}

func (l *urlLog) recent(n int) []urlEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []urlEntry
	for i := len(l.entries) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, l.entries[i])
	}
	return out
}

func (s *Server) inspectCADir() string { return filepath.Join(s.a.StateDir(), "tlsinspect") }

// inspectPolicy adds the DNS filter, the manual blocklist and the HTTPS
// block page to the configured rules.
func (s *Server) inspectPolicy() inspect.Policy {
	c, err := s.running()
	if err != nil {
		return inspect.Policy{}
	}
	pol := inspect.BasicPolicy(c.Inspect)
	base := pol.Block
	pol.Block = func(host, path string, dst netip.Addr) (string, bool) {
		if src, ok := s.dnsf.Match(host); ok {
			return "Domain ini diblokir oleh filter DNS (" + src + ").", true
		}
		for _, m := range s.bl.Status().Manual {
			if p, err := netip.ParsePrefix(m.Addr); err == nil && p.Contains(dst) {
				return "Alamat situs ini ada di daftar blokir firewall.", true
			}
		}
		return base(host, path, dst)
	}
	pol.BlockPage = func(w http.ResponseWriter, host, path, reason string) {
		s.urls.add(urlEntry{time.Now(), "", host, path, reason})
		hostname := c.System.Hostname
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		s.blockedTpl.Execute(w, map[string]any{"Host": host, "Path": path, "Reason": reason, "Hostname": hostname,
			"Time": time.Now().Format("02/01/2006 15:04:05"), "Static": "/.bentara-blocked/", "Scheme": "https"})
	}
	if c.Inspect.LogURLs {
		pol.Log = func(client, host, path string) {
			s.urls.add(urlEntry{Time: time.Now(), Client: client, Host: host, Path: path})
			log.Printf("inspect: %s https://%s%s", client, host, path)
		}
	}
	return pol
}

// serveInspect runs the proxy; its own static files (block page CSS) are
// fetched over the intercepted connection, so they are answered locally.
func (s *Server) serveInspect() {
	c, _ := s.running()
	name := "bentara"
	if c != nil {
		name = c.System.Hostname
	}
	ca, err := inspect.LoadCA(s.inspectCADir(), name)
	if err != nil {
		log.Printf("tls inspection: %v", err)
		return
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", config.InspectPort))
	if err != nil {
		log.Printf("tls inspection: %v", err)
		return
	}
	p := &inspect.Proxy{CA: ca, Policy: s.inspectPolicy, Static: http.StripPrefix(blockPrefix, http.FileServerFS(staticFS())), StaticPrefix: blockPrefix}
	if err := p.Serve(ln); err != nil {
		fmt.Fprintf(os.Stderr, "tls inspection: %v\n", err)
	}
}

func (s *Server) inspectPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "inspect", c, map[string]any{"URLs": s.urls.recent(100), "Counters": ruleCounters()})
}

func (s *Server) inspectSettings(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/inspect", func(c *config.Config) error {
		in := &c.Inspect
		in.Zones, in.Bypass, in.BlockURLs = formZones(r, "zones"), fields(f("bypass")), lines(f("block_urls"))
		in.LogURLs, in.BlockQUIC = checked(r, "log_urls"), checked(r, "block_quic")
		return nil
	})
}

func (s *Server) inspectCA(w http.ResponseWriter, r *http.Request) {
	c, _ := s.running()
	name := "bentara"
	if c != nil {
		name = c.System.Hostname
	}
	ca, err := inspect.LoadCA(s.inspectCADir(), name)
	if err != nil {
		redirect(w, r, "/inspect", "err", err.Error())
		return
	}
	attach(w, name+"-inspection-ca.crt", "application/x-x509-ca-cert", ca.PEM)
}
