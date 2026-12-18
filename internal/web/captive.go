package web

import (
	"context"
	"errors"
	"fmt"
	"fwos/internal/radius"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"fwos/internal/config"
)

// serveCaptive answers the portal port; the nat rules send guests' web
// requests here until they sign in.
func (s *Server) serveCaptive() {
	srv := &http.Server{Addr: fmt.Sprintf(":%d", config.CaptivePort), Handler: s.CaptiveHandler(), ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "captive portal: %v\n", err)
	}
}

// captiveLoop keeps the session element file current.
func (s *Server) captiveLoop() {
	for {
		if c, err := s.running(); err == nil && c.Captive.Active() {
			s.captive.Refresh()
		}
		time.Sleep(time.Minute)
	}
}

func (s *Server) CaptiveHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+blockPrefix, http.StripPrefix(blockPrefix, http.FileServerFS(staticFS())))
	mux.HandleFunc("POST /.bentara-portal/login", s.captiveLogin)
	mux.HandleFunc("/", s.captivePortal)
	return secureHeaders(mux)
}

func neighborMAC(ip string) string {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && f[0] == ip {
			return f[3]
		}
	}
	return ""
}

func (s *Server) captivePage(w http.ResponseWriter, code int, data map[string]any) {
	c, _ := s.running()
	if c == nil {
		c = &config.Config{}
	}
	data["Captive"] = c.Captive
	data["Static"] = blockPrefix
	data["Hostname"] = c.System.Hostname
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := s.portalTpl.Execute(w, data); err != nil {
		fmt.Fprintf(os.Stderr, "portal: %v\n", err)
	}
}

func (s *Server) captivePortal(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	for _, se := range s.captive.Sessions() {
		if se.IP == ip {
			s.captivePage(w, 200, map[string]any{"Done": true, "Session": se})
			return
		}
	}
	// 511 Network Authentication Required: what OS captive checks expect.
	s.captivePage(w, http.StatusNetworkAuthenticationRequired, map[string]any{"Back": "http://" + r.Host + r.URL.RequestURI()})
}

func (s *Server) captiveLogin(w http.ResponseWriter, r *http.Request) {
	c, err := s.running()
	if err != nil || !c.Captive.Active() {
		http.Error(w, "portal tidak aktif", 503)
		return
	}
	ip := clientIP(r)
	if s.auth.locked("portal:" + ip) {
		s.captivePage(w, 429, map[string]any{"Err": errLocked.Error()})
		return
	}
	p := c.Captive
	d := time.Duration(p.Minutes) * time.Minute
	method := p.Mode
	switch p.Mode {
	case "click":
		if r.PostFormValue("agree") != "on" {
			s.captivePage(w, 400, map[string]any{"Err": "Centang persetujuan dulu."})
			return
		}
	case "password":
		if !s.captive.CheckPassword(r.PostFormValue("password")) {
			s.auth.fail("portal:" + ip)
			s.captivePage(w, 403, map[string]any{"Err": "Password salah."})
			return
		}
	case "radius":
		user := strings.TrimSpace(r.PostFormValue("user"))
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		rep, err := radiusAuthenticate(ctx, s.radiusConfig(c), radius.Request{User: user, Password: r.PostFormValue("password"), CallingStation: callingStation(ip)})
		cancel()
		if err != nil {
			msg := "Nama pengguna atau password salah."
			if !errors.Is(err, radius.ErrRejected) {
				msg = "Server login sedang tidak bisa dihubungi, coba lagi sebentar."
				log.Printf("captive radius: %v", err)
			} else {
				s.auth.fail("portal:" + ip)
			}
			if rep.Message != "" {
				msg = rep.Message
			}
			s.captivePage(w, 403, map[string]any{"Err": msg})
			return
		}
		if rep.SessionTimeout > 0 && rep.SessionTimeout < d {
			d = rep.SessionTimeout
		}
		method = "radius:" + user
	case "voucher":
		vd, err := s.captive.UseVoucher(r.PostFormValue("code"), ip)
		if err != nil {
			s.auth.fail("portal:" + ip)
			s.captivePage(w, 403, map[string]any{"Err": err.Error()})
			return
		}
		d, method = vd, "voucher:"+strings.ToUpper(strings.TrimSpace(r.PostFormValue("code")))
	}
	se, err := s.captive.Login(ip, neighborMAC(ip), method, d)
	if err != nil {
		s.captivePage(w, 500, map[string]any{"Err": "Gagal membuka akses: " + err.Error()})
		return
	}
	next := p.Redirect
	if next == "" {
		if b := r.PostFormValue("back"); strings.HasPrefix(b, "http://") && !strings.Contains(b, "/.bentara-portal") {
			next = b
		}
	}
	s.captivePage(w, 200, map[string]any{"Done": true, "Session": se, "Next": next})
}

func (s *Server) captiveAdmin(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "captive", c, map[string]any{"Sessions": s.captive.Sessions(), "Vouchers": s.captive.Vouchers(),
		"HasPassword": s.captive.Password() != "", "Counters": ruleCounters(), "Now": time.Now()})
}

func (s *Server) captiveSettings(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	if pw := f("password"); pw != "" {
		if err := s.captive.SetPassword(pw); err != nil {
			redirect(w, r, "/captive", "err", err.Error())
			return
		}
	}
	s.mutate(w, r, "/captive", func(c *config.Config) error {
		p := &c.Captive
		m, err := formInt(r, "minutes", p.Minutes)
		if err != nil {
			return err
		}
		p.Zones, p.Mode, p.Minutes = formZones(r, "zones"), f("mode"), m
		p.Title, p.Message = strings.TrimSpace(f("title")), strings.TrimSpace(f("message"))
		p.Allow, p.Redirect = fields(f("allow")), strings.TrimSpace(f("redirect"))
		if p.Mode == "password" && s.captive.Password() == "" {
			return fmt.Errorf("isi password tamu untuk mode password")
		}
		return nil
	})
}

func (s *Server) captiveVouchers(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	if code := f("delete"); code != "" {
		s.captive.DeleteVoucher(code)
		redirect(w, r, "/captive", "msg", "Voucher "+code+" dihapus.")
		return
	}
	n, err1 := formInt(r, "count", 10)
	m, err2 := formInt(r, "minutes", 240)
	if err1 != nil || err2 != nil {
		redirect(w, r, "/captive", "err", "jumlah dan durasi harus angka")
		return
	}
	vs, err := s.captive.NewVouchers(n, m, strings.TrimSpace(f("comment")))
	if err != nil {
		redirect(w, r, "/captive", "err", err.Error())
		return
	}
	redirect(w, r, "/captive", "msg", fmt.Sprintf("%d voucher dibuat (%d menit).", len(vs), m))
}

func (s *Server) captiveKick(w http.ResponseWriter, r *http.Request) {
	ip := r.PostFormValue("ip")
	if err := s.captive.Logout(ip); err != nil {
		redirect(w, r, "/captive", "err", err.Error())
		return
	}
	redirect(w, r, "/captive", "msg", "Sesi "+ip+" diputus.")
}

// callingStation is the guest's MAC when known (what RADIUS servers
// expect in Calling-Station-Id), else the IP.
func callingStation(ip string) string {
	if mac := neighborMAC(ip); mac != "" {
		return strings.ToUpper(strings.ReplaceAll(mac, ":", "-"))
	}
	return ip
}
