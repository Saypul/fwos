package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"fwos/internal/config"
	"fwos/internal/osupdate"
)

type osState struct {
	mu       sync.Mutex
	status   osupdate.Status
	checked  time.Time
	err      string
	running  string // "" or what is being installed
	lastLog  string
	notified int // security updates already announced
}

// osCheck refreshes the Debian update state; with notify it announces new
// security updates and pending reboots.
func (s *Server) osCheck(notify bool) {
	if s.a.Root != "/" && s.osRun == nil {
		return
	}
	run := s.osRun
	if run == nil {
		run = osupdate.Exec
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := osupdate.Check(ctx, run, s.a.Root)
	s.os.mu.Lock()
	s.os.checked = time.Now()
	s.os.err = ""
	if err != nil {
		s.os.err = err.Error()
	} else {
		s.os.status = st
	}
	announce := notify && err == nil && st.Security > 0 && st.Security != s.os.notified
	if announce {
		s.os.notified = st.Security
	}
	s.os.mu.Unlock()
	if announce {
		s.emit("update", "warning", "os-security", fmt.Sprintf("%d update keamanan Debian tersedia", st.Security), "Pasang dari Sistem → Update.")
	}
	if notify && st.RebootRequired {
		s.emit("update", "warning", "reboot", "Firewall perlu reboot", "Update memasang "+strings.Join(st.RebootPkgs, ", ")+"; reboot di waktu yang aman.")
	}
}

// osLoop checks once a day.
func (s *Server) osLoop() {
	time.Sleep(10 * time.Minute) // let the system settle after boot
	for {
		s.osCheck(true)
		time.Sleep(24 * time.Hour)
	}
}

func (s *Server) osView() map[string]any {
	s.os.mu.Lock()
	defer s.os.mu.Unlock()
	return map[string]any{"OS": s.os.status, "OSChecked": s.os.checked, "OSErr": s.os.err, "OSRunning": s.os.running, "OSLog": s.os.lastLog}
}

func (s *Server) osCheckPost(w http.ResponseWriter, r *http.Request) {
	s.osCheck(false)
	s.os.mu.Lock()
	err := s.os.err
	s.os.mu.Unlock()
	if err != "" {
		redirect(w, r, "/system", "err", "Cek paket gagal: "+err)
		return
	}
	redirect(w, r, "/system", "msg", "Daftar update paket diperbarui.")
}

// osInstall runs in the background: apt can take minutes.
func (s *Server) osInstall(w http.ResponseWriter, r *http.Request) {
	all := r.PostFormValue("what") == "all"
	s.os.mu.Lock()
	if s.os.running != "" {
		s.os.mu.Unlock()
		redirect(w, r, "/system", "err", "Pemasangan sedang berjalan.")
		return
	}
	what := "update keamanan"
	if all {
		what = "semua update"
	}
	s.os.running = what
	s.os.mu.Unlock()
	who := who(r)
	go func() {
		run := s.osRun
		if run == nil {
			run = osupdate.Exec
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		out, err := osupdate.Install(ctx, run, all)
		s.os.mu.Lock()
		s.os.running, s.os.lastLog = "", tail(out, 40)
		s.os.mu.Unlock()
		if err != nil {
			s.emit("update", "warning", "", "Pemasangan "+what+" Debian gagal", err.Error())
		} else {
			s.emit("update", "info", "", "Pemasangan "+what+" Debian selesai", "Oleh "+who+".")
		}
		s.osCheck(false)
	}()
	redirect(w, r, "/system", "msg", "Memasang "+what+" di latar belakang; muat ulang halaman ini untuk melihat hasilnya.")
}

func tail(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func (s *Server) osReboot(w http.ResponseWriter, r *http.Request) {
	s.emit("system", "critical", "", "Firewall di-reboot dari panel", "Oleh "+who(r)+".")
	redirect(w, r, "/system", "msg", "Firewall sedang reboot; panel kembali dalam 1–2 menit.")
	go func() {
		time.Sleep(2 * time.Second)
		s.a.Run("systemctl", "reboot")
	}()
}

func (s *Server) osAuto(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/system", func(c *config.Config) error {
		c.System.AutoSecurityUpdates = checked(r, "auto")
		return nil
	})
}
