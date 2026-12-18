package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"fwos/internal/update"
)

// updateState is the result of the last release check, shown as a notice
// in the top bar and on the update page.
type updateState struct {
	mu      sync.Mutex
	latest  string // newer release than the running one, or ""
	checked time.Time
	err     string
}

func (s *Server) updater() *update.Updater {
	api := s.UpdateAPI
	if api == "" {
		api = "https://api.github.com"
	}
	return &update.Updater{Repo: s.UpdateRepo, Token: update.LoadToken(s.a.StateDir()), API: api,
		Client: &http.Client{Timeout: 5 * time.Minute}}
}

func (s *Server) checkUpdate(ctx context.Context) {
	r, err := s.updater().Release(ctx, "")
	s.upd.mu.Lock()
	defer s.upd.mu.Unlock()
	s.upd.checked = time.Now()
	if err != nil {
		s.upd.err = err.Error()
		return
	}
	prev := s.upd.latest
	s.upd.err, s.upd.latest = "", ""
	if update.Newer(r.Version(), s.Version) {
		s.upd.latest = r.Version()
		if prev != s.upd.latest {
			go s.emit("update", "info", "update:"+r.Version(), "Update tersedia: "+brandName()+" "+r.Version(), "Pasang dari Sistem → Update atau 'fwctl update'.")
		}
	}
}

// updateLoop checks GitHub shortly after start and every 6 hours.
func (s *Server) updateLoop() {
	time.Sleep(30 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		s.checkUpdate(ctx)
		cancel()
		if s.upd.err != "" {
			log.Printf("update check: %s", s.upd.err)
		}
		time.Sleep(6 * time.Hour)
	}
}

func (s *Server) latestUpdate() string {
	s.upd.mu.Lock()
	defer s.upd.mu.Unlock()
	return s.upd.latest
}

func (s *Server) systemPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.upd.mu.Lock()
	data := map[string]any{
		"Version": s.Version, "Latest": s.upd.latest, "Checked": s.upd.checked, "CheckErr": s.upd.err,
		"HasToken": update.LoadToken(s.a.StateDir()) != "", "Repo": s.UpdateRepo,
	}
	s.upd.mu.Unlock()
	data["PkgMissing"], data["PkgInstalled"], data["PkgErr"] = s.packageStatus()
	for k, v := range s.osView() {
		data[k] = v
	}
	s.render(w, r, "system", c, data)
}

func (s *Server) systemToken(w http.ResponseWriter, r *http.Request) {
	if err := update.SaveToken(s.a.StateDir(), r.PostFormValue("token")); err != nil {
		redirect(w, r, "/system", "err", err.Error())
		return
	}
	s.systemCheck(w, r)
}

func (s *Server) systemCheck(w http.ResponseWriter, r *http.Request) {
	s.checkUpdate(r.Context())
	s.upd.mu.Lock()
	defer s.upd.mu.Unlock()
	switch {
	case s.upd.err != "":
		redirect(w, r, "/system", "err", "Gagal mengecek update: "+s.upd.err)
	case s.upd.latest != "":
		redirect(w, r, "/system", "msg", "Versi baru tersedia: "+s.upd.latest)
	default:
		redirect(w, r, "/system", "msg", Brand+" sudah versi terbaru ("+s.Version+").")
	}
}

// systemUpdate installs the newest release and restarts the panel. The
// firewall keeps its active ruleset.
func (s *Server) systemUpdate(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	u := s.updater()
	rel, err := u.Release(ctx, "")
	if err == nil && !update.Newer(rel.Version(), s.Version) {
		err = fmt.Errorf("sudah versi terbaru (%s)", s.Version)
	}
	if err == nil {
		_, err = u.Upgrade(ctx, rel, s.a.Root)
	}
	if err == nil {
		err = s.a.Run("systemctl", "daemon-reload")
	}
	if err != nil {
		redirect(w, r, "/system", "err", "Update gagal: "+err.Error())
		return
	}
	redirect(w, r, "/system", "msg", fmt.Sprintf(Brand+" %s terpasang. Panel dimulai ulang dalam beberapa detik; muat ulang halaman lalu login lagi. "+
		"Perubahan ruleset versi baru berlaku setelah Terapkan berikutnya.", rel.Version()))
	// Restart after the redirect has been sent; --no-block queues the job
	// in systemd so it survives this process being stopped.
	go func() {
		time.Sleep(2 * time.Second)
		if err := s.a.Run("systemctl", "--no-block", "restart", "fwos-web.service"); err != nil {
			log.Printf("restart after update: %v", err)
		}
	}()
}

// pkgState is the outcome of installing packages newer features need.
type pkgState struct {
	mu        sync.Mutex
	installed []string
	err       string
	done      bool
}

// ensurePackages installs missing Debian packages once at start-up.
func (s *Server) ensurePackages() {
	if s.a.Root != "/" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	got, err := update.EnsurePackages(ctx)
	s.pkgs.mu.Lock()
	defer s.pkgs.mu.Unlock()
	s.pkgs.installed, s.pkgs.done = got, true
	if err != nil {
		s.pkgs.err = err.Error()
		log.Printf("packages: %v", err)
	} else if len(got) > 0 {
		log.Printf("packages installed: %v", got)
	}
}

func (s *Server) packageStatus() (missing []string, installed []string, errText string) {
	s.pkgs.mu.Lock()
	installed, errText = s.pkgs.installed, s.pkgs.err
	s.pkgs.mu.Unlock()
	if s.a.Root == "/" {
		missing = update.Missing(update.Packages)
	}
	return
}

func brandName() string { return Brand }
