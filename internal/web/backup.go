package web

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"fwos/internal/backup"
)

func (s *Server) backupPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	data := map[string]any{"Versions": s.a.Versions()}
	if id := r.URL.Query().Get("diff"); id != "" {
		if b, err := s.a.VersionData(id); err == nil {
			run, _ := os.ReadFile(s.a.RunningPath())
			data["DiffID"], data["Diff"] = id, lineDiff(canonical(run), canonical(b))
		}
	}
	s.render(w, r, "backup", c, data)
}

func attach(w http.ResponseWriter, name, ctype string, b []byte) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.Write(b)
}

func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request) {
	c, _ := s.running()
	host := "bentara"
	if c != nil {
		host = c.System.Hostname
	}
	stamp := time.Now().Format("20060102-1504")
	if r.PostFormValue("what") == "config" {
		b, err := os.ReadFile(s.a.RunningPath())
		if err != nil {
			b, err = os.ReadFile(s.a.CandidatePath())
		}
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		attach(w, fmt.Sprintf("%s-config-%s.yaml", host, stamp), "application/x-yaml", b)
		return
	}
	data, _, err := backup.Create(s.a.StateDir(), s.Version, host)
	if err != nil {
		redirect(w, r, "/backup", "err", err.Error())
		return
	}
	if pw := r.PostFormValue("password"); pw != "" {
		if len(pw) < 8 {
			redirect(w, r, "/backup", "err", "Password backup minimal 8 karakter.")
			return
		}
		if data, err = backup.Encrypt(data, pw); err != nil {
			redirect(w, r, "/backup", "err", err.Error())
			return
		}
		attach(w, fmt.Sprintf("%s-backup-%s.bbk", host, stamp), "application/octet-stream", data)
		return
	}
	attach(w, fmt.Sprintf("%s-backup-%s.tar.gz", host, stamp), "application/gzip", data)
}

func (s *Server) backupRestore(w http.ResponseWriter, r *http.Request) {
	f, _, err := r.FormFile("file")
	if err != nil {
		redirect(w, r, "/backup", "err", "Pilih file backup dulu.")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		redirect(w, r, "/backup", "err", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A plain config.yaml restores only the configuration.
	if !backup.Encrypted(data) && !strings.HasPrefix(string(data), "\x1f\x8b") {
		if err := s.restoreYAML(data); err != nil {
			redirect(w, r, "/backup", "err", err.Error())
			return
		}
		redirect(w, r, "/backup", "msg", "config.yaml dipulihkan sebagai konfigurasi kandidat. Periksa perubahannya lalu klik Terapkan.")
		return
	}
	m, files, err := backup.Restore(s.a.StateDir(), data, r.PostFormValue("password"), checked(r, "with_password"))
	if err != nil {
		redirect(w, r, "/backup", "err", err.Error())
		return
	}
	s.emit("config", "warning", "", "Backup dipulihkan", fmt.Sprintf("Dari %s (%s, versi %s), %d file.", m.Host, m.Time.Format("02/01/2006 15:04"), m.Version, len(files)))
	redirect(w, r, "/backup", "msg", fmt.Sprintf("Backup %s dari %s dipulihkan (%d file). Konfigurasinya sekarang menjadi kandidat: periksa lalu klik Terapkan.",
		m.Time.Format("02/01/2006 15:04"), m.Host, len(files)))
}

// restoreYAML validates a configuration and makes it the candidate.
func (s *Server) restoreYAML(b []byte) error {
	tmp, err := os.CreateTemp("", "fwos-upload-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	tmp.Write(b)
	tmp.Close()
	c, err := loadConfig(tmp.Name())
	if err == nil {
		err = c.Validate()
	}
	if err != nil {
		return fmt.Errorf("config tidak valid: %w", err)
	}
	return c.Save(s.a.CandidatePath())
}

func (s *Server) versionOp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	b, err := s.a.VersionData(id)
	if err != nil {
		redirect(w, r, "/backup", "err", "Versi tidak ada.")
		return
	}
	switch r.PathValue("op") {
	case "download":
		attach(w, "config-"+id+".yaml", "application/x-yaml", b)
	case "restore":
		s.mu.Lock()
		err := s.restoreYAML(b)
		s.mu.Unlock()
		if err != nil {
			redirect(w, r, "/backup", "err", err.Error())
			return
		}
		redirect(w, r, "/apply", "msg", "Versi "+id+" menjadi konfigurasi kandidat. Periksa perubahannya di bawah lalu klik Terapkan.")
	default:
		http.NotFound(w, r)
	}
}
