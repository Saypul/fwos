package web

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"fwos/internal/apply"
	"fwos/internal/config"
	"fwos/internal/ids"
)

// idsLoop keeps the rule set fresh: a download every ids.update_hours, and
// an offline rebuild whenever drop.conf or the disabled SIDs change.
func (s *Server) idsLoop() {
	for {
		if c, err := config.Load(s.a.RunningPath()); err == nil && c.IDS.Enabled {
			if build, fetch := s.ids.NeedsBuild(c.IDS.UpdateHours); build {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
				if err := s.ids.Update(ctx, fetch); err != nil && err != ids.ErrBusy {
					log.Printf("ids update: %v", err)
				}
				cancel()
			}
		}
		time.Sleep(time.Minute)
	}
}

func (s *Server) idsPage(w http.ResponseWriter, r *http.Request) {
	cand, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	running, _ := s.running()
	cfg := cand.IDS
	if running != nil {
		cfg = running.IDS
	}
	mem := apply.MemTotalMB()
	s.render(w, r, "ids", cand, map[string]any{
		"IDS": cfg, "Status": s.ids.Status(r.Context()), "MemMB": mem, "LowMem": mem > 0 && mem < 1900, "TooLittle": mem > 0 && mem < apply.IDSMinMemMB,
		"Blocked": ruleCounters()["ips"],
	})
}

func (s *Server) idsAlertsAPI(w http.ResponseWriter, r *http.Request) {
	cursor := r.URL.Query().Get("after")
	if len(cursor) > 64 {
		http.Error(w, "bad cursor", http.StatusBadRequest)
		return
	}
	alerts, stats, next, err := s.ids.ReadAlerts(cursor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if alerts == nil {
		alerts = []ids.Alert{}
	}
	writeJSON(w, map[string]any{"cursor": next, "alerts": alerts, "stats": stats})
}

// rebuild runs an offline rule rebuild in the background after a
// disable/enable; it takes tens of seconds and the page should not wait.
func (s *Server) rebuild() {
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		if err := s.ids.Update(ctx, false); err != nil && err != ids.ErrBusy {
			log.Printf("ids rebuild: %v", err)
		}
	}()
}

func (s *Server) idsDisableAPI(w http.ResponseWriter, r *http.Request) {
	sid, _ := strconv.Atoi(r.PostFormValue("sid"))
	if err := s.ids.Disable(sid, r.PostFormValue("note")); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	s.rebuild()
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) idsEnable(w http.ResponseWriter, r *http.Request) {
	sid, _ := strconv.Atoi(r.PostFormValue("sid"))
	if err := s.ids.Enable(sid); err != nil {
		redirect(w, r, "/ids", "err", err.Error())
		return
	}
	s.rebuild()
	redirect(w, r, "/ids", "msg", "SID "+strconv.Itoa(sid)+" diaktifkan lagi; rule sedang dibangun ulang.")
}

func (s *Server) idsUpdate(w http.ResponseWriter, r *http.Request) {
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		if err := s.ids.Update(ctx, true); err != nil && err != ids.ErrBusy {
			log.Printf("ids update: %v", err)
		}
	}()
	redirect(w, r, "/ids", "msg", "Update rule dimulai di latar belakang (bisa beberapa menit). Muat ulang halaman untuk melihat hasilnya.")
}
