package web

import (
	"context"
	"log"
	"net/http"
	"slices"
	"time"

	"fwos/internal/blocklist"
	"fwos/internal/config"
)

// running returns the active config, or the candidate before the first apply.
func (s *Server) running() (*config.Config, error) {
	if c, err := config.Load(s.a.RunningPath()); err == nil {
		return c, nil
	}
	return s.load()
}

// blocklistLoop restores manual blocks at start-up and refreshes feeds
// whenever they are older than blocklist.update_hours.
func (s *Server) blocklistLoop() {
	if err := s.bl.Sync(); err != nil {
		log.Printf("blocklist sync: %v", err)
	}
	for {
		if c, err := config.Load(s.a.RunningPath()); err == nil && c.Blocklist.Active() && s.bl.Due(c.Blocklist.UpdateHours) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			if err := s.bl.Update(ctx, c.Blocklist.Feeds); err != nil {
				log.Printf("blocklist update: %v", err)
			}
			cancel()
		}
		time.Sleep(time.Minute)
	}
}

type feedRow struct {
	config.Feed
	State blocklist.FeedState
}

func (s *Server) blocklistPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.running()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	st := s.bl.Status()
	var rows []feedRow
	total := 0
	for _, f := range c.Blocklist.Feeds {
		rows = append(rows, feedRow{f, st.Feeds[f.Name]})
		if !f.Disabled {
			total += st.Feeds[f.Name].Count
		}
	}
	cnt := ruleCounters()
	// The page shows the running blocklist, but the layout wants the
	// candidate for its hostname/dirty state.
	cand, _ := s.load()
	if cand == nil {
		cand = c
	}
	s.render(w, r, "blocklist", cand, map[string]any{
		"BL": c.Blocklist, "Feeds": rows, "FeedTotal": total, "Status": st, "Bans": s.bl.AutoBans(),
		"DropFeed": cnt["bl-feed"].Packets, "DropOut": cnt["bl-feed-out"].Packets,
		"DropManual": cnt["bl-manual"].Packets, "DropAuto": cnt["bl-auto"].Packets,
	})
}

func (s *Server) blocklistUpdate(w http.ResponseWriter, r *http.Request) {
	c, err := s.running()
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		err = s.bl.Update(ctx, c.Blocklist.Feeds)
		cancel()
	}
	if err != nil {
		redirect(w, r, "/blocklist", "err", err.Error())
		return
	}
	redirect(w, r, "/blocklist", "msg", "Feed diperbarui.")
}

var durations = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "168h": 7 * 24 * time.Hour, "0": 0}

func (s *Server) addBlock(r *http.Request) error {
	d, ok := durations[r.PostFormValue("duration")]
	if !ok {
		d = 24 * time.Hour
	}
	c, err := s.running()
	if err != nil {
		return err
	}
	return s.bl.Add(r.PostFormValue("addr"), r.PostFormValue("comment"), d, blocklist.Protected(c))
}

func (s *Server) blocklistAdd(w http.ResponseWriter, r *http.Request) {
	if err := s.addBlock(r); err != nil {
		redirect(w, r, "/blocklist", "err", err.Error())
		return
	}
	redirect(w, r, "/blocklist", "msg", "Diblokir: "+r.PostFormValue("addr"))
}

func (s *Server) blocklistRemove(w http.ResponseWriter, r *http.Request) {
	if err := s.bl.Remove(r.PostFormValue("addr")); err != nil {
		redirect(w, r, "/blocklist", "err", err.Error())
		return
	}
	redirect(w, r, "/blocklist", "msg", "Blokir dicabut: "+r.PostFormValue("addr"))
}

func (s *Server) blocklistAuto(w http.ResponseWriter, r *http.Request) {
	addr := r.PostFormValue("addr")
	if !slices.ContainsFunc(s.bl.AutoBans(), func(b blocklist.AutoBan) bool { return b.Addr == addr }) {
		redirect(w, r, "/blocklist", "err", addr+" tidak ada di daftar auto-ban")
		return
	}
	var err error
	switch r.PathValue("op") {
	case "unban":
		err = s.bl.Unban(addr)
	case "promote":
		var c *config.Config
		if c, err = s.running(); err == nil {
			if err = s.bl.Add(addr, "dari auto-ban", 0, blocklist.Protected(c)); err == nil {
				err = s.bl.Unban(addr)
			}
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		redirect(w, r, "/blocklist", "err", err.Error())
		return
	}
	redirect(w, r, "/blocklist", "msg", "OK: "+addr)
}

// blockAPI backs the "Blokir" buttons on the log page.
func (s *Server) blockAPI(w http.ResponseWriter, r *http.Request) {
	if err := s.addBlock(r); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
