package web

import (
	"encoding/json"
	"net/http"

	"fwos/internal/config"
)

// activeDevices lists the kernel devices of the running config, falling
// back to the candidate before the first apply.
func (s *Server) activeDevices() []string {
	c, err := config.Load(s.a.RunningPath())
	if err != nil {
		if c, err = s.load(); err != nil {
			return nil
		}
	}
	devs := make([]string, len(c.Interfaces))
	for i, iface := range c.Interfaces {
		devs[i] = iface.Device()
	}
	return devs
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (s *Server) trafficPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "traffic", c, nil)
}

func (s *Server) logsPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "logs", c, nil)
}

type trafficSeries struct {
	Dev    string  `json:"dev"`
	Name   string  `json:"name"`
	Zone   string  `json:"zone"`
	Points []point `json:"points"`
}

func (s *Server) trafficAPI(w http.ResponseWriter, r *http.Request) {
	c, err := config.Load(s.a.RunningPath())
	if err != nil {
		if c, err = s.load(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
	}
	day := r.URL.Query().Get("range") == "24h"
	step := fineStep
	if day {
		step = coarseStep
	}
	out := struct {
		Step   int             `json:"step"`
		Series []trafficSeries `json:"series"`
	}{Step: int(step.Seconds())}
	for _, i := range c.Interfaces {
		out.Series = append(out.Series, trafficSeries{i.Device(), i.Name, i.Zone, s.traffic.series(i.Device(), day)})
	}
	writeJSON(w, out)
}

func (s *Server) logsAPI(w http.ResponseWriter, r *http.Request) {
	cursor := r.URL.Query().Get("after")
	if len(cursor) > 512 {
		http.Error(w, "bad cursor", http.StatusBadRequest)
		return
	}
	entries, next, err := readLogs(s.journal, cursor)
	if err != nil {
		http.Error(w, "journalctl: "+err.Error(), http.StatusBadGateway)
		return
	}
	// Per-rule log prefixes carry only the rule id; resolve its chain.
	if c, err := s.load(); err == nil {
		for i := range entries {
			if j := c.RuleIndex(entries[i].Rule); j >= 0 {
				entries[i].Chain = c.Rules[j].Chain
			}
		}
	}
	if entries == nil {
		entries = []logEntry{}
	}
	writeJSON(w, map[string]any{"cursor": next, "entries": entries})
}
