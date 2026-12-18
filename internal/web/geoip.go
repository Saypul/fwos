package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"fwos/internal/config"
)

// geoLoop keeps the country sets filled for the running config.
func (s *Server) geoLoop() {
	for {
		if c, err := config.Load(s.a.RunningPath()); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			if err := s.geo.Sync(ctx, c, false); err != nil {
				log.Printf("geoip: %v", err)
				s.emit("lists", "warning", "geoip", "Data Geo-IP gagal diperbarui", err.Error())
			}
			cancel()
		}
		time.Sleep(10 * time.Minute)
	}
}

type country struct{ Code, Name string }

func countryList() []country {
	out := make([]country, 0, len(config.Countries))
	for code, name := range config.Countries {
		out = append(out, country{code, name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) geoPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	run, _ := s.running()
	if run == nil {
		run = c
	}
	data := map[string]any{"Status": s.geo.Status(), "Run": run.GeoIP, "Countries": countryList(), "Names": config.Countries,
		"Counters": ruleCounters()}
	if q := strings.TrimSpace(r.URL.Query().Get("ip")); q != "" {
		data["Query"] = q
		if a, err := netip.ParseAddr(q); err != nil {
			data["QueryErr"] = "bukan alamat IP"
		} else if cc, ok := s.geo.Lookup(a); ok {
			data["QueryCC"] = cc
		}
	}
	s.render(w, r, "geoip", c, data)
}

func (s *Server) geoSettings(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/geoip", func(c *config.Config) error {
		g := &c.GeoIP
		var err error
		if g.UpdateHours, err = formInt(r, "update_hours", g.UpdateHours); err != nil {
			return err
		}
		g.Zones = formZones(r, "zones")
		g.Mode = r.PostFormValue("mode")
		g.Outbound = checked(r, "outbound")
		g.Countries = nil
		for _, cc := range fields(r.PostFormValue("countries")) {
			cc = strings.ToUpper(cc)
			if !strings.Contains(strings.Join(g.Countries, ","), cc) {
				g.Countries = append(g.Countries, cc)
			}
		}
		g.Allow = fields(r.PostFormValue("allow"))
		switch src := r.PostFormValue("source"); src {
		case "":
		case "custom":
			g.Source, g.Source6 = strings.TrimSpace(r.PostFormValue("source_v4")), strings.TrimSpace(r.PostFormValue("source_v6"))
		default:
			s, ok := config.GeoIPSources[src]
			if !ok {
				return fmt.Errorf("sumber data %q tidak dikenal", src)
			}
			g.Source, g.Source6 = s[0], s[1]
		}
		return nil
	})
}

func (s *Server) geoUpdate(w http.ResponseWriter, r *http.Request) {
	c, err := s.running()
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		err = s.geo.Sync(ctx, c, true)
		cancel()
	}
	if err != nil {
		redirect(w, r, "/geoip", "err", err.Error())
		return
	}
	redirect(w, r, "/geoip", "msg", "Data negara diperbarui.")
}
