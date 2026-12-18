package web

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"fwos/internal/apps"
	"fwos/internal/config"
)

type appGroup struct {
	Category string
	Apps     []apps.App
}

func appCatalog(c *config.Config) []appGroup {
	var groups []appGroup
	add := func(a apps.App) {
		if n := len(groups); n > 0 && groups[n-1].Category == a.Category {
			groups[n-1].Apps = append(groups[n-1].Apps, a)
			return
		}
		groups = append(groups, appGroup{Category: a.Category, Apps: []apps.App{a}})
	}
	for _, id := range apps.IDs() {
		add(apps.Catalog[id])
	}
	for _, a := range c.Apps.Custom {
		ca, _ := c.App(a.ID)
		add(ca)
	}
	return groups
}

func (s *Server) appsPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	edit := config.AppRule{}
	if i := slices.IndexFunc(c.Apps.Rules, func(x config.AppRule) bool { return x.Name == r.URL.Query().Get("edit") }); i >= 0 {
		edit = c.Apps.Rules[i]
	}
	names := map[string]string{}
	for _, g := range appCatalog(c) {
		for _, a := range g.Apps {
			names[a.ID] = a.Name
		}
	}
	s.render(w, r, "apps", c, map[string]any{"Catalog": appCatalog(c), "Edit": edit, "Names": names, "Counters": ruleCounters(),
		"Days": config.Weekdays, "DayNames": map[string]string{"mon": "Sen", "tue": "Sel", "wed": "Rab", "thu": "Kam", "fri": "Jum", "sat": "Sab", "sun": "Min"}})
}

func (s *Server) appRuleSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/apps", func(c *config.Config) error {
		rule := config.AppRule{Name: strings.TrimSpace(f("name")), Zones: formZones(r, "zones"), Apps: formZones(r, "apps"),
			Days: formZones(r, "days"), From: strings.TrimSpace(f("from")), To: strings.TrimSpace(f("to")), Disabled: checked(r, "disabled")}
		if len(rule.Days) == 7 {
			rule.Days = nil
		}
		if orig := f("orig"); orig != "" {
			i := slices.IndexFunc(c.Apps.Rules, func(x config.AppRule) bool { return x.Name == orig })
			if i < 0 {
				return fmt.Errorf("aturan %s tidak ada", orig)
			}
			c.Apps.Rules[i] = rule
			return nil
		}
		c.Apps.Rules = append(c.Apps.Rules, rule)
		return nil
	})
}

func (s *Server) appRuleOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	s.mutate(w, r, "/apps", func(c *config.Config) error {
		i := slices.IndexFunc(c.Apps.Rules, func(x config.AppRule) bool { return x.Name == name })
		if i < 0 {
			return fmt.Errorf("aturan %s tidak ada", name)
		}
		switch op {
		case "toggle":
			c.Apps.Rules[i].Disabled = !c.Apps.Rules[i].Disabled
		case "delete":
			c.Apps.Rules = slices.Delete(c.Apps.Rules, i, i+1)
		default:
			return fmt.Errorf("operasi %q tidak dikenal", op)
		}
		return nil
	})
}

func (s *Server) customAppSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/apps", func(c *config.Config) error {
		a := config.CustomApp{ID: strings.TrimSpace(f("id")), Name: strings.TrimSpace(f("name")), Domains: fields(strings.ToLower(f("domains"))), Networks: fields(f("networks"))}
		if i := slices.IndexFunc(c.Apps.Custom, func(x config.CustomApp) bool { return x.ID == a.ID }); i >= 0 {
			c.Apps.Custom[i] = a
		} else {
			c.Apps.Custom = append(c.Apps.Custom, a)
		}
		return nil
	})
}

func (s *Server) customAppDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mutate(w, r, "/apps", func(c *config.Config) error {
		for _, rule := range c.Apps.Rules {
			if slices.Contains(rule.Apps, id) {
				return fmt.Errorf("aplikasi %s masih dipakai aturan %s", id, rule.Name)
			}
		}
		c.Apps.Custom = slices.DeleteFunc(c.Apps.Custom, func(x config.CustomApp) bool { return x.ID == id })
		return nil
	})
}
