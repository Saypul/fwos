package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"fwos/internal/blocklist"
	"fwos/internal/config"
	"fwos/internal/render"
	"fwos/internal/users"
)

// The automation API: /api/v1, JSON, authenticated with API tokens
// (Authorization: Bearer bnt_...). Configuration changes go to the
// candidate exactly like panel edits and take effect with apply.

type apiKey struct{}

func apiError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"error": msg})
}

func apiJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// asJSON turns a YAML-tagged value into plain JSON data with the same
// field names as config.yaml.
func asJSON(v any) any {
	b, _ := yaml.Marshal(v)
	var out any
	yaml.Unmarshal(b, &out)
	return out
}

// fromJSON decodes a JSON body into a YAML-tagged value.
func fromJSON(r io.Reader, dst any) error {
	var v any
	if err := json.NewDecoder(io.LimitReader(r, 4<<20)).Decode(&v); err != nil {
		return fmt.Errorf("JSON tidak valid: %w", err)
	}
	b, _ := yaml.Marshal(v)
	return yaml.Unmarshal(b, dst)
}

func apiToken(r *http.Request) users.Token {
	t, _ := r.Context().Value(apiKey{}).(users.Token)
	return t
}

func apiWho(r *http.Request) string { return "api:" + apiToken(r).Name + "@" + clientIP(r) }

// apiHandler authenticates tokens and enforces their role.
func (s *Server) apiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, staticFS(), "openapi.json")
	})
	mux.HandleFunc("GET /api/v1/status", s.apiStatus)
	mux.HandleFunc("GET /api/v1/config", s.apiConfigGet)
	mux.HandleFunc("PUT /api/v1/config", s.apiConfigPut)
	mux.HandleFunc("GET /api/v1/diff", s.apiDiff)
	mux.HandleFunc("POST /api/v1/apply", s.apiApply)
	mux.HandleFunc("POST /api/v1/confirm", s.apiConfirm)
	mux.HandleFunc("POST /api/v1/rollback", s.apiRollback)
	mux.HandleFunc("POST /api/v1/discard", s.apiDiscard)
	mux.HandleFunc("GET /api/v1/rules", s.apiRules)
	mux.HandleFunc("POST /api/v1/rules", s.apiRuleAdd)
	mux.HandleFunc("PUT /api/v1/rules/{id}", s.apiRulePut)
	mux.HandleFunc("DELETE /api/v1/rules/{id}", s.apiRuleDelete)
	mux.HandleFunc("GET /api/v1/objects", s.apiObjects)
	mux.HandleFunc("PUT /api/v1/objects/{name}", s.apiObjectPut)
	mux.HandleFunc("DELETE /api/v1/objects/{name}", s.apiObjectDelete)
	mux.HandleFunc("GET /api/v1/blocklist", s.apiBlocklist)
	mux.HandleFunc("POST /api/v1/blocklist", s.apiBlockAdd)
	mux.HandleFunc("DELETE /api/v1/blocklist", s.apiBlockDelete)
	mux.HandleFunc("GET /api/v1/versions", s.apiVersions)
	mux.HandleFunc("GET /api/v1/versions/{id}", s.apiVersion)
	mux.HandleFunc("GET /api/v1/events", s.apiEvents)
	mux.HandleFunc("GET /api/v1/wan", func(w http.ResponseWriter, r *http.Request) { apiJSON(w, s.wan.Status()) })
	mux.HandleFunc("GET /api/v1/ha", s.apiHA)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if r.URL.Path == "/api/v1/openapi.json" { // public: the description only
			mux.ServeHTTP(w, r)
			return
		}
		if s.auth.locked(ip) {
			apiError(w, http.StatusTooManyRequests, errLocked.Error())
			return
		}
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			apiError(w, http.StatusUnauthorized, "kirim header Authorization: Bearer <token>")
			return
		}
		tok, err := s.auth.users.CheckToken(strings.TrimSpace(secret), ip)
		if err != nil {
			s.auth.fail(ip)
			apiError(w, http.StatusUnauthorized, err.Error())
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && tok.Role == users.Viewer {
			apiError(w, http.StatusForbidden, "token "+tok.Name+" (viewer) hanya boleh membaca")
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), apiKey{}, tok)))
	})
}

// apiMutate edits the candidate like the panel does (validated and
// rendered before it is saved).
func (s *Server) apiMutate(w http.ResponseWriter, fn func(*config.Config) error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	if err == nil {
		err = fn(c)
	}
	if err == nil {
		_, err = render.All(c, nil)
	}
	if err == nil {
		err = c.Save(s.a.CandidatePath())
	}
	if err != nil {
		apiError(w, http.StatusUnprocessableEntity, err.Error())
		return false
	}
	return true
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	c, err := s.running()
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	deadline, pending := s.a.Pending()
	var devs []string
	for _, i := range c.Interfaces {
		devs = append(devs, i.Device())
	}
	var ifs []map[string]any
	for i, st := range interfaceStatus(devs) {
		ifs = append(ifs, map[string]any{"name": c.Interfaces[i].Name, "dev": st.Dev, "zone": c.Interfaces[i].Zone, "up": st.Up,
			"addresses": st.Addresses, "rx_bytes": st.RxBytes, "tx_bytes": st.TxBytes})
	}
	si := readSysInfo()
	out := map[string]any{"product": Brand, "version": s.Version, "hostname": c.System.Hostname, "pending": pending, "dirty": s.dirty(),
		"uptime": si.Uptime, "load_percent": si.LoadPct, "memory_percent": si.MemPct, "interfaces": ifs, "update_available": s.latestUpdate()}
	if pending {
		out["rollback_at"] = deadline
	}
	apiJSON(w, out)
}

func (s *Server) apiConfigGet(w http.ResponseWriter, r *http.Request) {
	path := s.a.CandidatePath()
	if r.URL.Query().Get("source") == "running" {
		path = s.a.RunningPath()
	}
	if r.URL.Query().Get("format") == "json" {
		c, err := config.Load(path)
		if err != nil {
			apiError(w, 404, err.Error())
			return
		}
		apiJSON(w, asJSON(c))
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		apiError(w, 404, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(b)
}

// apiConfigPut replaces the candidate with a YAML or JSON document.
func (s *Server) apiConfigPut(w http.ResponseWriter, r *http.Request) {
	var c config.Config
	var err error
	if strings.Contains(r.Header.Get("Content-Type"), "json") {
		err = fromJSON(r.Body, &c)
	} else {
		b, rerr := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if rerr != nil {
			apiError(w, 400, rerr.Error())
			return
		}
		err = yaml.Unmarshal(b, &c)
	}
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	c.ApplyDefaults()
	if s.apiMutate(w, func(cur *config.Config) error { *cur = c; return c.Validate() }) {
		apiJSON(w, map[string]any{"ok": true, "dirty": s.dirty()})
	}
}

func (s *Server) apiDiff(w http.ResponseWriter, r *http.Request) {
	cand, _ := os.ReadFile(s.a.CandidatePath())
	run, _ := os.ReadFile(s.a.RunningPath())
	var out []string
	for _, l := range lineDiff(canonical(run), canonical(cand)) {
		if l.Op != " " {
			out = append(out, l.Op+" "+l.Text)
		}
	}
	apiJSON(w, map[string]any{"dirty": len(out) > 0, "changes": out})
}

func (s *Server) apiApply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm *int `json:"confirm"`
	}
	json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	secs := 120
	if req.Confirm != nil {
		secs = *req.Confirm
	}
	if secs != 0 {
		secs = min(max(secs, 30), 1800)
	}
	s.mu.Lock()
	c, err := s.load()
	if err == nil {
		err = s.bl.Preserve(func() error { return s.a.ApplyNote(c, time.Duration(secs)*time.Second, apiWho(r)) })
	}
	s.mu.Unlock()
	if err != nil {
		apiError(w, 422, err.Error())
		return
	}
	s.emit("config", "info", "", "Konfigurasi diterapkan lewat API", apiWho(r)+fmt.Sprintf(", konfirmasi %d detik.", secs))
	out := map[string]any{"ok": true, "pending": secs > 0}
	if t, ok := s.a.Pending(); ok {
		out["rollback_at"] = t
	}
	if secs == 0 {
		go s.haPush()
	}
	apiJSON(w, out)
}

func (s *Server) apiConfirm(w http.ResponseWriter, r *http.Request) {
	if err := s.a.Confirm(); err != nil {
		apiError(w, 409, err.Error())
		return
	}
	go s.haPush()
	apiJSON(w, map[string]any{"ok": true})
}

func (s *Server) apiRollback(w http.ResponseWriter, r *http.Request) {
	if err := s.bl.Preserve(s.a.Rollback); err != nil {
		apiError(w, 409, err.Error())
		return
	}
	s.emit("config", "warning", "", "Konfigurasi di-rollback lewat API", apiWho(r))
	apiJSON(w, map[string]any{"ok": true})
}

func (s *Server) apiDiscard(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.a.RunningPath())
	if err == nil {
		err = os.WriteFile(s.a.CandidatePath(), b, 0o600)
	}
	if err != nil {
		apiError(w, 409, err.Error())
		return
	}
	apiJSON(w, map[string]any{"ok": true})
}

func (s *Server) apiRules(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	cnt := ruleCounters()
	var out []any
	for _, rule := range c.Rules {
		m, _ := asJSON(rule).(map[string]any)
		if m != nil {
			m["hits"] = cnt[rule.ID].Packets
		}
		out = append(out, m)
	}
	apiJSON(w, out)
}

func (s *Server) apiRuleAdd(w http.ResponseWriter, r *http.Request) {
	var rule config.Rule
	if err := fromJSON(r.Body, &rule); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	top := r.URL.Query().Get("position") == "top"
	if s.apiMutate(w, func(c *config.Config) error {
		if rule.ID == "" {
			rule.ID = config.NewID()
		}
		if rule.Proto == "" {
			rule.Proto = "any"
		}
		if top {
			c.Rules = append([]config.Rule{rule}, c.Rules...)
		} else {
			c.Rules = append(c.Rules, rule)
		}
		return nil
	}) {
		w.WriteHeader(http.StatusCreated)
		apiJSON(w, asJSON(rule))
	}
}

func (s *Server) apiRulePut(w http.ResponseWriter, r *http.Request) {
	var rule config.Rule
	if err := fromJSON(r.Body, &rule); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	rule.ID = r.PathValue("id")
	if rule.Proto == "" {
		rule.Proto = "any"
	}
	if s.apiMutate(w, func(c *config.Config) error {
		i := c.RuleIndex(rule.ID)
		if i < 0 {
			return fmt.Errorf("rule %s tidak ada", rule.ID)
		}
		c.Rules[i] = rule
		return nil
	}) {
		apiJSON(w, asJSON(rule))
	}
}

func (s *Server) apiRuleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.apiMutate(w, func(c *config.Config) error {
		i := c.RuleIndex(id)
		if i < 0 {
			return fmt.Errorf("rule %s tidak ada", id)
		}
		c.Rules = slices.Delete(c.Rules, i, i+1)
		return nil
	}) {
		apiJSON(w, map[string]any{"ok": true})
	}
}

func (s *Server) apiObjects(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	apiJSON(w, asJSON(c.Objects))
}

func (s *Server) apiObjectPut(w http.ResponseWriter, r *http.Request) {
	var o config.Object
	if err := fromJSON(r.Body, &o); err != nil {
		apiError(w, 400, err.Error())
		return
	}
	o.Name = r.PathValue("name")
	if s.apiMutate(w, func(c *config.Config) error {
		if p := c.Object(o.Name); p != nil {
			*p = o
		} else {
			c.Objects = append(c.Objects, o)
		}
		return nil
	}) {
		apiJSON(w, asJSON(o))
	}
}

func (s *Server) apiObjectDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.apiMutate(w, func(c *config.Config) error {
		i := slices.IndexFunc(c.Objects, func(o config.Object) bool { return o.Name == name })
		if i < 0 {
			return fmt.Errorf("objek %s tidak ada", name)
		}
		c.Objects = slices.Delete(c.Objects, i, i+1)
		return nil
	}) {
		apiJSON(w, map[string]any{"ok": true})
	}
}

func (s *Server) apiBlocklist(w http.ResponseWriter, r *http.Request) {
	st := s.bl.Status()
	apiJSON(w, map[string]any{"manual": st.Manual, "domains": st.Domains, "auto_bans": s.bl.AutoBans(), "feeds": st.Feeds})
}

// apiBlockAdd blocks an IP, CIDR or domain at once (no apply needed),
// like the panel's manual block.
func (s *Server) apiBlockAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Addr, Duration, Comment string
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Addr == "" {
		apiError(w, 400, `kirim {"addr": "203.0.113.9", "duration": "24h", "comment": "..."}`)
		return
	}
	if req.Duration == "" {
		req.Duration = "24h"
	}
	d, err := time.ParseDuration(req.Duration)
	if req.Duration == "0" {
		d, err = 0, nil
	}
	if err != nil {
		apiError(w, 400, "duration: "+err.Error())
		return
	}
	msg, err := s.addBlockFor(r.Context(), req.Addr, req.Comment, d)
	if err != nil {
		apiError(w, 422, err.Error())
		return
	}
	w.WriteHeader(http.StatusCreated)
	apiJSON(w, map[string]any{"ok": true, "message": msg})
}

func (s *Server) apiBlockDelete(w http.ResponseWriter, r *http.Request) {
	addr := r.URL.Query().Get("addr")
	remove := s.bl.Remove
	if !blocklist.IsAddr(addr) {
		remove = s.bl.RemoveDomain
	}
	if err := remove(addr); err != nil {
		apiError(w, 404, err.Error())
		return
	}
	apiJSON(w, map[string]any{"ok": true})
}

func (s *Server) apiVersions(w http.ResponseWriter, r *http.Request) { apiJSON(w, s.a.Versions()) }

func (s *Server) apiVersion(w http.ResponseWriter, r *http.Request) {
	b, err := s.a.VersionData(r.PathValue("id"))
	if err != nil {
		apiError(w, 404, "versi tidak ada")
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(b)
}

func (s *Server) apiEvents(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 500 {
		n = 100
	}
	h := s.notify.History()
	if len(h) > n {
		h = h[:n]
	}
	apiJSON(w, h)
}

func (s *Server) apiHA(w http.ResponseWriter, r *http.Request) {
	c, err := s.running()
	if err != nil {
		apiError(w, 500, err.Error())
		return
	}
	apiJSON(w, map[string]any{"enabled": c.HA.Enabled, "role": c.HA.Role, "peer": c.HA.Peer, "state": readHAState(s.haStatePath)})
}
