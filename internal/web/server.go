// Package web serves the fwos management UI.
package web

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"fwos/internal/apply"
	"fwos/internal/blocklist"
	"fwos/internal/brand"
	"fwos/internal/captive"
	"fwos/internal/config"
	"fwos/internal/dnsfilter"
	"fwos/internal/fleet"
	"fwos/internal/geoip"
	"fwos/internal/hasync"
	"fwos/internal/ids"
	"fwos/internal/notify"
	"fwos/internal/osupdate"
	"fwos/internal/render"
	"fwos/internal/syslogfwd"
	"fwos/internal/users"
	"fwos/internal/wan"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Brand is the product name shown in the panel.
const Brand = brand.Name

type Server struct {
	a           *apply.Applier
	auth        *auth
	mu          sync.Mutex     // serialises candidate config edits
	bg          sync.WaitGroup // background jobs started by requests (IDS rule builds)
	pages       map[string]*template.Template
	wan         *wan.Monitor
	pkgs        pkgState
	hasync      haSyncState
	haStatePath string
	haTestPort  int // tests: the peer panel's port
	dnsf        *dnsfilter.Manager
	geo         *geoip.Manager
	// outdated() cache, keyed on the running config and ruleset mtimes.
	outdatedMu  sync.Mutex
	outdatedKey string
	outdatedVal bool
	notify      *notify.Notifier
	syslog      *syslogfwd.Forwarder
	stats       *dailyStats
	// kernelLog reads the firewall's kernel log lines since a time
	// (journalSince; replaced in tests).
	kernelLog func(since time.Time) []string
	// unitLog reads a unit's log (journalLines; replaced in tests).
	unitLog func(unit, since string) []string
	// blockedTpl is the stand-alone "site blocked" page.
	blockedTpl *template.Template
	portalTpl  *template.Template
	captive    *captive.Manager
	urls       urlLog
	os         osState
	fleet      *fleet.Manager
	osRun      osupdate.Runner // tests

	traffic *sampler
	journal journalFunc
	bl      *blocklist.Manager
	ids     *ids.Manager
	upd     updateState

	// Version is the running fwos version; with UpdateRepo set the panel
	// checks GitHub for newer releases. UpdateAPI overrides the GitHub API
	// URL (tests).
	Version, UpdateRepo, UpdateAPI string
}

func New(a *apply.Applier) (*Server, error) {
	s := &Server{a: a, auth: newAuth(users.New(a.StateDir())), pages: map[string]*template.Template{}, journal: journalctl}
	s.traffic = newSampler(s.activeDevices, filepath.Join(a.StateDir(), "traffic.json"))
	s.bl = blocklist.New(filepath.Join(a.StateDir(), "blocklist"))
	s.ids = ids.New(a.StateDir())
	s.dnsf = dnsfilter.New(filepath.Join(a.StateDir(), "dns"), func() error { return a.Run("systemctl", "try-restart", "fwos-dns") })
	s.unitLog = journalLines
	s.auth.directory = s.directoryLogin
	s.captive = captive.New(filepath.Join(a.StateDir(), "captive"), filepath.Join(a.StateDir(), "blocklist"))
	s.haStatePath = HAStatePath
	runningCfg := func() (*config.Config, error) { return config.Load(a.RunningPath()) }
	s.notify = notify.New(a.StateDir(), runningCfg)
	s.syslog = syslogfwd.New(runningCfg)
	s.stats = loadDailyStats(filepath.Join(a.StateDir(), "stats.json"))
	s.kernelLog = journalSince
	s.geo = geoip.New(filepath.Join(a.StateDir(), "geoip"), filepath.Join(a.StateDir(), "blocklist"))
	s.wan = wan.New(func() (*config.Config, error) { return config.Load(a.RunningPath()) }, wan.StatePath)
	s.fleet = fleet.New(filepath.Join(a.StateDir(), "fleet.json"))
	s.wan.OnEvent = func(level, text string) { s.emit("wan", level, "", text, "") }
	funcs := template.FuncMap{
		"brand": func() string { return Brand },
		"bytes": humanBytes,
		"join":  strings.Join,
		"inc":   func(i int) int { return i + 1 },
		"has":   slices.Contains[[]string],
		"until": func(t time.Time) int { return max(0, int(time.Until(t).Seconds())) },
		"when": func(t time.Time) string {
			if t.IsZero() {
				return "-"
			}
			return t.Local().Format("02/01 15:04")
		},
		"secs":      func(n int) string { return (time.Duration(n) * time.Second).String() },
		"list":      func(v ...string) []string { return v },
		"hasPrefix": strings.HasPrefix,
		"dur":       func(d time.Duration) string { return d.Round(time.Second).String() },
		"div":       func(a, b uint64) uint64 { return a / max(b, 1) },
		"index1": func(l []cakeTin, i int) *cakeTin {
			if i < len(l) {
				return &l[i]
			}
			return nil
		},
		"ms": func(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) },
		"gwState": func(st wan.State, name string) wan.GatewayState {
			for _, g := range st.Gateways {
				if g.Name == name {
					return g
				}
			}
			return wan.GatewayState{}
		},
	}
	names, err := fs.Glob(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		base := filepath.Base(n)
		if base == "layout.html" || base == "blocked.html" || base == "portal.html" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(assets, "templates/layout.html", n)
		if err != nil {
			return nil, err
		}
		s.pages[strings.TrimSuffix(base, ".html")] = t
	}
	if s.blockedTpl, err = template.New("blocked.html").Funcs(funcs).ParseFS(assets, "templates/blocked.html"); err != nil {
		return nil, err
	}
	if s.portalTpl, err = template.New("portal.html").Funcs(funcs).ParseFS(assets, "templates/portal.html"); err != nil {
		return nil, err
	}
	return s, nil
}

// ListenAndServe serves HTTPS on the configured management port.
func (s *Server) ListenAndServe() error {
	c, err := s.load()
	if err != nil {
		return err
	}
	go s.traffic.run()
	go s.blocklistLoop()
	go s.idsLoop()
	go s.serveBlockPage()
	go s.serveCaptive()
	go s.serveInspect()
	go s.osLoop()
	go s.fleetLoop()
	go s.captiveLoop()
	go s.wanLoop()
	go s.ensurePackages()
	go s.dnsLoop()
	go s.geoLoop()
	go s.alertLoop()
	go s.syslogLoop()
	go s.statsLoop()
	if s.UpdateRepo != "" {
		go s.updateLoop()
	}
	cert, err := loadOrCreateCert(filepath.Join(s.a.StateDir(), "tls"), c.System.Hostname)
	if err != nil {
		return fmt.Errorf("tls: %w", err)
	}
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", c.Management.WebPort),
		Handler:           s.Handler(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := listenAutoTLS(srv.Addr, srv.TLSConfig)
	if err != nil {
		return err
	}
	log.Printf("fwos web UI on https://0.0.0.0%s (http:// redirects)", srv.Addr)
	return srv.Serve(ln)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(staticFS())))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginPost)
	mux.HandleFunc("POST "+hasync.Path, s.haReceive)
	mux.Handle("/api/v1/", s.apiHandler())
	mux.HandleFunc("GET /login/2fa", s.login2FAPage)
	mux.HandleFunc("POST /login/2fa", s.login2FAPost)

	authed := http.NewServeMux()
	authed.HandleFunc("GET /{$}", s.dashboard)
	authed.HandleFunc("POST /logout", s.logout)
	authed.HandleFunc("GET /rules", s.rulesPage)
	authed.HandleFunc("POST /rules/save", s.ruleSave)
	authed.HandleFunc("POST /rules/{id}/{op}", s.ruleOp)
	authed.HandleFunc("GET /objects", s.objectsPage)
	authed.HandleFunc("POST /objects/save", s.objectSave)
	authed.HandleFunc("POST /objects/{name}/delete", s.objectDelete)
	authed.HandleFunc("GET /config", s.configPage)
	authed.HandleFunc("POST /config", s.configSave)
	authed.HandleFunc("GET /apply", s.applyPage)
	authed.HandleFunc("POST /apply", s.applyPost)
	authed.HandleFunc("POST /reapply", s.reapplyPost)
	authed.HandleFunc("POST /confirm", s.confirmPost)
	authed.HandleFunc("POST /rollback", s.rollbackPost)
	authed.HandleFunc("POST /discard", s.discardPost)
	authed.HandleFunc("GET /traffic", s.trafficPage)
	authed.HandleFunc("GET /logs", s.logsPage)
	authed.HandleFunc("GET /api/traffic", s.trafficAPI)
	authed.HandleFunc("GET /api/logs", s.logsAPI)
	authed.HandleFunc("GET /blocklist", s.blocklistPage)
	authed.HandleFunc("POST /blocklist/update", s.blocklistUpdate)
	authed.HandleFunc("POST /blocklist/manual/add", s.blocklistAdd)
	authed.HandleFunc("POST /blocklist/manual/remove", s.blocklistRemove)
	authed.HandleFunc("POST /blocklist/auto/{op}", s.blocklistAuto)
	authed.HandleFunc("POST /api/block", s.blockAPI)
	authed.HandleFunc("GET /ids", s.idsPage)
	authed.HandleFunc("GET /api/ids/alerts", s.idsAlertsAPI)
	authed.HandleFunc("POST /api/ids/disable", s.idsDisableAPI)
	authed.HandleFunc("POST /ids/update", s.idsUpdate)
	authed.HandleFunc("POST /ids/enable", s.idsEnable)
	authed.HandleFunc("GET /network", s.networkPage)
	authed.HandleFunc("POST /network/interfaces/save", s.interfaceSave)
	authed.HandleFunc("POST /network/interfaces/delete", s.interfaceDelete)
	authed.HandleFunc("POST /network/links/save", s.linkSave)
	authed.HandleFunc("POST /network/links/delete", s.linkDelete)
	authed.HandleFunc("POST /network/routes/save", s.routeSave)
	authed.HandleFunc("POST /network/routes/delete", s.routeDelete)
	authed.HandleFunc("POST /network/system", s.systemSave)
	authed.HandleFunc("POST /network/management", s.managementSave)
	authed.HandleFunc("POST /blocklist/settings", s.blocklistSettings)
	authed.HandleFunc("POST /blocklist/feeds/add", s.feedSave)
	authed.HandleFunc("POST /blocklist/feeds/{name}/{op}", s.feedOp)
	authed.HandleFunc("POST /wireguard/settings", s.wireguardSettings)
	authed.HandleFunc("POST /ids/settings", s.idsSettings)
	authed.HandleFunc("GET /wireguard", s.wireguardPage)
	authed.HandleFunc("POST /wireguard/peers/add", s.wireguardAdd)
	authed.HandleFunc("POST /wireguard/peers/{name}/{op}", s.wireguardPeerOp)
	authed.HandleFunc("GET /nat", s.natPage)
	authed.HandleFunc("POST /nat/forwards/save", s.natForwardSave)
	authed.HandleFunc("POST /nat/source/save", s.natSourceSave)
	authed.HandleFunc("POST /nat/{kind}/{id}/{op}", s.natOp)
	authed.HandleFunc("GET /routing", s.routingPage)
	authed.HandleFunc("POST /routing", s.routingSettings)
	authed.HandleFunc("POST /routing/neighbors", s.bgpNeighborSave)
	authed.HandleFunc("POST /routing/neighbors/{addr}/{op}", s.bgpNeighborOp)
	authed.HandleFunc("GET /wan", s.wanPage)
	authed.HandleFunc("POST /wan/settings", s.wanSettings)
	authed.HandleFunc("POST /wan/gateways/save", s.wanGatewaySave)
	authed.HandleFunc("POST /wan/adopt", s.wanAdopt)
	authed.HandleFunc("POST /wan/gateways/{name}/{op}", s.wanGatewayOp)
	authed.HandleFunc("POST /wan/policies/save", s.wanPolicySave)
	authed.HandleFunc("POST /wan/policies/{name}/{op}", s.wanPolicyOp)
	authed.HandleFunc("GET /dhcp", s.dhcpPage)
	authed.HandleFunc("POST /dhcp/servers/save", s.dhcpServerSave)
	authed.HandleFunc("POST /dhcp/servers/{iface}/delete", s.dhcpServerDelete)
	authed.HandleFunc("POST /dhcp/static", s.dhcpStatic)
	authed.HandleFunc("POST /dhcp/static/delete", s.dhcpStaticDelete)
	authed.HandleFunc("POST /dhcp/relay", s.dhcpRelaySave)
	authed.HandleFunc("GET /dns", s.dnsPage)
	authed.HandleFunc("POST /dns/settings", s.dnsSettings)
	authed.HandleFunc("POST /dns/records", s.dnsRecord)
	authed.HandleFunc("POST /dns/domains/{kind}", s.dnsDomain)
	authed.HandleFunc("POST /dns/lists", s.dnsList)
	authed.HandleFunc("POST /dns/update", s.dnsUpdate)
	authed.HandleFunc("GET /ntp", s.ntpPage)
	authed.HandleFunc("POST /ntp/settings", s.ntpSettings)
	authed.HandleFunc("GET /geoip", s.geoPage)
	authed.HandleFunc("POST /geoip/settings", s.geoSettings)
	authed.HandleFunc("POST /geoip/update", s.geoUpdate)
	authed.HandleFunc("GET /account", s.accountPage)
	authed.HandleFunc("POST /account/password", s.accountPassword)
	authed.HandleFunc("POST /account/2fa/{op}", s.account2FA)
	authed.HandleFunc("GET /users", s.usersPage)
	authed.HandleFunc("POST /users/add", s.userAdd)
	authed.HandleFunc("POST /users/ldap", s.ldapSettings)
	authed.HandleFunc("POST /users/radius", s.radiusSettings)
	authed.HandleFunc("POST /users/tokens/add", s.tokenAdd)
	authed.HandleFunc("POST /users/tokens/{name}/delete", s.tokenDelete)
	authed.HandleFunc("POST /users/{name}/{op}", s.userOp)
	authed.HandleFunc("GET /openvpn", s.openvpnPage)
	authed.HandleFunc("POST /openvpn/settings", s.openvpnSettings)
	authed.HandleFunc("POST /openvpn/clients", s.openvpnClient)
	authed.HandleFunc("POST /openvpn/clients/{name}/download", s.openvpnDownload)
	authed.HandleFunc("GET /ipsec", s.ipsecPage)
	authed.HandleFunc("POST /ipsec/save", s.ipsecSave)
	authed.HandleFunc("POST /ipsec/{name}/{op}", s.ipsecOp)
	authed.HandleFunc("GET /fleet", s.fleetPage)
	authed.HandleFunc("POST /fleet", s.fleetAdd)
	authed.HandleFunc("POST /fleet/block", s.fleetBlock)
	authed.HandleFunc("POST /fleet/{name}/{op}", s.fleetOp)
	authed.HandleFunc("GET /snmp", s.snmpPage)
	authed.HandleFunc("POST /snmp", s.snmpSave)
	authed.HandleFunc("GET /apps", s.appsPage)
	authed.HandleFunc("POST /apps/rules", s.appRuleSave)
	authed.HandleFunc("POST /apps/rules/{name}/{op}", s.appRuleOp)
	authed.HandleFunc("POST /apps/custom", s.customAppSave)
	authed.HandleFunc("POST /apps/custom/{id}/delete", s.customAppDelete)
	authed.HandleFunc("GET /inspect", s.inspectPage)
	authed.HandleFunc("POST /inspect/settings", s.inspectSettings)
	authed.HandleFunc("POST /inspect/ca", s.inspectCA)
	authed.HandleFunc("GET /captive", s.captiveAdmin)
	authed.HandleFunc("POST /captive/settings", s.captiveSettings)
	authed.HandleFunc("POST /captive/vouchers", s.captiveVouchers)
	authed.HandleFunc("POST /captive/kick", s.captiveKick)
	authed.HandleFunc("GET /ha", s.haPage)
	authed.HandleFunc("POST /ha/settings", s.haSettings)
	authed.HandleFunc("POST /ha/sync", s.haSyncNow)
	authed.HandleFunc("GET /qos", s.qosPage)
	authed.HandleFunc("POST /qos/links", s.qosLink)
	authed.HandleFunc("POST /qos/classes", s.qosClass)
	authed.HandleFunc("POST /qos/limits", s.qosLimit)
	authed.HandleFunc("GET /backup", s.backupPage)
	authed.HandleFunc("POST /backup/download", s.backupDownload)
	authed.HandleFunc("POST /backup/restore", s.backupRestore)
	authed.HandleFunc("POST /backup/versions/{id}/{op}", s.versionOp)
	authed.HandleFunc("GET /report", s.reportPage)
	authed.HandleFunc("GET /notify", s.notifyPage)
	authed.HandleFunc("POST /notify/settings", s.notifySettings)
	authed.HandleFunc("POST /notify/test", s.notifyTest)
	authed.HandleFunc("POST /notify/syslog", s.syslogSave)
	authed.HandleFunc("GET /ddos", s.ddosPage)
	authed.HandleFunc("POST /ddos/settings", s.ddosSettings)
	authed.HandleFunc("POST /ddos/services/add", s.ddosServiceAdd)
	authed.HandleFunc("POST /ddos/services/{key}/delete", s.ddosServiceDelete)
	authed.HandleFunc("POST /ddos/block", s.ddosBlock)
	authed.HandleFunc("GET /system", s.systemPage)
	authed.HandleFunc("POST /system/token", s.systemToken)
	authed.HandleFunc("POST /system/check", s.systemCheck)
	authed.HandleFunc("POST /system/update", s.systemUpdate)
	authed.HandleFunc("POST /system/os/check", s.osCheckPost)
	authed.HandleFunc("POST /system/os/install", s.osInstall)
	authed.HandleFunc("POST /system/os/auto", s.osAuto)
	authed.HandleFunc("POST /system/reboot", s.osReboot)
	mux.Handle("/", s.requireAuth(authed))

	return secureHeaders(mux)
}

func staticFS() fs.FS {
	static, _ := fs.Sub(assets, "static")
	return static
}

func secureHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := s.auth.session(r)
		if sess == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost &&
			subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.csrf)) != 1 {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		account := r.URL.Path == "/account" || strings.HasPrefix(r.URL.Path, "/account/") || r.URL.Path == "/logout"
		if sess.setup2FA && !account {
			redirect(w, r, "/account", "err", "Aktifkan verifikasi dua langkah (2FA) dulu: diwajibkan untuk semua akun.")
			return
		}
		if !allowed(sess.role, r.Method, r.URL.Path) {
			if r.Method == http.MethodGet {
				http.Error(w, "Akun "+sess.user+" ("+sess.role+") tidak boleh membuka halaman ini.", http.StatusForbidden)
				return
			}
			redirect(w, r, backTo(r, refererPath(r)), "err", "Akun "+sess.user+" ("+sess.role+") hanya boleh melihat, tidak mengubah.")
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	})
}

type page struct {
	Page     string
	CSRF     string
	Hostname string
	Pending  bool
	Deadline time.Time
	Dirty    bool
	Outdated bool   // running config not yet applied with this version's rules
	Back     string // current page, where apply/confirm return to
	Version  string
	Update   string // newer release available
	User     string // signed-in account
	Role     string
	Msg, Err string
	Cfg      *config.Config
	Data     any
	Q        url.Values // query parameters: which item an edit form is for
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, c *config.Config, data any) {
	var csrf, user, role string
	if sess, ok := r.Context().Value(ctxKey{}).(*session); ok {
		csrf, user, role = sess.csrf, sess.user, sess.role
	}
	p := page{Page: name, CSRF: csrf, Cfg: c, Data: data,
		Msg: r.URL.Query().Get("msg"), Err: r.URL.Query().Get("err"), Q: r.URL.Query()}
	if c != nil {
		p.Hostname = c.System.Hostname
	}
	p.Deadline, p.Pending = s.a.Pending()
	p.Dirty = s.dirty()
	p.Outdated = !p.Pending && !p.Dirty && s.outdated()
	p.Back, p.Version, p.Update = r.URL.Path, s.Version, s.latestUpdate()
	p.User, p.Role = user, role
	// Render to a buffer: a template error must not leave half a page.
	var buf bytes.Buffer
	if err := s.pages[name].Execute(&buf, p); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	buf.WriteTo(w)
}

// backTo is the page a form came from (its "back" field) if that is a
// local path, else def.
func backTo(r *http.Request, def string) string {
	b := r.PostFormValue("back")
	if !strings.HasPrefix(b, "/") || strings.HasPrefix(b, "//") || strings.ContainsAny(b, "\\?#\r\n") {
		return def
	}
	return b
}

func redirect(w http.ResponseWriter, r *http.Request, to, key, msg string) {
	if msg != "" {
		to += "?" + key + "=" + url.QueryEscape(msg)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// load returns the candidate config, falling back to the running one.
func (s *Server) load() (*config.Config, error) {
	c, err := config.Load(s.a.CandidatePath())
	if errors.Is(err, os.ErrNotExist) {
		return config.Load(s.a.RunningPath())
	}
	return c, err
}

// dirty reports whether the candidate differs from what is running.
func (s *Server) dirty() bool {
	cand, err1 := os.ReadFile(s.a.CandidatePath())
	run, err2 := os.ReadFile(s.a.RunningPath())
	if err1 != nil {
		return false
	}
	return err2 != nil || canonical(cand) != canonical(run)
}

func canonical(b []byte) string {
	var c config.Config
	if yaml.Unmarshal(b, &c) != nil {
		return string(b)
	}
	out, _ := yaml.Marshal(c)
	return string(out)
}

// mutate edits the candidate config; the change is only saved if the
// result validates and renders.
func (s *Server) mutate(w http.ResponseWriter, r *http.Request, back string, fn func(*config.Config) error) {
	s.mutateMsg(w, r, back, func(c *config.Config) (string, error) { return "", fn(c) })
}

// mutateMsg is mutate for edits that report something extra on success.
func (s *Server) mutateMsg(w http.ResponseWriter, r *http.Request, back string, fn func(*config.Config) (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	var extra string
	if err == nil {
		extra, err = fn(c)
	}
	if err == nil {
		_, err = render.All(c, nil)
	}
	if err == nil {
		err = c.Save(s.a.CandidatePath())
	}
	if err != nil {
		redirect(w, r, back, "err", err.Error())
		return
	}
	msg := "Tersimpan. Klik Terapkan di atas untuk mengaktifkan."
	if extra != "" {
		msg = extra + " " + msg
	}
	redirect(w, r, back, "msg", msg)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	// The hostname tells which firewall this is, as on commercial units.
	c, _ := s.running()
	s.render(w, r, "login", c, nil)
}

func (s *Server) require2FA() bool {
	c, err := s.running()
	return err == nil && c.Management.Require2FA
}

func (s *Server) setSession(w http.ResponseWriter, t string) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: t, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("user")))
	if name == "" {
		name = "admin"
	}
	t, needs2FA, err := s.auth.login(r, name, r.PostFormValue("password"), s.require2FA())
	if err != nil {
		if err == errLocked {
			s.emit("login", "critical", "lock:"+clientIP(r), "Login panel dikunci", "Terlalu banyak percobaan gagal untuk "+name+" dari "+clientIP(r)+".")
		} else {
			s.emit("login", "warning", "fail:"+clientIP(r), "Login panel gagal", "Akun "+name+", password salah, dari "+clientIP(r)+".")
		}
		redirect(w, r, "/login", "err", err.Error())
		return
	}
	if needs2FA {
		http.SetCookie(w, &http.Cookie{Name: mfaCookie, Value: t, Path: "/login", HttpOnly: true, Secure: true,
			SameSite: http.SameSiteStrictMode, MaxAge: int(mfaTTL.Seconds())})
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}
	s.emit("login", "info", "ok:"+name+clientIP(r), "Login panel: "+name, "Dari "+clientIP(r)+".")
	s.setSession(w, t)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) login2FAPage(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie(mfaCookie); err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	c, _ := s.running()
	s.render(w, r, "login", c, map[string]any{"Step2": true})
}

func (s *Server) login2FAPost(w http.ResponseWriter, r *http.Request) {
	ck, err := r.Cookie(mfaCookie)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	t, recovery, err := s.auth.verify2FA(r, ck.Value, r.PostFormValue("code"), s.require2FA())
	if err != nil {
		s.emit("login", "warning", "2fa:"+clientIP(r), "Kode 2FA salah", "Dari "+clientIP(r)+".")
		to := "/login/2fa"
		if !strings.Contains(err.Error(), "kode") {
			to = "/login"
		}
		redirect(w, r, to, "err", err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: mfaCookie, Value: "", Path: "/login", MaxAge: -1})
	s.setSession(w, t)
	sess := s.auth.sessionByToken(t)
	text := "Dari " + clientIP(r) + ", dengan 2FA."
	if recovery {
		text = "Dari " + clientIP(r) + ", memakai kode pemulihan."
	}
	s.emit("login", "info", "ok:"+sess.user+clientIP(r), "Login panel: "+sess.user, text)
	if recovery {
		redirect(w, r, "/account", "msg", "Masuk dengan kode pemulihan. Sisa kodenya berkurang satu; buat kode baru bila perlu.")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.auth.logout(r)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	edit := config.Rule{Chain: config.ChainForward, Proto: "any", Action: "accept"}
	if i := c.RuleIndex(r.URL.Query().Get("edit")); i >= 0 {
		edit = c.Rules[i]
	}
	s.render(w, r, "rules", c, map[string]any{
		"Counters": ruleCounters(), "Edit": edit, "Zones": c.Zones(),
		"Protos": config.Protos, "Actions": config.Actions,
	})
}

func fields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

func (s *Server) ruleSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	rule := config.Rule{
		ID: f("id"), Chain: f("chain"), From: f("from"), To: f("to"),
		Src: fields(f("src")), Dst: fields(f("dst")), Proto: f("proto"), Ports: fields(f("ports")),
		Action: f("action"), Log: f("log") == "on", Disabled: f("disabled") == "on", Comment: strings.TrimSpace(f("comment")),
	}
	if rule.Chain == config.ChainInput {
		rule.To = ""
	}
	s.mutate(w, r, "/rules", func(c *config.Config) error {
		if i := c.RuleIndex(rule.ID); rule.ID != "" && i >= 0 {
			c.Rules[i] = rule
			return nil
		}
		rule.ID = config.NewID()
		if f("position") == "top" {
			c.Rules = append([]config.Rule{rule}, c.Rules...)
		} else {
			c.Rules = append(c.Rules, rule)
		}
		return nil
	})
}

func (s *Server) ruleOp(w http.ResponseWriter, r *http.Request) {
	id, op := r.PathValue("id"), r.PathValue("op")
	s.mutate(w, r, "/rules", func(c *config.Config) error {
		i := c.RuleIndex(id)
		if i < 0 {
			return fmt.Errorf("rule %s tidak ditemukan", id)
		}
		switch op {
		case "delete":
			c.Rules = slices.Delete(c.Rules, i, i+1)
		case "toggle":
			c.Rules[i].Disabled = !c.Rules[i].Disabled
		case "up":
			if i > 0 {
				c.Rules[i-1], c.Rules[i] = c.Rules[i], c.Rules[i-1]
			}
		case "down":
			if i < len(c.Rules)-1 {
				c.Rules[i+1], c.Rules[i] = c.Rules[i], c.Rules[i+1]
			}
		default:
			return fmt.Errorf("operasi %q tidak dikenal", op)
		}
		return nil
	})
}

func (s *Server) objectsPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var edit config.Object
	if o := c.Object(r.URL.Query().Get("edit")); o != nil {
		edit = *o
	}
	s.render(w, r, "objects", c, map[string]any{"Edit": edit})
}

func (s *Server) objectSave(w http.ResponseWriter, r *http.Request) {
	o := config.Object{Name: strings.TrimSpace(r.PostFormValue("name")),
		Addresses: fields(r.PostFormValue("addresses")), Comment: strings.TrimSpace(r.PostFormValue("comment"))}
	s.mutate(w, r, "/objects", func(c *config.Config) error {
		if cur := c.Object(o.Name); cur != nil {
			*cur = o
		} else {
			c.Objects = append(c.Objects, o)
		}
		return nil
	})
}

func (s *Server) objectDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.mutate(w, r, "/objects", func(c *config.Config) error {
		for _, rule := range c.Rules {
			if slices.Contains(rule.Src, name) || slices.Contains(rule.Dst, name) {
				return fmt.Errorf("objek %s masih dipakai rule %s", name, rule.ID)
			}
		}
		if slices.Contains(c.Management.Allow, name) {
			return fmt.Errorf("objek %s masih dipakai di management.allow", name)
		}
		c.Objects = slices.DeleteFunc(c.Objects, func(o config.Object) bool { return o.Name == name })
		return nil
	})
}

func (s *Server) configPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	raw, _ := yaml.Marshal(c)
	s.render(w, r, "config", c, string(raw))
}

func (s *Server) configSave(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/config", func(c *config.Config) error {
		var n config.Config
		dec := yaml.NewDecoder(strings.NewReader(r.PostFormValue("yaml")))
		dec.KnownFields(true)
		if err := dec.Decode(&n); err != nil {
			return fmt.Errorf("YAML tidak valid: %w", err)
		}
		*c = n
		for i := range c.Rules {
			if c.Rules[i].ID == "" {
				c.Rules[i].ID = config.NewID()
			}
			if c.Rules[i].Proto == "" {
				c.Rules[i].Proto = "any"
			}
		}
		return nil
	})
}

func (s *Server) applyPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	cand, _ := os.ReadFile(s.a.CandidatePath())
	run, _ := os.ReadFile(s.a.RunningPath())
	s.render(w, r, "apply", c, lineDiff(canonical(run), canonical(cand)))
}

func (s *Server) applyPost(w http.ResponseWriter, r *http.Request) {
	secs, _ := strconv.Atoi(r.PostFormValue("confirm"))
	secs = min(max(secs, 30), 1800)
	s.mu.Lock()
	c, err := s.load()
	if err == nil {
		err = s.bl.Preserve(func() error { return s.a.ApplyNote(c, time.Duration(secs)*time.Second, "panel "+who(r)) })
	}
	s.mu.Unlock()
	if err != nil {
		redirect(w, r, backTo(r, "/apply"), "err", err.Error())
		return
	}
	s.emit("config", "info", "", "Konfigurasi diterapkan", fmt.Sprintf("Menunggu konfirmasi %d detik.", secs))
	redirect(w, r, backTo(r, "/apply"), "msg", fmt.Sprintf("Diterapkan. Klik Konfirmasi dalam %d detik jika panel masih bisa diakses; kalau tidak, konfigurasi otomatis dikembalikan.", secs))
}

// reapplyPost applies the running configuration again, so an update's new
// rules take effect; confirmed like any apply.
func (s *Server) reapplyPost(w http.ResponseWriter, r *http.Request) {
	secs, _ := strconv.Atoi(r.PostFormValue("confirm"))
	secs = min(max(secs, 30), 1800)
	s.mu.Lock()
	c, err := config.Load(s.a.RunningPath())
	if err == nil {
		err = s.bl.Preserve(func() error {
			return s.a.ApplyNote(c, time.Duration(secs)*time.Second, "panel "+who(r)+" (terapkan ulang)")
		})
	}
	s.mu.Unlock()
	if err != nil {
		redirect(w, r, backTo(r, "/apply"), "err", err.Error())
		return
	}
	s.emit("config", "info", "", "Aturan versi baru diterapkan", fmt.Sprintf("Konfigurasi berjalan diterapkan ulang; menunggu konfirmasi %d detik.", secs))
	redirect(w, r, backTo(r, "/apply"), "msg", fmt.Sprintf("Diterapkan ulang. Klik Konfirmasi dalam %d detik jika panel masih bisa diakses; kalau tidak, aturan lama otomatis dikembalikan.", secs))
}

// outdated reports Applier.Outdated, recomputed only when the running
// config or the installed ruleset changed (or the panel restarted, as it
// does after an update).
func (s *Server) outdated() bool {
	key := ""
	for _, p := range []string{s.a.RunningPath(), filepath.Join(s.a.Root, "etc/fwos/nftables.nft")} {
		if fi, err := os.Stat(p); err == nil {
			key += fi.ModTime().String() + "|"
		}
	}
	s.outdatedMu.Lock()
	defer s.outdatedMu.Unlock()
	if key != s.outdatedKey {
		out, err := s.a.Outdated()
		s.outdatedVal, s.outdatedKey = err == nil && len(out) > 0, key
		if len(out) > 0 {
			log.Printf("ruleset from an older version: %s", strings.Join(out, ", "))
		}
	}
	return s.outdatedVal
}

func (s *Server) confirmPost(w http.ResponseWriter, r *http.Request) {
	if err := s.a.Confirm(); err != nil {
		redirect(w, r, backTo(r, "/apply"), "err", err.Error())
		return
	}
	go s.haPush()
	redirect(w, r, backTo(r, "/apply"), "msg", "Konfigurasi dikonfirmasi dan permanen.")
}

func (s *Server) rollbackPost(w http.ResponseWriter, r *http.Request) {
	if err := s.bl.Preserve(s.a.Rollback); err != nil {
		redirect(w, r, backTo(r, "/apply"), "err", err.Error())
		return
	}
	s.emit("config", "warning", "", "Konfigurasi di-rollback", "Dikembalikan ke konfigurasi terakhir yang dikonfirmasi.")
	redirect(w, r, backTo(r, "/apply"), "msg", "Dikembalikan ke konfigurasi terakhir yang dikonfirmasi.")
}

func (s *Server) discardPost(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := config.Load(s.a.RunningPath())
	if err == nil {
		err = c.Save(s.a.CandidatePath())
	}
	if err != nil {
		redirect(w, r, backTo(r, "/apply"), "err", err.Error())
		return
	}
	redirect(w, r, backTo(r, "/apply"), "msg", "Perubahan kandidat dibuang.")
}

// humanUptime renders 968h32m as "40 hari 8 jam".
func humanUptime(d time.Duration) string {
	days, hours, mins := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	switch {
	case days > 0:
		return fmt.Sprintf("%d hari %d jam", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d jam %d menit", hours, mins)
	}
	return fmt.Sprintf("%d menit", mins)
}

// refererPath is the local path of the Referer header, or "/".
func refererPath(r *http.Request) string {
	if u, err := url.Parse(r.Referer()); err == nil && strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//") {
		return u.Path
	}
	return "/"
}

// sessionOf returns the signed-in session of a request.
func sessionOf(r *http.Request) *session {
	s, _ := r.Context().Value(ctxKey{}).(*session)
	return s
}

// who names the account and address behind a request, for history notes.
func who(r *http.Request) string {
	if s := sessionOf(r); s != nil {
		return s.user + "@" + clientIP(r)
	}
	return clientIP(r)
}
