package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"fwos/internal/config"
)

func TestNotifyAndReport(t *testing.T) {
	var mu sync.Mutex
	var hooks []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hooks = append(hooks, string(b))
		mu.Unlock()
	}))
	defer hook.Close()
	var srv *Server
	ts, cl, a := newTestServerWith(t, func(s *Server) {
		srv = s
		s.kernelLog = func(time.Time) []string {
			return []string{"fwos drop input: IN=ens18 OUT= SRC=203.0.113.9 DST=10.255.0.2 LEN=40 PROTO=TCP SPT=4444 DPT=22 ",
				"fwos drop input: IN=ens18 OUT= SRC=203.0.113.9 DST=10.255.0.2 LEN=40 PROTO=TCP SPT=4445 DPT=23 ",
				"fwos drop forward: IN=ens18 OUT=ens19 SRC=198.51.100.4 DST=10.10.1.5 LEN=40 PROTO=TCP SPT=1 DPT=22 "}
		}
	})
	// Failed and successful logins are events.
	body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"salah"}}))
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(cl.PostForm(ts.URL+path, v))
	}
	page = post("/notify/settings", url.Values{"min_level": {"info"}, "cooldown": {"5"}, "events": {"login", "config", "wan"},
		"webhook": {"on"}, "webhook_url": {hook.URL}, "telegram_token": {"123:ABC"}, "telegram_chat": {"-100123"},
		"smtp_password": {"rahasia"}, "smtp_server": {"smtp.example.com"}, "smtp_port": {"465"}, "smtp_tls": {"tls"},
		"smtp_from": {"fw@example.com"}, "smtp_to": {"a@example.com"}, "daily_report": {"on"}, "report_hour": {"6"}})
	if strings.Contains(page, "flash err") {
		t.Fatalf("settings: %s", page)
	}
	c, _ := config.Load(a.CandidatePath())
	n := c.Notify
	if n.MinLevel != "info" || n.Cooldown != 5 || len(n.Events) != 3 || !n.Webhook.Enabled || n.Telegram.Enabled || n.Telegram.ChatID != "-100123" ||
		n.Email.Port != 465 || n.Email.TLS != "tls" || !n.DailyReport || n.ReportHour != 6 {
		t.Errorf("notify = %+v", n)
	}
	if strings.Contains(string(mustRead(t, a.CandidatePath())), "rahasia") || srv.notify.Secrets().SMTPPassword != "rahasia" || srv.notify.Secrets().TelegramToken != "123:ABC" {
		t.Error("secrets must live outside config.yaml")
	}
	post("/notify/syslog", url.Values{"host": {"10.0.0.50"}, "proto": {"tcp"}, "format": {"rfc3164"}, "filter": {"security"}})
	c, _ = config.Load(a.CandidatePath())
	if l := c.Logging.Remote; len(l) != 1 || l[0].Port != 514 || l[0].Proto != "tcp" {
		t.Errorf("syslog = %+v", l)
	}
	// Apply: the config event goes out on the webhook (running config).
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	post("/apply", url.Values{"confirm": {"60"}})
	page = post("/notify/test", url.Values{})
	srv.notify.Wait()
	mu.Lock()
	got := strings.Join(hooks, "\n")
	mu.Unlock()
	if !strings.Contains(got, `"title":"Konfigurasi diterapkan"`) || !strings.Contains(got, `"title":"Tes notifikasi"`) {
		t.Errorf("webhook got:\n%s", got)
	}
	page = body(t)(cl.Get(ts.URL + "/notify"))
	for _, want := range []string{"Login panel gagal", "Admin login ke panel", "Konfigurasi diterapkan", "10.0.0.50:514", "tersimpan; kosongkan"} {
		if !strings.Contains(page, want) {
			t.Errorf("notify page lacks %q", want)
		}
	}
	srv.collectStats(time.Now())
	page = body(t)(cl.Get(ts.URL + "/report?period=7d"))
	for _, want := range []string{"Laporan", "203.0.113.9", "tcp/22", "Konfigurasi diterapkan", "upstream", "data-print"} {
		if !strings.Contains(page, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	rep := srv.buildReport(c, 24*time.Hour, time.Now())
	if rep.TopSources[0].Key != "203.0.113.9" || rep.TopSources[0].N != 2 || !strings.Contains(rep.Text(), "Sumber paling banyak di-drop") {
		t.Errorf("report %+v\n%s", rep.TopSources, rep.Text())
	}
}

func mustRead(t *testing.T, path string) []byte {
	b, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
