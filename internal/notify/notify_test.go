package notify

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

func TestEmitChannelsAndCooldown(t *testing.T) {
	var mu sync.Mutex
	var hooks, tgs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/hook":
			hooks = append(hooks, string(b))
		case r.URL.Path == "/botSECRET/sendMessage":
			v, _ := url.ParseQuery(string(b))
			tgs = append(tgs, v.Get("chat_id")+"|"+v.Get("text"))
		default:
			http.Error(w, "no", 404)
		}
	}))
	defer srv.Close()
	c := &config.Config{System: config.System{Hostname: "bentara"}, Notify: config.Notify{MinLevel: "warning", Cooldown: 15,
		Email:    config.NotifyEmail{Enabled: true, Server: "smtp.example.com", Port: 587, TLS: "starttls", From: "fw@example.com", To: []string{"admin@example.com"}},
		Webhook:  config.NotifyWebhook{Enabled: true, URL: srv.URL + "/hook"},
		Telegram: config.NotifyTelegram{Enabled: true, ChatID: "12345"}}}
	n := New(t.TempDir(), func() (*config.Config, error) { return c, nil })
	n.Client, n.Telegram = srv.Client(), srv.URL
	var mails []string
	n.SendMail = func(e config.NotifyEmail, pw, subject, body string) error {
		mu.Lock()
		defer mu.Unlock()
		mails = append(mails, pw+"|"+subject+"|"+body)
		return nil
	}
	if err := n.SetSecrets(Secrets{SMTPPassword: "pw", TelegramToken: "SECRET"}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	n.Now = func() time.Time { return now }

	n.Emit("wan", "critical", "", "Gateway isp1 DOWN", "3 probe gagal")
	n.Emit("login", "info", "", "Login admin", "dari 10.0.0.5") // below min_level: recorded only
	n.Emit("wan", "critical", "", "Gateway isp1 DOWN", "lagi")  // cooldown
	n.Wait()
	mu.Lock()
	if len(mails) != 1 || !strings.Contains(mails[0], "pw|[bentara] CRITICAL: Gateway isp1 DOWN|") || len(hooks) != 1 ||
		!strings.Contains(hooks[0], `"level":"critical"`) || len(tgs) != 1 || !strings.HasPrefix(tgs[0], "12345|🚨 Gateway isp1 DOWN") {
		t.Errorf("mails %q hooks %q tg %q", mails, hooks, tgs)
	}
	mu.Unlock()
	h := n.History()
	if len(h) != 3 || h[2].Title != "Gateway isp1 DOWN" || strings.Join(h[2].Sent, ",") != "email,webhook,telegram" || h[1].Sent != nil || h[0].Sent != nil {
		t.Errorf("history %+v", h)
	}
	// After the cooldown it goes out again; only chosen kinds.
	now = now.Add(16 * time.Minute)
	c.Notify.Events = []string{"ids"}
	n.Emit("wan", "critical", "", "Gateway isp1 DOWN", "")
	n.Emit("ids", "critical", "sid:1", "Alert IDS", "")
	n.Wait()
	if h := n.History(); h[1].Sent != nil || len(h[0].Sent) != 3 {
		t.Errorf("filtered kinds: %+v", h[:2])
	}
	// Secrets keep their value when left empty; a failing channel is reported.
	n.SetSecrets(Secrets{SMTPPassword: ""})
	if n.Secrets().SMTPPassword != "pw" {
		t.Error("empty secret overwrote the stored one")
	}
	c.Notify.Webhook.URL = srv.URL + "/nope"
	sent, err := n.Test()
	if err == nil || !strings.Contains(err.Error(), "webhook: HTTP 404") || strings.Join(sent, ",") != "email,telegram" {
		t.Errorf("test: %v %v", sent, err)
	}
	// Persisted history survives a restart.
	n2 := New(n.Dir, n.Config)
	if len(n2.History()) != len(n.History()) {
		t.Error("history not persisted")
	}
}
