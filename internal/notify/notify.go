// Package notify records events and sends them by email, webhook and
// Telegram, with a cooldown so a flapping link or an ongoing attack does
// not flood the admin.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"fwos/internal/config"
)

type Event struct {
	ID    int64     `json:"id"`
	Time  time.Time `json:"time"`
	Kind  string    `json:"kind"`
	Level string    `json:"level"` // info | warning | critical
	Title string    `json:"title"`
	Text  string    `json:"text,omitempty"`
	Sent  []string  `json:"sent,omitempty"` // channels it went out on
	Error string    `json:"error,omitempty"`
}

// Secrets are the credentials kept outside config.yaml.
type Secrets struct {
	SMTPPassword  string `json:"smtp_password,omitempty"`
	TelegramToken string `json:"telegram_token,omitempty"`
}

var levels = map[string]int{"info": 0, "warning": 1, "critical": 2}

const historyMax = 500

type Notifier struct {
	Dir      string // history.json and secrets
	Config   func() (*config.Config, error)
	Client   *http.Client
	Telegram string // API base, https://api.telegram.org
	Now      func() time.Time
	// SendMail delivers a message; replaced in tests.
	SendMail func(e config.NotifyEmail, password, subject, body string) error

	mu      sync.Mutex
	history []Event
	last    map[string]time.Time // cooldown per event key
	wg      sync.WaitGroup
}

func New(dir string, cfg func() (*config.Config, error)) *Notifier {
	n := &Notifier{Dir: dir, Config: cfg, Client: &http.Client{Timeout: 20 * time.Second}, Telegram: "https://api.telegram.org",
		Now: time.Now, SendMail: sendMail, last: map[string]time.Time{}}
	if b, err := os.ReadFile(filepath.Join(dir, "history.json")); err == nil {
		json.Unmarshal(b, &n.history)
	}
	return n
}

func (n *Notifier) secretsPath() string { return filepath.Join(n.Dir, "notify-secrets.json") }

func (n *Notifier) Secrets() Secrets {
	var s Secrets
	if b, err := os.ReadFile(n.secretsPath()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

// SetSecrets stores credentials; empty fields keep the stored value.
func (n *Notifier) SetSecrets(s Secrets) error {
	cur := n.Secrets()
	if s.SMTPPassword != "" {
		cur.SMTPPassword = s.SMTPPassword
	}
	if s.TelegramToken != "" {
		cur.TelegramToken = s.TelegramToken
	}
	b, _ := json.Marshal(cur)
	os.MkdirAll(n.Dir, 0o700)
	tmp := n.secretsPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, n.secretsPath())
}

// History returns the newest events first.
func (n *Notifier) History() []Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.history)
}

// Emit records an event and, if its kind and level are enabled and the
// same key was not sent within the cooldown, sends it. key groups repeats
// ("" = kind + title).
func (n *Notifier) Emit(kind, level, key, title, text string) {
	now := n.Now()
	ev := Event{Time: now, Kind: kind, Level: level, Title: title, Text: text}
	log.Printf("event [%s/%s] %s %s", kind, level, title, text)
	c, err := n.Config()
	send := err == nil && n.wanted(c.Notify, kind, level)
	if key == "" {
		key = kind + "|" + title
	}
	n.mu.Lock()
	if send {
		if t, ok := n.last[key]; ok && now.Sub(t) < time.Duration(c.Notify.Cooldown)*time.Minute {
			send = false
		} else {
			n.last[key] = now
		}
	}
	n.mu.Unlock()
	ev = n.record(ev)
	if send {
		ev.Sent = []string{"…"}
		n.update(ev)
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			ev.Sent, ev.Error = n.deliver(c, ev)
			n.update(ev)
		}()
	}
}

// Wait blocks until pending deliveries are done (tests, shutdown).
func (n *Notifier) Wait() { n.wg.Wait() }

func (n *Notifier) wanted(cfg config.Notify, kind, level string) bool {
	if levels[level] < levels[cfg.MinLevel] {
		return false
	}
	return len(cfg.Events) == 0 || slices.Contains(cfg.Events, kind)
}

func (n *Notifier) record(ev Event) Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	ev.ID = ev.Time.UnixNano()
	if len(n.history) > 0 && ev.ID <= n.history[0].ID {
		ev.ID = n.history[0].ID + 1
	}
	n.history = append([]Event{ev}, n.history...)
	if len(n.history) > historyMax {
		n.history = n.history[:historyMax]
	}
	n.persist()
	return ev
}

func (n *Notifier) update(ev Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := range n.history {
		if n.history[i].ID == ev.ID {
			n.history[i] = ev
			break
		}
	}
	n.persist()
}

// persist writes the history; n.mu must be held.
func (n *Notifier) persist() {
	b, _ := json.Marshal(n.history)
	os.MkdirAll(n.Dir, 0o700)
	tmp := filepath.Join(n.Dir, "history.json.tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, filepath.Join(n.Dir, "history.json"))
	}
}

// deliver sends ev on every enabled channel.
func (n *Notifier) deliver(c *config.Config, ev Event) (sent []string, errText string) {
	var errs []string
	host := c.System.Hostname
	subject := fmt.Sprintf("[%s] %s: %s", host, strings.ToUpper(ev.Level), ev.Title)
	body := fmt.Sprintf("%s\n\n%s\n\nPerangkat: %s\nWaktu: %s\nJenis: %s\n", ev.Title, ev.Text, host, ev.Time.Format("02/01/2006 15:04:05 MST"), ev.Kind)
	cfg := c.Notify
	sec := n.Secrets()
	if cfg.Email.Enabled {
		if err := n.SendMail(cfg.Email, sec.SMTPPassword, subject, body); err != nil {
			errs = append(errs, "email: "+err.Error())
		} else {
			sent = append(sent, "email")
		}
	}
	if cfg.Webhook.Enabled {
		payload, _ := json.Marshal(map[string]any{"host": host, "time": ev.Time, "kind": ev.Kind, "level": ev.Level, "title": ev.Title,
			"text": ev.Text, "source": "bentara-os"})
		if err := n.post(cfg.Webhook.URL, "application/json", payload); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		} else {
			sent = append(sent, "webhook")
		}
	}
	if cfg.Telegram.Enabled {
		icon := map[string]string{"info": "ℹ️", "warning": "⚠️", "critical": "🚨"}[ev.Level]
		msg := fmt.Sprintf("%s %s\n%s\n\n%s · %s", icon, ev.Title, ev.Text, host, ev.Time.Format("02/01 15:04"))
		form := url.Values{"chat_id": {cfg.Telegram.ChatID}, "text": {msg}}
		u := strings.TrimRight(n.Telegram, "/") + "/bot" + sec.TelegramToken + "/sendMessage"
		if sec.TelegramToken == "" {
			errs = append(errs, "telegram: token bot belum diisi")
		} else if err := n.post(u, "application/x-www-form-urlencoded", []byte(form.Encode())); err != nil {
			errs = append(errs, "telegram: "+strings.ReplaceAll(err.Error(), sec.TelegramToken, "***"))
		} else {
			sent = append(sent, "telegram")
		}
	}
	return sent, strings.Join(errs, "; ")
}

func (n *Notifier) post(u, ctype string, body []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "bentara-os")
	resp, err := n.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// Test sends a test message on every enabled channel and reports the
// result per channel, ignoring level filters and the cooldown.
func (n *Notifier) Test() ([]string, error) {
	c, err := n.Config()
	if err != nil {
		return nil, err
	}
	ev := Event{Time: n.Now(), Kind: "test", Level: "info", Title: "Tes notifikasi", Text: "Pesan ini dikirim dari panel untuk menguji pengaturan notifikasi."}
	sent, errText := n.deliver(c, ev)
	ev.Sent, ev.Error = sent, errText
	n.record(ev)
	if len(sent) == 0 && errText == "" {
		return nil, errors.New("tidak ada saluran notifikasi yang aktif")
	}
	if errText != "" {
		return sent, errors.New(errText)
	}
	return sent, nil
}

// sendMail delivers over SMTP with STARTTLS, implicit TLS or plain.
func sendMail(e config.NotifyEmail, password, subject, body string) error {
	addr := net.JoinHostPort(e.Server, fmt.Sprint(e.Port))
	var conn net.Conn
	var err error
	d := &net.Dialer{Timeout: 15 * time.Second}
	if e.TLS == "tls" {
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: e.Server})
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl, err := smtp.NewClient(conn, e.Server)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if e.TLS == "starttls" {
		if err := cl.StartTLS(&tls.Config{ServerName: e.Server}); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if e.User != "" {
		if err := cl.Auth(smtp.PlainAuth("", e.User, password, e.Server)); err != nil {
			return fmt.Errorf("login SMTP: %w", err)
		}
	}
	if err := cl.Mail(e.From); err != nil {
		return err
	}
	for _, t := range e.To {
		if err := cl.Rcpt(t); err != nil {
			return fmt.Errorf("penerima %s: %w", t, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	msg := "From: " + e.From + "\r\nTo: " + strings.Join(e.To, ", ") + "\r\nSubject: " + mimeHeader(subject) +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		strings.ReplaceAll(body, "\n", "\r\n")
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

func mimeHeader(s string) string {
	for _, r := range s {
		if r > 127 {
			return "=?utf-8?B?" + b64(s) + "?="
		}
	}
	return s
}
