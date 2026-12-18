package web

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"fwos/internal/config"
	"fwos/internal/notify"
)

func (s *Server) notifyPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	sec := s.notify.Secrets()
	hist := s.notify.History()
	if len(hist) > 100 {
		hist = hist[:100]
	}
	s.render(w, r, "notify", c, map[string]any{"History": hist, "Kinds": config.NotifyKinds, "HasSMTP": sec.SMTPPassword != "",
		"HasTelegram": sec.TelegramToken != "", "Syslog": s.syslog.Status(), "KindNames": kindNames})
}

var kindNames = map[string]string{"wan": "Gateway internet", "ha": "High availability (failover, sinkronisasi)", "ids": "Alert IDS tinggi", "ddos": "Serangan & ban", "login": "Login panel",
	"config": "Perubahan konfigurasi", "update": "Update tersedia", "system": "Sistem (CPU, memori, disk, interface, laporan harian)",
	"lists": "Daftar/feed gagal diperbarui", "test": "Tes"}

func (s *Server) notifySettings(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	if err := s.notify.SetSecrets(notify.Secrets{SMTPPassword: f("smtp_password"), TelegramToken: strings.TrimSpace(f("telegram_token"))}); err != nil {
		redirect(w, r, "/notify", "err", err.Error())
		return
	}
	s.mutate(w, r, "/notify", func(c *config.Config) error {
		n := &c.Notify
		var err error
		if n.Cooldown, err = formInt(r, "cooldown", n.Cooldown); err != nil {
			return err
		}
		if n.ReportHour, err = formInt(r, "report_hour", n.ReportHour); err != nil {
			return err
		}
		if n.Email.Port, err = formInt(r, "smtp_port", n.Email.Port); err != nil {
			return err
		}
		n.MinLevel = f("min_level")
		n.Events = formZones(r, "events")
		if len(n.Events) == len(config.NotifyKinds) {
			n.Events = nil // all
		}
		n.DailyReport = checked(r, "daily_report")
		n.Email = config.NotifyEmail{Enabled: checked(r, "email"), Server: strings.TrimSpace(f("smtp_server")), Port: n.Email.Port,
			TLS: f("smtp_tls"), User: strings.TrimSpace(f("smtp_user")), From: strings.TrimSpace(f("smtp_from")), To: fields(f("smtp_to"))}
		n.Webhook = config.NotifyWebhook{Enabled: checked(r, "webhook"), URL: strings.TrimSpace(f("webhook_url"))}
		n.Telegram = config.NotifyTelegram{Enabled: checked(r, "telegram"), ChatID: strings.TrimSpace(f("telegram_chat"))}
		return nil
	})
}

// notifyTest sends a test message with the running config.
func (s *Server) notifyTest(w http.ResponseWriter, r *http.Request) {
	sent, err := s.notify.Test()
	if err != nil {
		msg := err.Error()
		if len(sent) > 0 {
			msg = "Terkirim lewat " + strings.Join(sent, ", ") + "; gagal: " + msg
		}
		redirect(w, r, "/notify", "err", msg+" (pengaturan yang dipakai adalah yang sudah diterapkan)")
		return
	}
	redirect(w, r, "/notify", "msg", "Tes terkirim lewat "+strings.Join(sent, ", ")+".")
}

func (s *Server) syslogSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/notify", func(c *config.Config) error {
		if del := f("delete"); del != "" {
			i, err := strconv.Atoi(del)
			if err != nil || i < 0 || i >= len(c.Logging.Remote) {
				return fmt.Errorf("server syslog tidak ada")
			}
			c.Logging.Remote = slices.Delete(c.Logging.Remote, i, i+1)
			return nil
		}
		port, err := formInt(r, "port", 0)
		if err != nil {
			return err
		}
		rl := config.RemoteLog{Host: strings.TrimSpace(f("host")), Port: port, Proto: f("proto"), Format: f("format"), Filter: f("filter")}
		if idx := f("index"); idx != "" {
			i, err := strconv.Atoi(idx)
			if err != nil || i < 0 || i >= len(c.Logging.Remote) {
				return fmt.Errorf("server syslog tidak ada")
			}
			c.Logging.Remote[i] = rl
		} else {
			c.Logging.Remote = append(c.Logging.Remote, rl)
		}
		c.ApplyDefaults()
		return nil
	})
}
