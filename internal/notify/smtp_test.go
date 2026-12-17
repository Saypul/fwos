package notify

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"testing"

	"fwos/internal/config"
)

// A minimal SMTP server: enough of RFC 5321 for net/smtp, with AUTH PLAIN.
func fakeSMTP(t *testing.T) (port int, got chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { c.Write([]byte(s + "\r\n")) }
		w("220 fake ESMTP")
		var log strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			log.WriteString(strings.TrimSpace(line) + "\n")
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				w("250-fake")
				w("250 AUTH PLAIN")
			case strings.HasPrefix(cmd, "AUTH"):
				w("235 ok")
			case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
				w("250 ok")
			case cmd == "DATA":
				w("354 go")
				for {
					l, _ := r.ReadString('\n')
					if l == ".\r\n" {
						break
					}
					log.WriteString(l)
				}
				w("250 queued")
			case cmd == "QUIT":
				w("221 bye")
				got <- log.String()
				return
			default:
				w("250 ok")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestSendMailSMTP(t *testing.T) {
	port, got := fakeSMTP(t)
	e := config.NotifyEmail{Server: "localhost", Port: port, TLS: "none", User: "fw", From: "fw@example.com", To: []string{"a@example.com", "b@example.com"}}
	if err := sendMail(e, "rahasia", "[bentara] CRITICAL: Gateway DOWN", "isi\nbaris dua"); err != nil {
		t.Fatal(err)
	}
	log := <-got
	for _, want := range []string{"AUTH PLAIN", "MAIL FROM:<fw@example.com>", "RCPT TO:<b@example.com>", "Subject: [bentara] CRITICAL: Gateway DOWN",
		"Content-Type: text/plain; charset=utf-8", "baris dua"} {
		if !strings.Contains(log, want) {
			t.Errorf("smtp session lacks %q:\n%s", want, log)
		}
	}
	_ = strconv.Itoa
}
