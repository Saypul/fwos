// Package syslogfwd forwards the system journal to remote syslog servers
// (SIEMs) over UDP, TCP or TLS in RFC 5424 or RFC 3164 format.
package syslogfwd

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"fwos/internal/config"
)

// Entry is one log record.
type Entry struct {
	Time     time.Time
	Facility int // syslog facility number
	Severity int // 0 emerg .. 7 debug
	Ident    string
	PID      string
	Message  string
	Kernel   bool
	Unit     string
}

// Category reports which filters an entry belongs to: "security" are the
// firewall's own verdicts and alerts (drops, bans, IDS, logins), "firewall"
// adds every fwos service and the network daemons.
func Category(e Entry) (security, firewall bool) {
	m := e.Message
	switch {
	case e.Kernel && strings.HasPrefix(m, "fwos "):
		return true, true
	case e.Ident == "suricata" || e.Unit == "fwos-suricata.service":
		return true, true
	case e.Ident == "sshd" && (strings.Contains(m, "Failed") || strings.Contains(m, "Accepted") || strings.Contains(m, "Invalid user")):
		return true, true
	case strings.HasPrefix(e.Unit, "fwos-") || e.Ident == "fwctl":
		return strings.Contains(m, "event [") || strings.Contains(m, "login"), true
	case e.Ident == "dnsmasq" || e.Ident == "chronyd" || e.Ident == "systemd-networkd" || e.Unit == "wg-quick@wg0.service":
		return false, true
	}
	return false, false
}

// Format renders an entry as one syslog message (without framing).
func Format(e Entry, format, host string) string {
	pri := e.Facility*8 + e.Severity
	ident := e.Ident
	if ident == "" {
		ident = "-"
	}
	msg := strings.ReplaceAll(e.Message, "\n", " ")
	if format == "rfc3164" {
		tag := ident
		if e.PID != "" {
			tag += "[" + e.PID + "]"
		}
		return fmt.Sprintf("<%d>%s %s %s: %s", pri, e.Time.Format(time.Stamp), host, tag, msg)
	}
	pid := e.PID
	if pid == "" {
		pid = "-"
	}
	return fmt.Sprintf("<%d>1 %s %s %s %s - - %s", pri, e.Time.Format("2006-01-02T15:04:05.000000Z07:00"), host, ident, pid, msg)
}

// TargetStatus is what the panel shows per remote server.
type TargetStatus struct {
	Target string
	Sent   int64
	Errors int64
	Last   string // last error
}

type target struct {
	cfg  config.RemoteLog
	conn net.Conn
	st   TargetStatus
	next time.Time // reconnect backoff
}

type Forwarder struct {
	Config func() (*config.Config, error)
	// Source streams journal entries until ctx ends.
	Source func(ctx context.Context, out chan<- Entry) error
	Dial   func(t config.RemoteLog) (net.Conn, error)

	mu      sync.Mutex
	targets map[string]*target
}

func New(cfg func() (*config.Config, error)) *Forwarder {
	return &Forwarder{Config: cfg, Source: Journal, Dial: dial, targets: map[string]*target{}}
}

func key(t config.RemoteLog) string {
	return fmt.Sprintf("%s://%s:%d %s %s", t.Proto, t.Host, t.Port, t.Format, t.Filter)
}

func dial(t config.RemoteLog) (net.Conn, error) {
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	d := &net.Dialer{Timeout: 10 * time.Second}
	switch t.Proto {
	case "tls":
		return tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: t.Host})
	case "tcp":
		return d.Dial("tcp", addr)
	default:
		return d.Dial("udp", addr)
	}
}

// Status lists the configured targets with their counters.
func (f *Forwarder) Status() []TargetStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []TargetStatus
	for _, t := range f.targets {
		out = append(out, t.st)
	}
	return out
}

// Run streams the journal to the configured servers until ctx ends; with
// no servers configured it idles and checks the config again later.
func (f *Forwarder) Run(ctx context.Context) {
	for ctx.Err() == nil {
		c, err := f.Config()
		if err != nil || len(c.Logging.Remote) == 0 {
			f.sync(nil)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
			continue
		}
		f.stream(ctx)
	}
}

// stream runs one journal session; it ends (to re-read the config) every
// few minutes or when the source fails.
func (f *Forwarder) stream(ctx context.Context) {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	ch := make(chan Entry, 1024)
	go func() {
		if err := f.Source(sctx, ch); err != nil && sctx.Err() == nil {
			log.Printf("syslog: journal: %v", err)
		}
		close(ch)
	}()
	host := "bentara"
	reload := time.NewTicker(30 * time.Second)
	defer reload.Stop()
	var remotes []config.RemoteLog
	refresh := func() {
		if c, err := f.Config(); err == nil {
			remotes, host = c.Logging.Remote, c.System.Hostname
			f.sync(remotes)
		}
	}
	refresh()
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				time.Sleep(time.Second)
				return
			}
			f.Send(e, host)
		case <-reload.C:
			refresh()
			if len(remotes) == 0 {
				return
			}
		}
	}
}

// sync keeps one target per configured server.
func (f *Forwarder) sync(remotes []config.RemoteLog) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := map[string]config.RemoteLog{}
	for _, r := range remotes {
		want[key(r)] = r
	}
	for k, t := range f.targets {
		if _, ok := want[k]; !ok {
			if t.conn != nil {
				t.conn.Close()
			}
			delete(f.targets, k)
		}
	}
	for k, r := range want {
		if f.targets[k] == nil {
			f.targets[k] = &target{cfg: r, st: TargetStatus{Target: k}}
		}
	}
}

// Send writes e to every target whose filter takes it.
func (f *Forwarder) Send(e Entry, host string) {
	sec, fw := Category(e)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.targets {
		switch t.cfg.Filter {
		case "security":
			if !sec {
				continue
			}
		case "firewall":
			if !fw {
				continue
			}
		}
		f.write(t, Format(e, t.cfg.Format, host))
	}
}

func (f *Forwarder) write(t *target, msg string) {
	if t.conn == nil {
		if time.Now().Before(t.next) {
			t.st.Errors++
			return
		}
		c, err := f.Dial(t.cfg)
		if err != nil {
			t.st.Errors++
			t.st.Last = err.Error()
			t.next = time.Now().Add(30 * time.Second)
			return
		}
		t.conn = c
	}
	frame := msg
	if t.cfg.Proto != "udp" {
		frame += "\n" // non-transparent framing (RFC 6587)
	}
	t.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(t.conn, frame); err != nil {
		t.st.Errors++
		t.st.Last = err.Error()
		t.conn.Close()
		t.conn = nil
		return
	}
	t.st.Sent++
}

// Journal follows the journal from now on (journalctl -f -o json).
func Journal(ctx context.Context, out chan<- Entry) error {
	cmd := exec.CommandContext(ctx, "journalctl", "-f", "-n", "0", "-o", "json", "--no-pager")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 256<<10), 4<<20)
	for sc.Scan() {
		if e, ok := ParseJournal(sc.Bytes()); ok {
			select {
			case out <- e:
			case <-ctx.Done():
			}
		}
	}
	return cmd.Wait()
}

// ParseJournal converts one journalctl -o json line.
func ParseJournal(line []byte) (Entry, bool) {
	var raw map[string]any
	if json.Unmarshal(line, &raw) != nil {
		return Entry{}, false
	}
	str := func(k string) string {
		switch v := raw[k].(type) {
		case string:
			return v
		case []any: // non-UTF-8 fields come as byte arrays
			b := make([]byte, 0, len(v))
			for _, x := range v {
				if f, ok := x.(float64); ok {
					b = append(b, byte(f))
				}
			}
			return string(b)
		}
		return ""
	}
	e := Entry{Message: str("MESSAGE"), Ident: str("SYSLOG_IDENTIFIER"), PID: str("_PID"), Unit: str("_SYSTEMD_UNIT"),
		Kernel: str("_TRANSPORT") == "kernel", Severity: 6, Facility: 1}
	if us, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64); err == nil {
		e.Time = time.UnixMicro(us)
	} else {
		e.Time = time.Now()
	}
	if p, err := strconv.Atoi(str("PRIORITY")); err == nil {
		e.Severity = p
	}
	if f, err := strconv.Atoi(str("SYSLOG_FACILITY")); err == nil {
		e.Facility = f
	}
	if e.Kernel {
		e.Facility, e.Ident = 0, "kernel"
	}
	return e, e.Message != ""
}
