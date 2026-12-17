package syslogfwd

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
)

func TestParseAndFormat(t *testing.T) {
	line := `{"__REALTIME_TIMESTAMP":"1766030400000000","PRIORITY":"4","_TRANSPORT":"kernel","MESSAGE":"fwos drop input: IN=ens18 SRC=203.0.113.9"}`
	e, ok := ParseJournal([]byte(line))
	if !ok || !e.Kernel || e.Severity != 4 || e.Ident != "kernel" {
		t.Fatalf("%+v", e)
	}
	if sec, fw := Category(e); !sec || !fw {
		t.Error("firewall drop not a security entry")
	}
	got := Format(e, "rfc5424", "bentara")
	if !strings.HasPrefix(got, "<4>1 2025-12-18T") || !strings.HasSuffix(got, " bentara kernel - - - fwos drop input: IN=ens18 SRC=203.0.113.9") {
		t.Errorf("5424: %q", got)
	}
	e2, _ := ParseJournal([]byte(`{"__REALTIME_TIMESTAMP":"1766030400000000","PRIORITY":"6","SYSLOG_FACILITY":"10","SYSLOG_IDENTIFIER":"sshd","_PID":"812","MESSAGE":"Failed password for root from 198.51.100.7"}`))
	if got := Format(e2, "rfc3164", "bentara"); !strings.HasPrefix(got, "<86>") || !strings.HasSuffix(got, " bentara sshd[812]: Failed password for root from 198.51.100.7") {
		t.Errorf("3164: %q", got)
	}
	// Byte-array messages (non UTF-8) decode.
	e3, ok := ParseJournal([]byte(`{"MESSAGE":[104,105],"SYSLOG_IDENTIFIER":"dnsmasq"}`))
	if !ok || e3.Message != "hi" {
		t.Errorf("byte message: %+v", e3)
	}
	if sec, fw := Category(e3); sec || !fw {
		t.Error("dnsmasq is firewall but not security")
	}
	if sec, fw := Category(Entry{Ident: "cron", Message: "x"}); sec || fw {
		t.Error("cron is neither")
	}
}

func TestForwardUDPAndTCP(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcpLines := make(chan string, 10)
	go func() {
		c, err := tcp.Accept()
		if err != nil {
			return
		}
		sc := bufio.NewScanner(c)
		for sc.Scan() {
			tcpLines <- sc.Text()
		}
	}()
	c := &config.Config{System: config.System{Hostname: "bentara"}, Logging: config.Logging{Remote: []config.RemoteLog{
		{Host: "127.0.0.1", Port: udp.LocalAddr().(*net.UDPAddr).Port, Proto: "udp", Format: "rfc3164", Filter: "security"},
		{Host: "127.0.0.1", Port: tcp.Addr().(*net.TCPAddr).Port, Proto: "tcp", Format: "rfc5424", Filter: "all"},
	}}}
	f := New(func() (*config.Config, error) { return c, nil })
	f.Source = func(ctx context.Context, out chan<- Entry) error {
		out <- Entry{Time: time.Now(), Kernel: true, Ident: "kernel", Severity: 4, Message: "fwos drop input: SRC=203.0.113.9"}
		out <- Entry{Time: time.Now(), Ident: "cron", Severity: 6, Facility: 9, Message: "job ran"}
		<-ctx.Done()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.Run(ctx)

	buf := make([]byte, 2048)
	udp.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := udp.ReadFrom(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "fwos drop input") {
		t.Fatalf("udp: %v %q", err, buf[:n])
	}
	// The security filter dropped the cron line: nothing more on UDP.
	udp.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := udp.ReadFrom(buf); err == nil {
		t.Errorf("udp got a filtered entry: %q", buf[:n])
	}
	for _, want := range []string{"fwos drop input", "job ran"} {
		select {
		case l := <-tcpLines:
			if !strings.Contains(l, want) || !strings.HasPrefix(l, "<") {
				t.Errorf("tcp line %q, want %q", l, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("tcp: no %q", want)
		}
	}
	time.Sleep(100 * time.Millisecond)
	for _, st := range f.Status() {
		if st.Sent == 0 || st.Errors != 0 {
			t.Errorf("status %+v", st)
		}
	}
}
