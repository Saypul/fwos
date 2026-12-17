package geoip

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
)

// TestKernelGeoIP: lan 10.10.1.5 -- ens19 [fw] ens18 45.0.0.2 -- net (gateway .1,
// "CN" client .3, other client .200). CN is 45.0.0.0/25 here.
func TestKernelGeoIP(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3")
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	ns := func(n string, args ...string) string {
		t.Helper()
		return run(append([]string{"ip", "netns", "exec", n}, args...)...)
	}
	for _, n := range []string{"fwg-lan", "fwg-fw", "fwg-net"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwgd", "ens19", "fwg-lan"}, {"fwgu", "ens18", "fwg-net"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwg-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwg-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fwg-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	for _, c := range [][]string{
		{"fwg-fw", "ip", "addr", "add", "10.10.1.1/24", "dev", "ens19"}, {"fwg-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"},
		{"fwg-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"fwg-lan", "ip", "addr", "add", "10.10.1.5/24", "dev", "eth0"}, {"fwg-lan", "ip", "route", "add", "default", "via", "10.10.1.1"},
		{"fwg-net", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"}, {"fwg-net", "ip", "addr", "add", "45.0.0.3/24", "dev", "eth0"},
		{"fwg-net", "ip", "addr", "add", "45.0.0.200/24", "dev", "eth0"}, {"fwg-net", "ip", "route", "add", "10.10.1.0/24", "via", "45.0.0.2"},
	} {
		ns(c[0], c[1:]...)
	}
	for _, n := range []string{"fwg-lan", "fwg-net"} {
		cmd := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", `
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 80)); s.listen(16)
while True:
    c, a = s.accept(); c.sendall(b"ok"); c.close()`)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cmd.Process.Kill(); cmd.Wait() }()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4/cn":
			w.Write([]byte("45.0.0.0/25\n"))
		case "/v4/id":
			w.Write([]byte("45.0.0.128/25\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	m := New(filepath.Join(dir, "cache"), filepath.Join(dir, "bl"))
	m.Client = srv.Client()
	m.Nft = func(stdin []byte, args ...string) ([]byte, error) {
		cmd := exec.Command("ip", append([]string{"netns", "exec", "fwg-fw", "nft"}, args...)...)
		cmd.Stdin = strings.NewReader(string(stdin))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return out, fmt.Errorf("%v: %s", err, out)
		}
		return out, nil
	}
	apply := func(g config.GeoIP) {
		t.Helper()
		c := &config.Config{
			System:     config.System{Hostname: "k"},
			Management: config.Management{Allow: []string{"10.10.1.0/24"}},
			Interfaces: []config.Interface{
				{Name: "wan", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
				{Name: "lan", Dev: "ens19", Zone: "lan", Addresses: []string{"10.10.1.1/24"}},
			},
			Routes: []config.Route{{To: "0.0.0.0/0", Via: "45.0.0.1"}},
			Rules: []config.Rule{{ID: "out", Chain: "forward", From: "lan", To: "wan", Action: "accept"},
				{ID: "web", Chain: "forward", From: "wan", To: "lan", Proto: "tcp", Ports: []string{"80"}, Action: "accept"}},
			GeoIP: g,
		}
		c.GeoIP.Source, c.GeoIP.Source6 = srv.URL+"/v4/%s", srv.URL+"/v6/%s"
		c.ApplyDefaults()
		nft, err := render.Nftables(c)
		if err != nil {
			t.Fatal(err)
		}
		nft = strings.Replace(nft, render.BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
		os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
		ns("fwg-fw", "nft", "-f", filepath.Join(dir, "r.nft"))
		m.loaded = "" // a fresh ruleset starts from the element file; force a reload
		if err := m.Sync(context.Background(), c, true); err != nil {
			t.Fatal(err)
		}
	}
	conn := func(n, src, dst string) string {
		out, _ := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", fmt.Sprintf(`
import socket
try:
    s = socket.create_connection((%q, 80), timeout=1.5%s); print(s.recv(10).decode())
except ConnectionRefusedError: print("refused")
except OSError: print("dropped")`, dst, src)).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	from := func(a string) string { return fmt.Sprintf(`, source_address=(%q, 0)`, a) }

	apply(config.GeoIP{Zones: []string{"wan"}, Mode: "block", Countries: []string{"CN"}, UpdateHours: 24})
	if got := conn("fwg-net", from("45.0.0.3"), "10.10.1.5"); got != "dropped" {
		t.Errorf("block mode, CN client: %s", got)
	}
	if got := conn("fwg-net", from("45.0.0.200"), "10.10.1.5"); got != "ok" {
		t.Errorf("block mode, other client: %s", got)
	}
	if got := conn("fwg-net", from("45.0.0.1"), "10.10.1.5"); got != "ok" {
		t.Errorf("gateway (inside the CN range) must stay exempt: %s", got)
	}
	if got := conn("fwg-lan", "", "45.0.0.3"); got != "ok" {
		t.Errorf("outbound to CN without outbound blocking: %s", got)
	}

	apply(config.GeoIP{Zones: []string{"wan"}, Mode: "block", Countries: []string{"CN"}, Outbound: true, UpdateHours: 24})
	if got := conn("fwg-lan", "", "45.0.0.3"); got != "refused" {
		t.Errorf("outbound blocking: %s", got)
	}

	apply(config.GeoIP{Zones: []string{"wan"}, Mode: "allow", Countries: []string{"ID"}, UpdateHours: 24})
	if got := conn("fwg-net", from("45.0.0.3"), "10.10.1.5"); got != "dropped" {
		t.Errorf("allow mode, foreign client: %s", got)
	}
	if got := conn("fwg-net", from("45.0.0.200"), "10.10.1.5"); got != "ok" {
		t.Errorf("allow mode, allowed country: %s", got)
	}
	// Replies to connections the LAN opens are not new: they pass.
	if got := conn("fwg-lan", "", "45.0.0.3"); got != "ok" {
		t.Errorf("allow mode, LAN to a foreign server: %s", got)
	}
	_ = time.Second
}
