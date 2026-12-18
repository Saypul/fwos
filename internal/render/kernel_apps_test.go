package render

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
)

// TestKernelApps: lan 10.10.1.5 and guest 10.10.2.5 -- [fw] -- net
// (203.0.113.7 = "video app", 198.51.100.9 = custom app range, 192.0.2.80 = other).
func TestKernelApps(t *testing.T) {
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
	for _, n := range []string{"fwa-lan", "fwa-guest", "fwa-fw", "fwa-net"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwad", "ens19", "fwa-lan"}, {"fwag", "ens21", "fwa-guest"}, {"fwau", "ens18", "fwa-net"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwa-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwa-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fwa-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	for _, c := range [][]string{
		{"fwa-fw", "ip", "addr", "add", "10.10.1.1/24", "dev", "ens19"}, {"fwa-fw", "ip", "addr", "add", "10.10.2.1/24", "dev", "ens21"},
		{"fwa-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"}, {"fwa-fw", "ip", "route", "add", "default", "via", "45.0.0.1"},
		{"fwa-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"fwa-lan", "ip", "addr", "add", "10.10.1.5/24", "dev", "eth0"}, {"fwa-lan", "ip", "route", "add", "default", "via", "10.10.1.1"},
		{"fwa-guest", "ip", "addr", "add", "10.10.2.5/24", "dev", "eth0"}, {"fwa-guest", "ip", "route", "add", "default", "via", "10.10.2.1"},
		{"fwa-net", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"}, {"fwa-net", "ip", "route", "add", "10.10.0.0/16", "via", "45.0.0.2"},
		{"fwa-net", "ip", "addr", "add", "203.0.113.7/32", "dev", "lo"}, {"fwa-net", "ip", "addr", "add", "198.51.100.9/32", "dev", "lo"},
		{"fwa-net", "ip", "addr", "add", "192.0.2.80/32", "dev", "lo"},
	} {
		ns(c[0], c[1:]...)
	}
	now := time.Now()
	hm := func(d time.Duration) string { return now.Add(d).Format("15:04") }
	c := &config.Config{
		System:     config.System{Hostname: "k"},
		Management: config.Management{Allow: []string{"10.10.1.0/24"}},
		Interfaces: []config.Interface{
			{Name: "wan", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
			{Name: "lan", Dev: "ens19", Zone: "lan", Addresses: []string{"10.10.1.1/24"}},
			{Name: "guest", Dev: "ens21", Zone: "guest", Addresses: []string{"10.10.2.1/24"}},
		},
		Routes: []config.Route{{To: "0.0.0.0/0", Via: "45.0.0.1"}},
		Rules: []config.Rule{{ID: "out", Chain: "forward", From: "lan", To: "wan", Action: "accept"},
			{ID: "gout", Chain: "forward", From: "guest", To: "wan", Action: "accept"}},
		DNS: config.DNS{Zones: []string{"lan", "guest"}, Upstream: []string{"45.0.0.1"}},
		Apps: config.Apps{
			Custom: []config.CustomApp{{ID: "kantor-lain", Name: "Aplikasi lain", Networks: []string{"198.51.100.0/24"}}},
			Rules: []config.AppRule{
				// Active now (the window spans the current time, maybe over midnight).
				{Name: "jam-kerja", Zones: []string{"lan"}, Apps: []string{"youtube"}, From: hm(-time.Hour), To: hm(time.Hour)},
				// Not active now.
				{Name: "nanti", Zones: []string{"guest"}, Apps: []string{"youtube"}, From: hm(2 * time.Hour), To: hm(3 * time.Hour)},
				{Name: "selalu", Zones: []string{"guest"}, Apps: []string{"kantor-lain"}},
			},
		},
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	nft = strings.Replace(nft, BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
	os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
	ns("fwa-fw", "nft", "-f", filepath.Join(dir, "r.nft"))
	// What dnsmasq does when a client looks up youtube.com.
	ns("fwa-fw", "nft", "add", "element", "inet", "fwos", "app_youtube_v4", "{ 203.0.113.7 }")

	for _, port := range []int{80} {
		for _, addr := range []string{"203.0.113.7", "198.51.100.9", "192.0.2.80"} {
			cmd := exec.Command("ip", "netns", "exec", "fwa-net", "python3", "-I", "-c", fmt.Sprintf(`
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("%s", %d)); s.listen(16)
while True:
    c, a = s.accept(); c.sendall(b"ok"); c.close()`, addr, port))
			cmd.Start()
			t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		}
	}
	time.Sleep(300 * time.Millisecond)
	fetch := func(n, addr string) string {
		out, _ := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", fmt.Sprintf(`
import socket
try:
    s = socket.create_connection(("%s", 80), timeout=2); print(s.recv(10).decode())
except ConnectionRefusedError: print("reset")
except OSError as e: print("error", e)`, addr)).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	for _, c := range []struct{ ns, addr, want string }{
		{"fwa-lan", "203.0.113.7", "reset"},    // youtube, rule active now
		{"fwa-lan", "192.0.2.80", "ok"},        // other site
		{"fwa-lan", "198.51.100.9", "ok"},      // custom app is blocked for guests only
		{"fwa-guest", "203.0.113.7", "ok"},     // youtube rule for guests is not active now
		{"fwa-guest", "198.51.100.9", "reset"}, // custom app range, always
	} {
		if got := fetch(c.ns, c.addr); got != c.want {
			t.Errorf("%s -> %s: %q, want %q", c.ns, c.addr, got, c.want)
		}
	}
	if !strings.Contains(ns("fwa-fw", "nft", "list", "chain", "inet", "fwos", "apps"), "meta hour") {
		t.Error("schedule missing")
	}
}
