package captive_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/captive"
	"fwos/internal/config"
	"fwos/internal/render"
)

// TestKernelCaptive: guest 10.20.0.5 -- ens20 [fw] ens18 45.0.0.2 -- net 45.0.0.1.
func TestKernelCaptive(t *testing.T) {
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
	for _, n := range []string{"fwc-guest", "fwc-fw", "fwc-net"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwcg", "ens20", "fwc-guest"}, {"fwcu", "ens18", "fwc-net"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwc-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwc-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fwc-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	for _, c := range [][]string{
		{"fwc-fw", "ip", "addr", "add", "10.20.0.1/24", "dev", "ens20"}, {"fwc-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"},
		{"fwc-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"fwc-guest", "ip", "addr", "add", "10.20.0.5/24", "dev", "eth0"}, {"fwc-guest", "ip", "route", "add", "default", "via", "10.20.0.1"},
		{"fwc-net", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"}, {"fwc-net", "ip", "route", "add", "10.20.0.0/24", "via", "45.0.0.2"},
	} {
		ns(c[0], c[1:]...)
	}
	c := &config.Config{
		System:     config.System{Hostname: "k"},
		Management: config.Management{Allow: []string{"192.0.2.0/24"}},
		Interfaces: []config.Interface{{Name: "wan", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
			{Name: "tamu", Dev: "ens20", Zone: "tamu", Addresses: []string{"10.20.0.1/24"}}},
		Routes:  []config.Route{{To: "0.0.0.0/0", Via: "45.0.0.1"}},
		Rules:   []config.Rule{{ID: "out", Chain: "forward", From: "tamu", To: "wan", Action: "accept"}},
		Captive: config.Captive{Zones: []string{"tamu"}, Mode: "click"},
	}
	c.ApplyDefaults()
	dir := t.TempDir()
	load := func() {
		nft, err := render.Nftables(c)
		if err != nil {
			t.Fatal(err)
		}
		nft = strings.Replace(nft, render.BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
		os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
		ns("fwc-fw", "nft", "-f", filepath.Join(dir, "r.nft"))
	}
	os.MkdirAll(filepath.Join(dir, "bl"), 0o755)
	load()
	m := captive.New(filepath.Join(dir, "state"), filepath.Join(dir, "bl"))
	m.Nft = func(stdin string) error {
		cmd := exec.Command("ip", "netns", "exec", "fwc-fw", "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%v %s", err, out)
		}
		return nil
	}
	start := func(n, code string) {
		cmd := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", code)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	server := `
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", %d)); s.listen(8)
while True:
    c, a = s.accept(); c.recv(1024); c.sendall(b"HTTP/1.0 200 OK\r\n\r\n%s"); c.close()`
	start("fwc-net", fmt.Sprintf(server, 80, "INTERNET"))
	start("fwc-net", fmt.Sprintf(server, 443, "INTERNET"))
	start("fwc-fw", fmt.Sprintf(server, config.CaptivePort, "PORTAL"))
	start("fwc-net", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("45.0.0.1", 53))
while True:
    d, a = s.recvfrom(512); s.sendto(d, a)`)
	time.Sleep(300 * time.Millisecond)
	try := func(port int) string {
		out, _ := exec.Command("ip", "netns", "exec", "fwc-guest", "python3", "-I", "-c", fmt.Sprintf(`
import socket
try:
    s = socket.create_connection(("45.0.0.1", %d), timeout=1.5); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); print(s.recv(100).decode().split("\r\n\r\n")[-1])
except ConnectionRefusedError: print("reset")
except OSError: print("dropped")`, port)).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	dns := func() string {
		out, _ := exec.Command("ip", "netns", "exec", "fwc-guest", "python3", "-I", "-c", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5); s.sendto(b"q", ("45.0.0.1", 53))
try: print(s.recv(10).decode())
except OSError: print("dropped")`).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	if got := try(80); got != "PORTAL" {
		t.Errorf("http before sign-in: %q, want the portal", got)
	}
	if got := try(443); got != "reset" {
		t.Errorf("https before sign-in: %q", got)
	}
	if got := try(8080); got != "dropped" {
		t.Errorf("other traffic before sign-in: %q", got)
	}
	if got := dns(); got != "q" {
		t.Errorf("DNS before sign-in: %q", got)
	}
	if _, err := m.Login("10.20.0.5", "", "click", time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := try(80); got != "INTERNET" {
		t.Errorf("http after sign-in: %q", got)
	}
	if got := try(443); got != "INTERNET" {
		t.Errorf("https after sign-in: %q", got)
	}
	// A ruleset reload (apply) keeps the session through the element file.
	load()
	if got := try(80); got != "INTERNET" {
		t.Errorf("after reload: %q", got)
	}
	if err := m.Logout("10.20.0.5"); err != nil {
		t.Fatal(err)
	}
	if got := try(80); got != "PORTAL" {
		t.Errorf("after logout: %q", got)
	}
}
