package render

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
)

// TestKernelDDoS runs the generated ruleset in network namespaces:
//
//	lan (10.10.1.5) -- ens19 [fw] ens18 -- net (45.0.0.2 gateway, .3-.5 attackers)
//
// It needs root, ip netns and python3; it never touches the host's own
// ruleset.
func TestKernelDDoS(t *testing.T) {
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
	ns := func(name string, args ...string) string {
		t.Helper()
		return run(append([]string{"ip", "netns", "exec", name}, args...)...)
	}
	for _, n := range []string{"fwk-lan", "fwk-fw", "fwk-net"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	// Temporary names: the host may have its own ens18/ens19.
	for _, l := range [][3]string{{"fwkd0", "ens19", "fwk-lan"}, {"fwku0", "ens18", "fwk-net"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwk-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwk-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
	}
	for _, c := range [][]string{
		{"fwk-fw", "ip", "addr", "add", "10.10.1.1/24", "dev", "ens19"}, {"fwk-fw", "ip", "addr", "add", "45.0.0.1/24", "dev", "ens18"},
		{"fwk-lan", "ip", "addr", "add", "10.10.1.5/24", "dev", "eth0"}, {"fwk-net", "ip", "addr", "add", "45.0.0.2/24", "dev", "eth0"},
		{"fwk-net", "ip", "addr", "add", "45.0.0.3/24", "dev", "eth0"}, {"fwk-net", "ip", "addr", "add", "45.0.0.4/24", "dev", "eth0"},
		{"fwk-net", "ip", "addr", "add", "45.0.0.5/24", "dev", "eth0"},
	} {
		ns(c[0], c[1:]...)
	}
	for _, n := range []string{"fwk-lan", "fwk-fw", "fwk-net"} {
		for _, d := range []string{"eth0", "ens18", "ens19"} {
			exec.Command("ip", "netns", "exec", n, "ip", "link", "set", d, "up").Run()
		}
	}
	ns("fwk-lan", "ip", "route", "add", "default", "via", "10.10.1.1")
	ns("fwk-net", "ip", "route", "add", "10.10.1.0/24", "via", "45.0.0.1")
	ns("fwk-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1")

	c := &config.Config{
		System:     config.System{Hostname: "k"},
		Management: config.Management{Allow: []string{"10.10.1.0/24"}},
		Interfaces: []config.Interface{
			{Name: "upstream", Dev: "ens18", Zone: "core", Addresses: []string{"45.0.0.1/24"}},
			{Name: "lan", Dev: "ens19", Zone: "lan", Addresses: []string{"10.10.1.1/24"}},
		},
		Routes: []config.Route{{To: "0.0.0.0/0", Via: "45.0.0.2"}},
		Rules: []config.Rule{
			{ID: "out", Chain: "forward", From: "lan", To: "core", Action: "accept"},
			{ID: "web", Chain: "forward", From: "core", To: "lan", Proto: "tcp", Ports: []string{"80"}, Action: "accept"},
			{ID: "udp", Chain: "forward", From: "core", To: "lan", Proto: "udp", Ports: []string{"5000"}, Action: "accept"},
		},
		Blocklist: config.Blocklist{BlockPage: true},
		DDoS: config.DDoS{Zones: []string{"core"}, SynRate: 10, ConnLimit: 5, UDPRate: 20, ICMPRate: 5, BanAfter: 60,
			BadTCP: true, Bogons: true, AntiSpoof: true, Ban: true},
	}
	cfgDefaults(c)
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	nft = strings.Replace(nft, BlocklistDir+"/*.nft", dir+"/*.nft", 1)
	f := t.TempDir() + "/r.nft"
	os.WriteFile(f, []byte(nft), 0o600)
	ns("fwk-fw", "nft", "-f", f)

	py := func(n, code string, a ...any) string {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", fmt.Sprintf(code, a...)).CombinedOutput()
		if err != nil {
			t.Fatalf("python in %s: %v\n%s", n, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	serve := func(n string, port int, reply string) {
		cmd := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", fmt.Sprintf(`
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", %d)); s.listen(512)
keep = []
def handle(c):
    try:
        c.settimeout(5); c.recv(1024); c.sendall(b"HTTP/1.0 200 OK\r\n\r\n%s"); keep.append(c)
    except Exception: pass
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
`, port, reply))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	counter := func(id string) int {
		out := ns("fwk-fw", "nft", "list", "table", "inet", "fwos")
		total := 0
		for _, l := range strings.Split(out, "\n") {
			if !strings.Contains(l, `comment "fwos:`+id+`"`) {
				continue
			}
			var p int
			if i := strings.Index(l, "counter packets "); i >= 0 {
				fmt.Sscanf(l[i:], "counter packets %d", &p)
			}
			total += p
		}
		return total
	}
	serve("fwk-net", 80, "REAL")
	serve("fwk-net", 443, "REAL")
	serve("fwk-fw", config.BlockPagePort, "BLOCKPAGE")
	serve("fwk-lan", 80, "LAN")
	time.Sleep(300 * time.Millisecond)
	get := `
import socket
s = socket.create_connection(("%s", %d), timeout=3); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); print(s.recv(100).decode().split("\r\n\r\n")[-1])`

	// Block page: a blocked destination's HTTP goes to the firewall's page,
	// HTTPS is reset at once.
	if got := py("fwk-lan", get, "45.0.0.2", 80); got != "REAL" {
		t.Fatalf("before blocking: %q", got)
	}
	ns("fwk-fw", "nft", "add", "element", "inet", "fwos", "bl_manual_v4", "{ 45.0.0.2 }")
	if got := py("fwk-lan", get, "45.0.0.2", 80); got != "BLOCKPAGE" {
		t.Errorf("blocked http: %q, want the block page", got)
	}
	start := time.Now()
	got := py("fwk-lan", `
import socket
try:
    socket.create_connection(("45.0.0.2", 443), timeout=3); print("open")
except ConnectionRefusedError: print("reset")
except OSError as e: print("timeout", e)`)
	if got != "reset" || time.Since(start) > 2*time.Second {
		t.Errorf("blocked https: %q after %v, want an immediate reset", got, time.Since(start))
	}
	// The block page port is closed to anything not redirected.
	if got := py("fwk-net", `
import socket
try:
    socket.create_connection(("45.0.0.1", %d), timeout=1); print("open")
except OSError: print("closed")`, config.BlockPagePort); got != "closed" {
		t.Errorf("block page port reachable directly: %s", got)
	}
	ns("fwk-fw", "nft", "flush", "set", "inet", "fwos", "bl_manual_v4")

	// Allowed web traffic from the internet still works under the limits.
	if got := py("fwk-net", `
import socket
s = socket.create_connection(("10.10.1.5", 80), timeout=3, source_address=("45.0.0.4", 0)); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); print(s.recv(100).decode().split("\r\n\r\n")[-1])`); got != "LAN" {
		t.Fatalf("inbound web: %q", got)
	}

	// Concurrent connections: the sixth one from the same source is dropped.
	got = py("fwk-net", `
import socket, time
ok = 0; keep = []
for i in range(8):
    try:
        s = socket.create_connection(("10.10.1.5", 80), timeout=1, source_address=("45.0.0.4", 0)); keep.append(s); ok += 1
    except OSError: pass
    time.sleep(0.15)
print(ok)`)
	// One connection of the earlier request may still be open.
	if got != "5" && got != "4" {
		t.Errorf("concurrent connections allowed: %s, want 5", got)
	}
	if counter("ddos-conn") == 0 {
		t.Error("ddos-conn counter did not move")
	}

	// Spoofing: a LAN source arriving from the internet side.
	py("fwk-net", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("45.0.0.3", 0))
s.sendto(b"x", ("10.10.1.5", 5000))`)
	ns("fwk-net", "ip", "addr", "add", "10.10.1.99/32", "dev", "eth0")
	py("fwk-net", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.10.1.99", 0))
for i in range(3): s.sendto(b"x", ("10.10.1.5", 5000))`)
	if n := counter("ddos-spoof"); n != 3 {
		t.Errorf("spoofed packets dropped: %d, want 3", n)
	}

	// UDP flood from 45.0.0.3 to an allowed port.
	py("fwk-net", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("45.0.0.3", 0))
for i in range(300): s.sendto(b"x", ("10.10.1.5", 5000))`)
	// Past ban_after drops per minute the source is banned, which drops the rest.
	if n, b := counter("ddos-udp"), counter("ddos-ban"); n < 40 || n+b < 250 {
		t.Errorf("udp flood dropped: %d by the limit + %d by the ban, of 300", n, b)
	}

	banBefore := counter("ddos-ban")
	// SYN flood from 45.0.0.5: dropped above the rate, recorded as an
	// offender and, being sustained, banned.
	py("fwk-net", `
import socket
socks = []
for i in range(400):
    s = socket.socket(); s.bind(("45.0.0.5", 0)); s.setblocking(False)
    try: s.connect(("10.10.1.5", 80))
    except BlockingIOError: pass
    socks.append(s)
print(len(socks))`)
	if n, b := counter("ddos-syn"), counter("ddos-ban")-banBefore; n < 20 || n+b < 350 {
		t.Errorf("syn flood dropped: %d by the limit + %d by the ban, of 400", n, b)
	}
	off := ns("fwk-fw", "nft", "list", "set", "inet", "fwos", "ddos_off_v4")
	if !strings.Contains(off, "45.0.0.5 counter packets") || !strings.Contains(off, "45.0.0.3 counter packets") {
		t.Errorf("offenders not recorded:\n%s", off)
	}
	bans := ns("fwk-fw", "nft", "list", "set", "inet", "fwos", "bl_auto_v4")
	if !strings.Contains(bans, "45.0.0.5") || strings.Contains(bans, "45.0.0.4") {
		t.Errorf("want the flooder banned and the polite client not:\n%s", bans)
	}
	// The gateway is exempt and the LAN still reaches the internet.
	if got := py("fwk-lan", get, "45.0.0.2", 80); got != "REAL" {
		t.Errorf("lan to internet after flood: %q", got)
	}
}

// cfgDefaults fills what config.Load would.
func cfgDefaults(c *config.Config) {
	c.Management.WebPort = 8443
	c.Blocklist.UpdateHours, c.Blocklist.Auto.Threshold, c.Blocklist.Auto.BanMinutes = 6, 20, 60
	c.IDS.Mode, c.IDS.Threads, c.IDS.UpdateHours = "ids", 1, 24
	c.WireGuard.Zone, c.WireGuard.ListenPort = "vpn", 51820
}
