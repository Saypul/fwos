package render_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/dnsfilter"
	"fwos/internal/render"
)

// TestKernelDHCPAndDNS runs dnsmasq with the rendered config:
//
//	client (DHCP) -- ens20 [fw 10.30.0.1] ens18 45.0.0.2 -- isp 45.0.0.1 (upstream DNS)
func TestKernelDHCPAndDNS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, b := range []string{"dnsmasq", "busybox", "python3"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip("needs " + b)
		}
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
	for _, n := range []string{"fws-cli", "fws-fw", "fws-isp"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwsl", "ens20", "fws-cli"}, {"fwsu", "ens18", "fws-isp"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fws-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fws-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fws-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	ns("fws-cli", "ip", "link", "set", "eth0", "address", "aa:bb:cc:dd:ee:01")
	for _, c := range [][]string{
		{"fws-fw", "ip", "addr", "add", "10.30.0.1/24", "dev", "ens20"},
		{"fws-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"},
		{"fws-fw", "ip", "route", "add", "default", "via", "45.0.0.1"},
		{"fws-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"fws-isp", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"},
		{"fws-isp", "ip", "route", "add", "10.30.0.0/24", "via", "45.0.0.2"},
	} {
		ns(c[0], c[1:]...)
	}

	c := &config.Config{
		System:     config.System{Hostname: "k", DNS: []string{"45.0.0.1"}},
		Management: config.Management{Allow: []string{"10.30.0.0/24"}, WebPort: 8443},
		Interfaces: []config.Interface{
			{Name: "wan", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
			{Name: "lan", Dev: "ens20", Zone: "lan", Addresses: []string{"10.30.0.1/24"}},
		},
		Routes: []config.Route{{To: "0.0.0.0/0", Via: "45.0.0.1"}},
		Rules:  []config.Rule{{ID: "out", Chain: "forward", From: "lan", To: "wan", Action: "accept"}},
		DHCP: config.DHCP{Servers: []config.DHCPServer{{Interface: "lan", Start: "10.30.0.100", End: "10.30.0.150", LeaseHours: 1,
			Static: []config.DHCPStatic{{MAC: "aa:bb:cc:dd:ee:01", IP: "10.30.0.10", Name: "printer"}}}}},
		DNS: config.DNS{Zones: []string{"lan"}, CacheSize: 100, Force: true, QueryLog: true,
			Records: []config.DNSRecord{{Name: "nas.kantor.lan", IP: "10.30.0.20"}},
			Filter:  config.DNSFilter{Enabled: true, BlockPage: true, UpdateHours: 24, Block: []string{"judi.example"}}},
	}
	dir := t.TempDir()
	if err := c.Save(filepath.Join(dir, "c.yaml")); err != nil {
		t.Fatal(err)
	}
	c, _ = config.Load(filepath.Join(dir, "c.yaml"))
	files, err := render.All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	nft := strings.Replace(files[render.NftFile], render.BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
	os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
	ns("fws-fw", "nft", "-f", filepath.Join(dir, "r.nft"))

	f := dnsfilter.New(filepath.Join(dir, "dns"), nil)
	if err := f.Sync(context.Background(), c, false); err != nil {
		t.Fatal(err)
	}
	conf := strings.NewReplacer(render.DNSFilterFile, f.FilterPath(), render.DHCPLeases, filepath.Join(dir, "leases")).Replace(files[render.DNSConf])
	conf += "user=root\nlog-facility=" + filepath.Join(dir, "dnsmasq.log") + "\n"
	os.WriteFile(filepath.Join(dir, "d.conf"), []byte(conf), 0o644)
	start := func(n string, args ...string) {
		cmd := exec.Command("ip", append([]string{"netns", "exec", n}, args...)...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	start("fws-fw", "dnsmasq", "-k", "--conf-file="+filepath.Join(dir, "d.conf"), "--pid-file="+filepath.Join(dir, "d.pid"))
	// Upstream resolver: answers every A query with 93.184.216.34.
	start("fws-isp", "python3", "-I", "-c", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("45.0.0.1", 53))
while True:
    q, a = s.recvfrom(512)
    qend = 12 + q[12:].index(0) + 5
    ans = q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[12:qend]
    if q[qend-4:qend-2] == b"\x00\x01":
        ans = ans[:6] + b"\x00\x01" + ans[8:] + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes([93,184,216,34])
    s.sendto(ans, a)
`)
	start("fws-fw", "python3", "-I", "-c", fmt.Sprintf(`
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", %d)); s.listen(8)
while True:
    c, a = s.accept(); r = c.recv(1024).decode(); host = [l for l in r.split("\r\n") if l.lower().startswith("host:")]
    c.sendall(("BLOCKPAGE " + (host[0][5:].strip() if host else "")).encode()); c.close()
`, config.BlockPagePort))
	time.Sleep(time.Second)

	// DHCP: the reserved MAC gets its address, the options come along.
	out, err := exec.Command("ip", "netns", "exec", "fws-cli", "busybox", "udhcpc", "-q", "-n", "-f", "-i", "eth0", "-s", "/bin/true", "-t", "5", "-T", "1").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "lease of 10.30.0.10 obtained") {
		t.Fatalf("dhcp: %v\n%s", err, out)
	}
	ns("fws-cli", "ip", "link", "set", "eth0", "address", "aa:bb:cc:dd:ee:77")
	out, err = exec.Command("ip", "netns", "exec", "fws-cli", "busybox", "udhcpc", "-q", "-n", "-f", "-i", "eth0", "-s", "/bin/true", "-t", "5", "-T", "1").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "lease of 10.30.0.1") || strings.Contains(string(out), "lease of 10.30.0.10 ") {
		t.Fatalf("dynamic dhcp: %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "leases")); !strings.Contains(string(b), "aa:bb:cc:dd:ee:77 10.30.0.1") {
		t.Errorf("lease file:\n%s", b)
	}
	ns("fws-cli", "ip", "addr", "add", "10.30.0.120/24", "dev", "eth0")
	ns("fws-cli", "ip", "route", "add", "default", "via", "10.30.0.1")

	resolve := func(server, name string) string {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", "fws-cli", "python3", "-I", "-c", fmt.Sprintf(`
import socket, struct
q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in %q.split(".")) + b"\0\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, (%q, 53))
r = s.recv(512)
print("NXDOMAIN" if r[3] & 0xf == 3 else ".".join(str(b) for b in r[-4:]) if struct.unpack(">H", r[6:8])[0] else "empty")
`, name, server)).CombinedOutput()
		if err != nil {
			return "error: " + string(out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := resolve("10.30.0.1", "github.com"); got != "93.184.216.34" {
		t.Errorf("forwarded query: %s", got)
	}
	if got := resolve("10.30.0.1", "nas.kantor.lan"); got != "10.30.0.20" {
		t.Errorf("local record: %s", got)
	}
	if got := resolve("10.30.0.1", "www.judi.example"); got != "10.30.0.1" {
		t.Errorf("filtered subdomain: %s", got)
	}
	// A client using another resolver is redirected to the firewall.
	if got := resolve("8.8.8.8", "judi.example"); got != "10.30.0.1" {
		t.Errorf("forced DNS: %s", got)
	}
	web := func(port int) string {
		out, _ := exec.Command("ip", "netns", "exec", "fws-cli", "python3", "-I", "-c", fmt.Sprintf(`
import socket
try:
    s = socket.create_connection(("10.30.0.1", %d), timeout=2); s.sendall(b"GET / HTTP/1.0\r\nHost: www.judi.example\r\n\r\n"); print(s.recv(100).decode())
except ConnectionRefusedError: print("reset")
except OSError as e: print("error", e)`, port)).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	if got := web(80); got != "BLOCKPAGE www.judi.example" {
		t.Errorf("http to the filtered name: %q", got)
	}
	if got := web(443); got != "reset" {
		t.Errorf("https to the filtered name: %q", got)
	}
	if got, _ := exec.Command("ip", "netns", "exec", "fws-cli", "python3", "-I", "-c", `
import socket
try:
    socket.create_connection(("1.1.1.1", 853), timeout=2); print("open")
except ConnectionRefusedError: print("reset")
except OSError as e: print("error", e)`).CombinedOutput(); strings.TrimSpace(string(got)) != "reset" {
		t.Errorf("DNS over TLS: %s", got)
	}
	logb, _ := os.ReadFile(filepath.Join(dir, "dnsmasq.log"))
	if !strings.Contains(string(logb), "query[A] www.judi.example from 10.30.0.120") {
		t.Errorf("query log:\n%s", logb)
	}
}
