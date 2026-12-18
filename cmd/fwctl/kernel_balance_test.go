package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
	"fwos/internal/wan"
)

// TestKernelBalance:
//
//	lan 10.10.1.5-24 -- ens19 [fw] ens18 45.0.0.2   -- isp1 45.0.0.1   (1.1.1.1, web 93.184.216.34)
//	                              ens20 100.64.0.2 -- isp2 100.64.0.1 (8.8.8.8, web 93.184.216.34)
func TestKernelBalance(t *testing.T) {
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
	for _, n := range []string{"fwb-lan", "fwb-fw", "fwb-isp1", "fwb-isp2"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwbd", "ens19", "fwb-lan"}, {"fwb1", "ens18", "fwb-isp1"}, {"fwb2", "ens20", "fwb-isp2"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwb-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwb-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fwb-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	for _, c := range [][]string{
		{"fwb-fw", "ip", "addr", "add", "10.10.1.1/24", "dev", "ens19"},
		{"fwb-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"},
		{"fwb-fw", "ip", "addr", "add", "100.64.0.2/24", "dev", "ens20"},
		{"fwb-lan", "ip", "route", "add", "10.10.1.0/24", "dev", "eth0"},
		{"fwb-lan", "ip", "route", "add", "default", "via", "10.10.1.1"},
		{"fwb-isp1", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"},
		{"fwb-isp1", "ip", "addr", "add", "1.1.1.1/32", "dev", "lo"},
		{"fwb-isp1", "ip", "addr", "add", "93.184.216.34/32", "dev", "lo"},
		{"fwb-isp2", "ip", "addr", "add", "100.64.0.1/24", "dev", "eth0"},
		{"fwb-isp2", "ip", "addr", "add", "8.8.8.8/32", "dev", "lo"},
		{"fwb-isp2", "ip", "addr", "add", "93.184.216.34/32", "dev", "lo"},
		{"fwb-fw", "ip", "route", "add", "1.1.1.1/32", "via", "45.0.0.1", "dev", "ens18"},
		{"fwb-fw", "ip", "route", "add", "8.8.8.8/32", "via", "100.64.0.1", "dev", "ens20"},
		{"fwb-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"fwb-fw", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2"},
		{"fwb-fw", "sysctl", "-qw", "net.ipv4.fib_multipath_hash_policy=1"},
	} {
		ns(c[0], c[1:]...)
	}
	var hosts []string
	for i := 5; i < 25; i++ {
		h := fmt.Sprintf("10.10.1.%d", i)
		hosts = append(hosts, h)
		ns("fwb-lan", "ip", "addr", "add", h+"/32", "dev", "eth0")
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	load := func(mode, sticky string) {
		t.Helper()
		c := &config.Config{
			System:     config.System{Hostname: "k"},
			Management: config.Management{Allow: []string{"10.10.1.0/24"}},
			Interfaces: []config.Interface{
				{Name: "isp1", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
				{Name: "isp2", Dev: "ens20", Zone: "wan", Addresses: []string{"100.64.0.2/24"}},
				{Name: "lan", Dev: "ens19", Zone: "lan", Addresses: []string{"10.10.1.1/24"}},
			},
			Rules: []config.Rule{{ID: "out", Chain: "forward", From: "lan", To: "wan", Action: "accept"}},
			NAT:   config.NAT{Source: []config.SourceNAT{{ID: "masq", Out: "wan", Src: []string{"10.10.0.0/16"}}}},
			WAN: config.WAN{Mode: mode, Sticky: sticky, Interval: 1, DownAfter: 2,
				Gateways: []config.Gateway{
					{Name: "isp1", Interface: "isp1", Via: "45.0.0.1", Monitor: "1.1.1.1", Priority: 1, Weight: 1},
					{Name: "isp2", Interface: "isp2", Via: "100.64.0.1", Monitor: "8.8.8.8", Priority: 2, Weight: 1},
				}},
		}
		c.ApplyDefaults()
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		c.Save(cfgPath)
		nft, err := render.Nftables(c)
		if err != nil {
			t.Fatal(err)
		}
		nft = strings.Replace(nft, render.BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
		os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
		ns("fwb-fw", "nft", "-f", filepath.Join(dir, "r.nft"))
		ns("fwb-fw", "sh", "-c", "conntrack -F 2>/dev/null; true")
	}
	load("balance", "host")
	nd, err := render.Networkd(func() *config.Config { c, _ := config.Load(cfgPath); return c }())
	if err != nil {
		t.Fatal(err)
	}
	devOf := map[string]string{}
	for name := range nd {
		for _, d := range []string{"ens18", "ens20", "ens19"} {
			if strings.Contains(name, d) {
				devOf[name] = d
			}
		}
	}
	for _, cmd := range networkdPolicy(nd, devOf) {
		ns("fwb-fw", cmd...)
	}

	// Each ISP answers with its name and, on a held connection, every line.
	for _, isp := range []string{"fwb-isp1", "fwb-isp2"} {
		cmd := exec.Command("ip", "netns", "exec", isp, "python3", "-I", "-c", fmt.Sprintf(`
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("93.184.216.34", 80)); s.listen(64)
def serve(c):
    with c:
        while True:
            d = c.recv(100)
            if not d: return
            c.sendall(b"%s")
while True:
    c, a = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
`, isp))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	time.Sleep(300 * time.Millisecond)
	fetch := func(src string) string {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", "fwb-lan", "python3", "-I", "-c", fmt.Sprintf(`
import socket
s = socket.create_connection(("93.184.216.34", 80), timeout=2, source_address=("%s", 0)); s.sendall(b"x"); print(s.recv(100).decode())`, src)).CombinedOutput()
		if err != nil {
			return "error"
		}
		return strings.TrimSpace(string(out))
	}

	bin := filepath.Join(dir, "fwctl")
	run("go", "build", "-o", bin, ".")
	state := filepath.Join(dir, "wan.json")
	mon := exec.Command("ip", "netns", "exec", "fwb-fw", bin, "wan-monitor", "-c", cfgPath)
	mon.Env = append(os.Environ(), "FWOS_WAN_STATE="+state)
	if err := mon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mon.Process.Kill(); mon.Wait() })
	waitRoute := func(cond func(string) bool, what string) {
		t.Helper()
		for range 60 {
			if st, err := wan.LoadState(state); err == nil && cond(st.Route) {
				time.Sleep(300 * time.Millisecond)
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		st, _ := wan.LoadState(state)
		t.Fatalf("%s never happened: %+v", what, st)
	}
	both := func(r string) bool { return strings.Contains(r, "isp1") && strings.Contains(r, "isp2") }
	waitRoute(both, "balance over both")

	// Sticky host: every connection of a host leaves through one ISP, and
	// the hosts are spread over both.
	seen := map[string]int{}
	for _, h := range hosts {
		first := fetch(h)
		for range 3 {
			if got := fetch(h); got != first {
				t.Errorf("host %s moved: %q then %q", h, first, got)
			}
		}
		seen[first]++
	}
	if seen["fwb-isp1"] == 0 || seen["fwb-isp2"] == 0 || seen["error"] > 0 {
		t.Errorf("host spread: %v", seen)
	}
	pinned := ns("fwb-fw", "nft", "list", "chain", "inet", "fwos", "pbr_pin")
	if !strings.Contains(pinned, `comment "fwos:wan-isp1"`) || strings.Contains(pinned, "packets 0 bytes 0 comment \"fwos:wan-isp2\"") {
		t.Errorf("pin counters:\n%s", pinned)
	}

	// isp2's upstream dies: its hosts fall back to isp1, then return.
	ns("fwb-isp2", "ip", "addr", "del", "8.8.8.8/32", "dev", "lo")
	waitRoute(func(r string) bool { return r == "isp1" }, "isp2 out")
	for _, h := range hosts {
		if got := fetch(h); got != "fwb-isp1" {
			t.Errorf("isp2 down: host %s got %q", h, got)
		}
	}
	ns("fwb-isp2", "ip", "addr", "add", "8.8.8.8/32", "dev", "lo")
	waitRoute(both, "isp2 back")
	back := map[string]int{}
	for _, h := range hosts {
		back[fetch(h)]++
	}
	if back["fwb-isp2"] != seen["fwb-isp2"] {
		t.Errorf("after isp2 returned: %v, before %v", back, seen)
	}

	// Per connection: one host is spread over both ISPs.
	load("balance", "connection")
	per := map[string]int{}
	for range 30 {
		per[fetch(hosts[0])]++
	}
	if per["fwb-isp1"] == 0 || per["fwb-isp2"] == 0 {
		t.Errorf("connection spread: %v", per)
	}

	// Failover: a connection opened on the backup stays there after the
	// primary returns, new connections use the primary.
	load("failover", "connection")
	ns("fwb-isp1", "ip", "addr", "del", "1.1.1.1/32", "dev", "lo")
	waitRoute(func(r string) bool { return r == "isp2" }, "failover to isp2")
	held := exec.Command("ip", "netns", "exec", "fwb-lan", "python3", "-I", "-u", "-c", `
import socket, sys
s = socket.create_connection(("93.184.216.34", 80), timeout=3, source_address=("10.10.1.9", 0))
for line in sys.stdin:
    s.sendall(b"x"); print(s.recv(100).decode(), flush=True)`)
	in, _ := held.StdinPipe()
	outp, _ := held.StdoutPipe()
	if err := held.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { held.Process.Kill(); held.Wait() })
	ask := func() string {
		t.Helper()
		in.Write([]byte("\n"))
		buf := make([]byte, 100)
		done := make(chan string, 1)
		go func() { n, _ := outp.Read(buf); done <- strings.TrimSpace(string(buf[:n])) }()
		select {
		case s := <-done:
			return s
		case <-time.After(5 * time.Second):
			return "timeout"
		}
	}
	if got := ask(); got != "fwb-isp2" {
		t.Fatalf("held connection starts on %q", got)
	}
	ns("fwb-isp1", "ip", "addr", "add", "1.1.1.1/32", "dev", "lo")
	waitRoute(func(r string) bool { return r == "isp1" }, "back to isp1")
	if got := ask(); got != "fwb-isp2" {
		t.Errorf("held connection after isp1 returned: %q", got)
	}
	if got := fetch("10.10.1.9"); got != "fwb-isp1" {
		t.Errorf("new connection after isp1 returned: %q", got)
	}
}
