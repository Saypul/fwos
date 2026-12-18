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

// networkdPolicy turns the rendered [Route] Table= and [RoutingPolicyRule]
// sections into the ip commands networkd would run.
func networkdPolicy(files map[string]string, dev map[string]string) [][]string {
	var out [][]string
	for name, body := range files {
		for _, sec := range strings.Split(body, "\n\n") {
			kv := map[string]string{}
			for _, l := range strings.Split(sec, "\n") {
				if k, v, ok := strings.Cut(l, "="); ok {
					kv[k] = v
				}
			}
			switch {
			case strings.Contains(sec, "[Route]") && kv["Table"] != "":
				out = append(out, []string{"ip", "route", "add", "default", "via", kv["Gateway"], "dev", dev[name], "table", kv["Table"]})
			case strings.Contains(sec, "[RoutingPolicyRule]") && kv["SuppressPrefixLength"] != "":
				out = append(out, []string{"ip", "rule", "add", "priority", kv["Priority"], "lookup", kv["Table"], "suppress_prefixlength", kv["SuppressPrefixLength"]})
			case strings.Contains(sec, "[RoutingPolicyRule]"):
				out = append(out, []string{"ip", "rule", "add", "priority", kv["Priority"], "fwmark", kv["FirewallMark"], "lookup", kv["Table"]})
			}
		}
	}
	return out
}

// TestKernelPolicyRouting:
//
//	lan   10.10.1.5 -- ens19 [fw] ens18 45.0.0.2   -- isp1 45.0.0.1   (1.1.1.1, web 93.184.216.34)
//	guest 10.10.2.5 -- ens21 [fw] ens20 100.64.0.2 -- isp2 100.64.0.1 (8.8.8.8, web 93.184.216.34)
func TestKernelPolicyRouting(t *testing.T) {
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
	for _, n := range []string{"fwp-lan", "fwp-guest", "fwp-fw", "fwp-isp1", "fwp-isp2"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwpd", "ens19", "fwp-lan"}, {"fwpg", "ens21", "fwp-guest"}, {"fwp1", "ens18", "fwp-isp1"}, {"fwp2", "ens20", "fwp-isp2"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwp-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwp-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fwp-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	for _, c := range [][]string{
		{"fwp-fw", "ip", "addr", "add", "10.10.1.1/24", "dev", "ens19"},
		{"fwp-fw", "ip", "addr", "add", "10.10.2.1/24", "dev", "ens21"},
		{"fwp-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"},
		{"fwp-fw", "ip", "addr", "add", "100.64.0.2/24", "dev", "ens20"},
		{"fwp-lan", "ip", "addr", "add", "10.10.1.5/24", "dev", "eth0"},
		{"fwp-lan", "ip", "route", "add", "default", "via", "10.10.1.1"},
		{"fwp-guest", "ip", "addr", "add", "10.10.2.5/24", "dev", "eth0"},
		{"fwp-guest", "ip", "route", "add", "default", "via", "10.10.2.1"},
		{"fwp-isp1", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"},
		{"fwp-isp1", "ip", "addr", "add", "1.1.1.1/32", "dev", "lo"},
		{"fwp-isp1", "ip", "addr", "add", "93.184.216.34/32", "dev", "lo"},
		{"fwp-isp2", "ip", "addr", "add", "100.64.0.1/24", "dev", "eth0"},
		{"fwp-isp2", "ip", "addr", "add", "8.8.8.8/32", "dev", "lo"},
		{"fwp-isp2", "ip", "addr", "add", "93.184.216.34/32", "dev", "lo"},
		{"fwp-fw", "ip", "route", "add", "1.1.1.1/32", "via", "45.0.0.1", "dev", "ens18"},
		{"fwp-fw", "ip", "route", "add", "8.8.8.8/32", "via", "100.64.0.1", "dev", "ens20"},
		{"fwp-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"fwp-fw", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2"},
	} {
		ns(c[0], c[1:]...)
	}

	c := &config.Config{
		System:     config.System{Hostname: "k"},
		Management: config.Management{Allow: []string{"10.10.1.0/24"}},
		Interfaces: []config.Interface{
			{Name: "isp1", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
			{Name: "isp2", Dev: "ens20", Zone: "wan", Addresses: []string{"100.64.0.2/24"}},
			{Name: "lan", Dev: "ens19", Zone: "lan", Addresses: []string{"10.10.1.1/24"}},
			{Name: "guest", Dev: "ens21", Zone: "guest", Addresses: []string{"10.10.2.1/24"}},
		},
		Rules: []config.Rule{
			{ID: "out", Chain: "forward", From: "lan", To: "wan", Action: "accept"},
			{ID: "gout", Chain: "forward", From: "guest", To: "wan", Action: "accept"},
			{ID: "gweb", Chain: "forward", From: "guest", To: "lan", Proto: "tcp", Ports: []string{"80"}, Action: "accept"},
		},
		NAT: config.NAT{
			Source:   []config.SourceNAT{{ID: "masq", Out: "wan", Src: []string{"10.10.0.0/16"}}},
			Forwards: []config.PortForward{{ID: "web", In: "wan", Proto: "tcp", Port: "8080", To: "10.10.1.5", ToPort: "80"}},
		},
		WAN: config.WAN{Mode: "failover", Interval: 1, DownAfter: 2,
			Gateways: []config.Gateway{
				{Name: "isp1", Interface: "isp1", Via: "45.0.0.1", Monitor: "1.1.1.1", Priority: 1, Weight: 1},
				{Name: "isp2", Interface: "isp2", Via: "100.64.0.1", Monitor: "8.8.8.8", Priority: 2, Weight: 1},
			},
			Policies: []config.WANPolicy{
				{Name: "voip", Src: []string{"10.10.1.0/24"}, Proto: "tcp", Ports: []string{"81"}, Gateway: "isp2", Strict: true},
				{Name: "tamu", From: "guest", Gateway: "isp2"},
			}},
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	c.Save(cfgPath)
	nd, err := render.Networkd(c)
	if err != nil {
		t.Fatal(err)
	}
	devOf := map[string]string{}
	for name := range nd {
		for _, i := range c.Interfaces {
			if strings.Contains(name, i.Dev) {
				devOf[name] = i.Dev
			}
		}
	}
	cmds := networkdPolicy(nd, devOf)
	if len(cmds) != 9 { // main-suppress rule + 2 tables x (route + rule) x 2 gateways
		t.Fatalf("networkd policy: %v", cmds)
	}
	for _, cmd := range cmds {
		ns("fwp-fw", cmd...)
	}
	nft, err := render.Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	nft = strings.Replace(nft, render.BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
	os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
	ns("fwp-fw", "nft", "-f", filepath.Join(dir, "r.nft"))

	serve := func(n, addr string, port int) {
		cmd := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", fmt.Sprintf(`
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("%s", %d)); s.listen(64)
while True:
    c, a = s.accept(); c.sendall(("%s saw " + a[0]).encode()); c.close()
`, addr, port, n))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	for _, isp := range []string{"fwp-isp1", "fwp-isp2"} {
		serve(isp, "93.184.216.34", 80)
		serve(isp, "93.184.216.34", 81)
	}
	serve("fwp-lan", "10.10.1.5", 80)
	time.Sleep(300 * time.Millisecond)
	fetch := func(n, addr string, port int, src string) string {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", fmt.Sprintf(`
import socket
s = socket.create_connection(("%s", %d), timeout=2%s); print(s.recv(100).decode())`, addr, port, src)).CombinedOutput()
		if err != nil {
			return "error"
		}
		return strings.TrimSpace(string(out))
	}

	bin := filepath.Join(dir, "fwctl")
	run("go", "build", "-o", bin, ".")
	state := filepath.Join(dir, "wan.json")
	mon := exec.Command("ip", "netns", "exec", "fwp-fw", bin, "wan-monitor", "-c", cfgPath)
	mon.Env = append(os.Environ(), "FWOS_WAN_STATE="+state)
	if err := mon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mon.Process.Kill(); mon.Wait() })
	waitState := func(cond func(wan.State) bool, what string) {
		t.Helper()
		for range 60 {
			if st, err := wan.LoadState(state); err == nil && cond(st) {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		st, _ := wan.LoadState(state)
		t.Fatalf("%s never happened: %+v", what, st)
	}
	waitState(func(s wan.State) bool { return s.Route == "isp1" }, "start on isp1")

	checks := func(when string, want map[string]string) {
		t.Helper()
		got := map[string]string{
			"lan web":      fetch("fwp-lan", "93.184.216.34", 80, ""),
			"lan voip":     fetch("fwp-lan", "93.184.216.34", 81, ""),
			"guest web":    fetch("fwp-guest", "93.184.216.34", 80, ""),
			"guest to lan": fetch("fwp-guest", "10.10.1.5", 80, ""),
			"forward isp2": fetch("fwp-isp2", "100.64.0.2", 8080, `, source_address=("100.64.0.1", 0)`),
			"forward isp1": fetch("fwp-isp1", "45.0.0.2", 8080, `, source_address=("45.0.0.1", 0)`),
		}
		for k, w := range want {
			if got[k] != w {
				t.Errorf("%s: %s = %q, want %q", when, k, got[k], w)
			}
		}
	}
	checks("both up", map[string]string{
		"lan web":      "fwp-isp1 saw 45.0.0.2",
		"lan voip":     "fwp-isp2 saw 100.64.0.2",
		"guest web":    "fwp-isp2 saw 100.64.0.2",
		"guest to lan": "fwp-lan saw 10.10.2.5",
		"forward isp1": "fwp-lan saw 45.0.0.1",
		"forward isp2": "fwp-lan saw 100.64.0.1",
	})

	// isp2 loses its upstream: guests fail over, the strict policy does not.
	ns("fwp-isp2", "ip", "addr", "del", "8.8.8.8/32", "dev", "lo")
	waitState(func(s wan.State) bool { return len(s.Gateways) == 2 && !s.Gateways[1].Up }, "isp2 down")
	time.Sleep(300 * time.Millisecond)
	checks("isp2 down", map[string]string{
		"lan web":   "fwp-isp1 saw 45.0.0.2",
		"guest web": "fwp-isp1 saw 45.0.0.2",
		"lan voip":  "fwp-isp2 saw 100.64.0.2", // link itself is fine, only its upstream monitor died
	})
	// Take isp2's link away entirely: strict traffic must not leak via isp1.
	ns("fwp-isp2", "ip", "link", "set", "eth0", "down")
	if got := fetch("fwp-lan", "93.184.216.34", 81, ""); got != "error" {
		t.Errorf("strict policy leaked: %q", got)
	}
	ns("fwp-isp2", "ip", "link", "set", "eth0", "up")
	ns("fwp-isp2", "ip", "addr", "add", "8.8.8.8/32", "dev", "lo")
	waitState(func(s wan.State) bool { return len(s.Gateways) == 2 && s.Gateways[1].Up }, "isp2 back")
	time.Sleep(300 * time.Millisecond)
	checks("isp2 back", map[string]string{"guest web": "fwp-isp2 saw 100.64.0.2", "lan web": "fwp-isp1 saw 45.0.0.2"})
}
