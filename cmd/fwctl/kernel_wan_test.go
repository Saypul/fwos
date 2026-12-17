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

// TestKernelNATAndFailover runs NAT and the multi-WAN monitor in network
// namespaces:
//
//	lan 10.10.1.5 -- ens19 [fw] ens18 45.0.0.2 -- isp1 45.0.0.1 (1.1.1.1, web 93.184.216.34)
//	                       [fw] ens20 100.64.0.2 -- isp2 100.64.0.1 (8.8.8.8, web 93.184.216.34)
func TestKernelNATAndFailover(t *testing.T) {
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
	names := []string{"fwn-lan", "fwn-fw", "fwn-isp1", "fwn-isp2"}
	for _, n := range names {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwnd", "ens19", "fwn-lan"}, {"fwn1", "ens18", "fwn-isp1"}, {"fwn2", "ens20", "fwn-isp2"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwn-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwn-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fwn-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	for _, c := range [][]string{
		{"fwn-fw", "ip", "addr", "add", "10.10.1.1/24", "dev", "ens19"},
		{"fwn-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"},
		{"fwn-fw", "ip", "addr", "add", "100.64.0.2/24", "dev", "ens20"},
		{"fwn-lan", "ip", "addr", "add", "10.10.1.5/24", "dev", "eth0"},
		{"fwn-lan", "ip", "route", "add", "default", "via", "10.10.1.1"},
		{"fwn-isp1", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"},
		{"fwn-isp1", "ip", "addr", "add", "1.1.1.1/32", "dev", "lo"},
		{"fwn-isp1", "ip", "addr", "add", "93.184.216.34/32", "dev", "lo"},
		{"fwn-isp2", "ip", "addr", "add", "100.64.0.1/24", "dev", "eth0"},
		{"fwn-isp2", "ip", "addr", "add", "8.8.8.8/32", "dev", "lo"},
		{"fwn-isp2", "ip", "addr", "add", "93.184.216.34/32", "dev", "lo"},
		// What networkd would install for the monitors.
		{"fwn-fw", "ip", "route", "add", "1.1.1.1/32", "via", "45.0.0.1", "dev", "ens18"},
		{"fwn-fw", "ip", "route", "add", "8.8.8.8/32", "via", "100.64.0.1", "dev", "ens20"},
		{"fwn-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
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
		},
		Rules: []config.Rule{{ID: "out", Chain: "forward", From: "lan", To: "wan", Action: "accept"}},
		NAT: config.NAT{
			Source:   []config.SourceNAT{{ID: "masq", Out: "wan", Src: []string{"10.10.0.0/16"}}},
			Forwards: []config.PortForward{{ID: "web", In: "wan", Proto: "tcp", Port: "8080", To: "10.10.1.5", ToPort: "80"}},
		},
		WAN: config.WAN{Mode: "failover", Interval: 1, DownAfter: 2, Gateways: []config.Gateway{
			{Name: "isp1", Interface: "isp1", Via: "45.0.0.1", Monitor: "1.1.1.1", Priority: 1, Weight: 1},
			{Name: "isp2", Interface: "isp2", Via: "100.64.0.1", Monitor: "8.8.8.8", Priority: 2, Weight: 1},
		}},
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := c.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	if c, err := config.Load(cfgPath); err != nil {
		t.Fatal(err)
	} else if _, err := render.All(c, nil); err != nil {
		t.Fatal(err)
	} else {
		nft, _ := render.Nftables(c)
		nft = strings.Replace(nft, render.BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
		os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
		ns("fwn-fw", "nft", "-f", filepath.Join(dir, "r.nft"))
	}

	// Servers that answer with the address they saw the client as.
	serve := func(n, addr string, port int) {
		cmd := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", fmt.Sprintf(`
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("%s", %d)); s.listen(64)
while True:
    c, a = s.accept(); c.sendall(("%s saw " + a[0]).encode()); c.close()
`, addr, port, n))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	serve("fwn-isp1", "93.184.216.34", 80)
	serve("fwn-isp2", "93.184.216.34", 80)
	serve("fwn-lan", "10.10.1.5", 80)
	time.Sleep(300 * time.Millisecond)
	fetch := func(n, addr string, port int, src string) string {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", fmt.Sprintf(`
import socket
s = socket.create_connection(("%s", %d), timeout=3%s); print(s.recv(100).decode())`, addr, port, src)).CombinedOutput()
		if err != nil {
			return "error: " + string(out)
		}
		return strings.TrimSpace(string(out))
	}

	bin := filepath.Join(dir, "fwctl")
	run("go", "build", "-o", bin, ".")
	state := filepath.Join(dir, "wan.json")
	mon := exec.Command("ip", "netns", "exec", "fwn-fw", bin, "wan-monitor", "-c", cfgPath)
	mon.Env = append(os.Environ(), "FWOS_WAN_STATE="+state)
	if err := mon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mon.Process.Kill(); mon.Wait() })
	waitRoute := func(want string) {
		t.Helper()
		var got string
		for range 40 {
			got = ns("fwn-fw", "ip", "route", "show", "default")
			if strings.Contains(got, want) {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		st, _ := wan.LoadState(state)
		t.Fatalf("default route never went %s: %s\nstate %+v", want, got, st)
	}

	waitRoute("via 45.0.0.1 dev ens18")
	if got := fetch("fwn-lan", "93.184.216.34", 80, ""); got != "fwn-isp1 saw 45.0.0.2" {
		t.Errorf("masquerade via isp1: %q", got)
	}
	// Port forward: isp1's side reaches the LAN server, which sees the real client.
	if got := fetch("fwn-isp1", "45.0.0.2", 8080, `, source_address=("45.0.0.1", 0)`); got != "fwn-lan saw 45.0.0.1" {
		t.Errorf("port forward: %q", got)
	}
	// Only the forwarded port is open.
	if got := fetch("fwn-isp1", "10.10.1.5", 80, `, source_address=("45.0.0.1", 0)`); !strings.HasPrefix(got, "error") {
		t.Errorf("unforwarded access to the LAN server: %q", got)
	}

	// isp1 loses its upstream: the monitor address stops answering.
	ns("fwn-isp1", "ip", "addr", "del", "1.1.1.1/32", "dev", "lo")
	start := time.Now()
	waitRoute("via 100.64.0.1 dev ens20")
	t.Logf("failover after %v", time.Since(start).Round(100*time.Millisecond))
	if got := fetch("fwn-lan", "93.184.216.34", 80, ""); got != "fwn-isp2 saw 100.64.0.2" {
		t.Errorf("masquerade via isp2: %q", got)
	}
	st, err := wan.LoadState(state)
	if err != nil || st.Route != "isp2" || st.Gateways[0].Up || !st.Gateways[1].Active {
		t.Errorf("state: %+v %v", st, err)
	}

	ns("fwn-isp1", "ip", "addr", "add", "1.1.1.1/32", "dev", "lo")
	waitRoute("via 45.0.0.1 dev ens18")
	if out, _ := exec.Command(bin, "wan").CombinedOutput(); len(out) == 0 {
		t.Error("fwctl wan printed nothing")
	}
}
