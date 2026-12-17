package render_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
)

// TestKernelQoS: lan 10.10.1.5 -- ens19 [fw] ens18 45.0.0.2 -- net 45.0.0.1.
func TestKernelQoS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, b := range []string{"python3", "tc"} {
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
	for _, n := range []string{"fwqos-lan", "fwqos-fw", "fwqos-net"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwqd", "ens19", "fwqos-lan"}, {"fwqu", "ens18", "fwqos-net"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwqos-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwqos-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fwqos-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	for _, c := range [][]string{
		{"fwqos-fw", "ip", "addr", "add", "10.10.1.1/24", "dev", "ens19"}, {"fwqos-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"},
		{"fwqos-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"fwqos-lan", "ip", "addr", "add", "10.10.1.5/24", "dev", "eth0"}, {"fwqos-lan", "ip", "route", "add", "default", "via", "10.10.1.1"},
		{"fwqos-net", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"}, {"fwqos-net", "ip", "route", "add", "10.10.1.0/24", "via", "45.0.0.2"},
	} {
		ns(c[0], c[1:]...)
	}
	c := &config.Config{
		System:     config.System{Hostname: "k"},
		Management: config.Management{Allow: []string{"10.10.1.0/24"}},
		Interfaces: []config.Interface{
			{Name: "wan", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
			{Name: "lan", Dev: "ens19", Zone: "lan", Addresses: []string{"10.10.1.1/24"}},
		},
		Routes: []config.Route{{To: "0.0.0.0/0", Via: "45.0.0.1"}},
		Rules:  []config.Rule{{ID: "out", Chain: "forward", From: "lan", To: "wan", Action: "accept"}},
		QoS: config.QoS{
			Links:   []config.QoSLink{{Interface: "wan", UploadMbit: 50, DownloadMbit: 80}},
			Classes: []config.QoSClass{{Name: "voip", Priority: "voice", Proto: "udp", Ports: []string{"5060"}}},
			Limits:  []config.QoSLimit{{Name: "tamu", Addresses: []string{"10.10.1.0/24"}, DownloadMbit: 4, PerHost: true}},
		},
	}
	c.ApplyDefaults()
	files, err := render.All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	nft := strings.Replace(files[render.NftFile], render.BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
	os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
	ns("fwqos-fw", "nft", "-f", filepath.Join(dir, "r.nft"))
	os.WriteFile(filepath.Join(dir, "qos.sh"), []byte(files[render.QoSScript]), 0o700)
	ns("fwqos-fw", "sh", filepath.Join(dir, "qos.sh"))
	// Running it again (an apply) starts clean and succeeds.
	ns("fwqos-fw", "sh", filepath.Join(dir, "qos.sh"))

	if q := ns("fwqos-fw", "tc", "qdisc", "show", "dev", "ens18"); !strings.Contains(q, "cake") || !strings.Contains(q, "bandwidth 50Mbit") {
		t.Fatalf("upload shaper:\n%s", q)
	}
	if q := ns("fwqos-fw", "tc", "qdisc", "show", "dev", render.IFB(0)); !strings.Contains(q, "bandwidth 80Mbit") || !strings.Contains(q, "ingress") {
		t.Fatalf("download shaper:\n%s", q)
	}

	start := func(n, code string) {
		cmd := exec.Command("ip", "netns", "exec", n, "python3", "-I", "-c", code)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	start("fwqos-net", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("45.0.0.1", 5060))
while True:
    d, a = s.recvfrom(2000); s.sendto(d, a)`)
	start("fwqos-net", `
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("45.0.0.1", 80)); s.listen(4)
while True:
    c, a = s.accept(); c.sendall(b"x" * 5000000); c.close()`)
	time.Sleep(300 * time.Millisecond)

	// VoIP both ways: replies come back through the download shaper.
	out := ns("fwqos-lan", "python3", "-I", "-c", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
got = 0
for i in range(50):
    s.sendto(b"rtp" * 50, ("45.0.0.1", 5060))
    try: s.recv(2000); got += 1
    except Exception: pass
print(got)`)
	if strings.TrimSpace(out) == "0" {
		t.Fatal("no VoIP replies")
	}
	voice := func(dev string) int {
		var q []struct {
			Kind    string   `json:"kind"`
			Options struct{} `json:"options"`
			Tins    []struct {
				SentPackets int `json:"sent_packets"`
			} `json:"tins"`
		}
		json.Unmarshal([]byte(ns("fwqos-fw", "tc", "-s", "-j", "qdisc", "show", "dev", dev)), &q)
		for _, d := range q {
			if d.Kind == "cake" && len(d.Tins) == 4 {
				return d.Tins[3].SentPackets // diffserv4: bulk, best effort, video, voice
			}
		}
		return -1
	}
	if n := voice("ens18"); n < 40 {
		t.Errorf("upload voice tin: %d packets", n)
	}
	if n := voice(render.IFB(0)); n < 40 {
		t.Errorf("download voice tin (ctinfo): %d packets", n)
	}

	// The per-host limit: 5 MB at 4 Mbit takes about 10 s (the policer lets
	// a quarter second of burst through first).
	begin := time.Now()
	out = ns("fwqos-lan", "python3", "-I", "-c", `
import socket
s = socket.create_connection(("45.0.0.1", 80), timeout=30); n = 0
while True:
    b = s.recv(65536)
    if not b: break
    n += len(b)
print(n)`)
	took := time.Since(begin)
	if strings.TrimSpace(out) != "5000000" {
		t.Fatalf("download: %s", out)
	}
	mbit := 5e6 * 8 / took.Seconds() / 1e6
	t.Logf("5 MB with a 4 Mbit limit: %v, %.1f Mbit/s", took.Round(100*time.Millisecond), mbit)
	if mbit < 2.5 || mbit > 5.5 {
		t.Errorf("limit not applied as expected: %.1f Mbit/s", mbit)
	}
	if !strings.Contains(ns("fwqos-fw", "nft", "list", "ruleset"), `comment "fwos:qos-limit"`) {
		t.Error("limit rule missing")
	}
	_ = fmt.Sprint
}
