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

// TestDockerAppsDnsmasq: Debian 13's dnsmasq (running as its own user)
// fills the application sets from the rendered nftset= lines, and refills
// them after they were emptied and its cache cleared (what apply does).
// FWOS_DOCKER=1 go test ./internal/render -run DockerAppsDnsmasq
func TestDockerAppsDnsmasq(t *testing.T) {
	if os.Getenv("FWOS_DOCKER") == "" {
		t.Skip("set FWOS_DOCKER=1 (needs docker and internet)")
	}
	c := &config.Config{
		System:     config.System{Hostname: "k"},
		Management: config.Management{Allow: []string{"10.0.0.0/8"}},
		Interfaces: []config.Interface{{Name: "lan", Dev: "lo", Zone: "lan", Addresses: []string{"10.10.1.1/24"}}},
		DNS:        config.DNS{Zones: []string{"lan"}, Upstream: []string{"127.0.0.2"}},
		Apps:       config.Apps{Rules: []config.AppRule{{Name: "x", Zones: []string{"lan"}, Apps: []string{"tiktok"}}}},
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	sets, _ := appsNft(c)
	conf := Dnsmasq(c)
	if !strings.Contains(conf, "nftset=/tiktok.com/") || !strings.Contains(conf, "max-cache-ttl=3600") {
		t.Fatalf("dnsmasq.conf:\n%s", conf)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sets.nft"), []byte("table inet fwos {\n"+sets+"}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "dnsmasq.conf"), []byte(conf), 0o644)
	name := fmt.Sprintf("fwos-apps-%d", time.Now().UnixNano()%100000)
	out, err := exec.Command("docker", "run", "-d", "--rm", "--cap-add", "NET_ADMIN", "--name", name, "-v", dir+":/fw:ro", "debian:trixie", "sh", "-c",
		`apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq --no-install-recommends dnsmasq-base nftables python3 >/dev/null 2>&1 &&
nft -f /fw/sets.nft &&
dnsmasq --listen-address=127.0.0.2 --bind-interfaces --no-resolv --no-hosts --address=/tiktokv.com/203.0.113.7 --address=/example.org/192.0.2.1 &&
dnsmasq --conf-file=/fw/dnsmasq.conf --pid-file=/run/main.pid && touch /ready; sleep 3600`).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	defer exec.Command("docker", "rm", "-f", name).Run()
	for i := 0; exec.Command("docker", "exec", name, "test", "-f", "/ready").Run() != nil; i++ {
		if i > 240 {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Fatalf("setup timed out\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	sh := func(cmd string) string {
		out, _ := exec.Command("docker", "exec", name, "sh", "-c", cmd).CombinedOutput()
		return string(out)
	}
	lookup := func(host string) string {
		return sh(fmt.Sprintf(`python3 -c '
import socket, struct, random
q = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in "%s".split(".")) + b"\0" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, ("127.0.0.1", 53)); r = s.recv(512); print(".".join(map(str, r[-4:])))'`, host))
	}
	if got := strings.TrimSpace(lookup("api.tiktokv.com")); got != "203.0.113.7" {
		t.Fatalf("lookup: %q\n%s", got, sh("ps aux; cat /fw/dnsmasq.conf"))
	}
	lookup("example.org")
	set := sh("nft list set inet fwos app_tiktok_v4")
	if !strings.Contains(set, "203.0.113.7") || strings.Contains(set, "192.0.2.1") {
		t.Fatalf("set after lookup:\n%s", set)
	}
	if user := strings.TrimSpace(sh("stat -c %U /proc/$(cat /run/main.pid)")); user == "root" {
		t.Errorf("dnsmasq kept root (%s); the test must show nftset works after dropping it", user)
	}
	// A ruleset reload empties the set; the next lookup refills it, also
	// after apply clears the cache.
	sh("kill -HUP $(cat /run/main.pid)")
	time.Sleep(300 * time.Millisecond)
	lookup("api.tiktokv.com")
	if !strings.Contains(sh("nft list set inet fwos app_tiktok_v4"), "203.0.113.7") {
		t.Error("set not refilled after clearing the cache")
	}
}
