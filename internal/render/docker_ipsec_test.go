package render_test

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
)

// TestDockerIPsec brings up a route-based IKEv2 tunnel between two
// containers with the rendered swanctl configuration and pings across it.
// FWOS_DOCKER=1 go test ./internal/render -run DockerIPsec
func TestDockerIPsec(t *testing.T) {
	if os.Getenv("FWOS_DOCKER") == "" {
		t.Skip("set FWOS_DOCKER=1 (needs docker and internet)")
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	tag := fmt.Sprint(time.Now().UnixNano() % 100000)
	netName := "fwos-ipsec-" + tag
	run("docker", "network", "create", "--subnet", "172.31.251.0/24", netName)
	defer exec.Command("docker", "network", "rm", netName).Run()
	type site struct{ wan, lan, remoteWan, remoteLan, name string }
	sites := []site{{"172.31.251.2", "10.1.0", "172.31.251.3", "10.2.0", ""}, {"172.31.251.3", "10.2.0", "172.31.251.2", "10.1.0", ""}}
	for i := range sites {
		sites[i].name = fmt.Sprintf("fwos-ipsec-%d-%s", i, tag)
		run("docker", "run", "-d", "--rm", "--name", sites[i].name, "--network", netName, "--ip", sites[i].wan, "--cap-add", "NET_ADMIN",
			"--sysctl", "net.ipv4.ip_forward=1", "python:3.12-alpine", "sh", "-c", "apk add -q strongswan iproute2 && touch /ready && sleep 3600")
		defer exec.Command("docker", "rm", "-f", sites[i].name).Run()
	}
	for _, s := range sites {
		for i := 0; exec.Command("docker", "exec", s.name, "test", "-f", "/ready").Run() != nil; i++ {
			if i > 120 {
				t.Fatal("container setup timed out")
			}
			time.Sleep(time.Second)
		}
	}
	for i, s := range sites {
		c := &config.Config{Interfaces: []config.Interface{{Name: "wan", Dev: "eth0", Zone: "wan", Addresses: []string{s.wan + "/24"}}},
			IPsec: config.IPsec{Tunnels: []config.IPsecTunnel{{Name: "kantor", Remote: s.remoteWan, Local: s.wan,
				LocalSubnets: []string{s.lan + ".0/24"}, RemoteSubnets: []string{s.remoteLan + ".0/24"}, Passive: i == 1}}}}
		c.ApplyDefaults()
		write := func(path, body string) {
			cmd := exec.Command("docker", "exec", "-i", s.name, "sh", "-c", "cat > "+path)
			cmd.Stdin = strings.NewReader(body)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("write %s: %v %s", path, err, out)
			}
		}
		write("/etc/swanctl/conf.d/fwos.conf", render.Swanctl(c))
		write("/etc/swanctl/conf.d/fwos-secrets.conf", render.SwanctlSecrets(c, map[string]string{"kantor": "kunci-rahasia-ipsec-123"}))
		// What networkd does from the rendered .netdev/.network, plus a LAN.
		for _, cmd := range []string{
			fmt.Sprintf("ip link add %s type xfrm dev lo if_id %d", config.IPsecDevice(0), config.IPsecIfID(0)),
			"ip link set " + config.IPsecDevice(0) + " up",
			"ip route add " + s.remoteLan + ".0/24 dev " + config.IPsecDevice(0),
			"ip link add lan0 type dummy", "ip addr add " + s.lan + ".1/24 dev lan0", "ip link set lan0 up",
		} {
			run("docker", "exec", s.name, "sh", "-c", cmd)
		}
		run("docker", "exec", "-d", s.name, "sh", "-c", "/usr/lib/strongswan/charon --debug-ike 1 --debug-cfg 2 > /tmp/charon.log 2>&1")
	}
	time.Sleep(2 * time.Second)
	// The passive side first, as on a real pair where it waits.
	for _, s := range []site{sites[1], sites[0]} {
		run("docker", "exec", s.name, "swanctl", "--load-all", "--noprompt")
	}
	var sas string
	for i := 0; i < 30; i++ {
		sas, _ = func() (string, error) {
			b, err := exec.Command("docker", "exec", sites[0].name, "swanctl", "--list-sas").CombinedOutput()
			return string(b), err
		}()
		if strings.Contains(sas, "INSTALLED") {
			break
		}
		time.Sleep(time.Second)
	}
	if !strings.Contains(sas, "ESTABLISHED") || !strings.Contains(sas, "INSTALLED") {
		logs, _ := exec.Command("docker", "exec", sites[0].name, "sh", "-c", "grep -v vici /tmp/charon.log | tail -40").CombinedOutput()
		load, _ := exec.Command("docker", "exec", sites[0].name, "swanctl", "--list-conns").CombinedOutput()
		t.Fatalf("tunnel not up:\n%s\n--- conns\n%s\n--- charon\n%s", sas, load, logs)
	}
	out, err := exec.Command("docker", "exec", sites[0].name, "ping", "-c", "3", "-W", "2", "-I", "10.1.0.1", "10.2.0.1").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "3 packets received") {
		t.Fatalf("ping across the tunnel: %v\n%s", err, out)
	}
	if st := run("docker", "exec", sites[1].name, "ip", "-s", "link", "show", config.IPsecDevice(0)); !strings.Contains(st, "RX:") {
		t.Errorf("xfrm interface stats:\n%s", st)
	}
	t.Logf("tunnel up, 3/3 pings through %s", config.IPsecDevice(0))
}
