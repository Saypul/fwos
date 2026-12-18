package ovpn_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/ovpn"
	"fwos/internal/render"
)

// TestDockerOpenVPN: server and client containers with the generated PKI,
// server.conf and client .ovpn; a revoked client is refused.
// FWOS_DOCKER=1 go test ./internal/ovpn -run Docker
func TestDockerOpenVPN(t *testing.T) {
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
	dir := t.TempDir()
	pki := ovpn.PKI{Dir: dir}
	if err := pki.Ensure("bentara"); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.Sync([]string{"budi", "sari"}); err != nil {
		t.Fatal(err)
	}
	c := &config.Config{Interfaces: []config.Interface{{Name: "wan", Dev: "eth0", Zone: "wan", Addresses: []string{"172.31.252.2/24"}}},
		OpenVPN: config.OpenVPN{Enabled: true, ListenZones: []string{"wan"}, Endpoint: "172.31.252.2", Routes: []string{"10.10.0.0/16"}}}
	c.ApplyDefaults()
	conf := strings.ReplaceAll(render.OpenVPNServer(c), "group nogroup", "group nobody") // Alpine's group name
	budi, err := pki.ClientConfig("budi", "172.31.252.2", 1194, "udp")
	if err != nil {
		t.Fatal(err)
	}
	sari, _ := pki.ClientConfig("sari", "172.31.252.2", 1194, "udp")

	tag := fmt.Sprint(time.Now().UnixNano() % 100000)
	netName := "fwos-ovpn-" + tag
	run("docker", "network", "create", "--subnet", "172.31.252.0/24", netName)
	defer exec.Command("docker", "network", "rm", netName).Run()
	names := map[string]string{}
	for role, ip := range map[string]string{"server": "172.31.252.2", "client": "172.31.252.3"} {
		names[role] = "fwos-ovpn-" + role + "-" + tag
		run("docker", "run", "-d", "--rm", "--name", names[role], "--network", netName, "--ip", ip, "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
			"python:3.12-alpine", "sh", "-c", "apk add -q openvpn iproute2 && touch /ready && sleep 3600")
		defer exec.Command("docker", "rm", "-f", names[role]).Run()
	}
	for _, n := range names {
		for i := 0; exec.Command("docker", "exec", n, "test", "-f", "/ready").Run() != nil; i++ {
			if i > 120 {
				t.Fatal("setup timed out")
			}
			time.Sleep(time.Second)
		}
	}
	put := func(name, path string, b []byte) {
		cmd := exec.Command("docker", "exec", "-i", name, "sh", "-c", "mkdir -p $(dirname "+path+") && cat > "+path)
		cmd.Stdin = strings.NewReader(string(b))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", path, err, out)
		}
	}
	for _, f := range []string{"ca.crt", "server.crt", "server.key", "tc.key", "crl.pem"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		put(names["server"], "/etc/fwos/openvpn/"+f, b)
	}
	put(names["server"], "/etc/fwos/openvpn/server.conf", []byte(conf))
	run("docker", "exec", names["server"], "chmod", "644", "/etc/fwos/openvpn/crl.pem")
	run("docker", "exec", "-d", names["server"], "sh", "-c", "openvpn --config /etc/fwos/openvpn/server.conf > /tmp/server.log 2>&1")
	connect := func(cfg []byte) bool {
		put(names["client"], "/tmp/c.ovpn", cfg)
		exec.Command("docker", "exec", names["client"], "pkill", "openvpn").Run()
		time.Sleep(500 * time.Millisecond)
		run("docker", "exec", "-d", names["client"], "sh", "-c", "openvpn --config /tmp/c.ovpn > /tmp/client.log 2>&1")
		for i := 0; i < 20; i++ {
			if exec.Command("docker", "exec", names["client"], "ping", "-c", "1", "-W", "1", "10.98.0.1").Run() == nil {
				return true
			}
			time.Sleep(time.Second)
		}
		return false
	}
	if !connect(budi) {
		log, _ := exec.Command("docker", "exec", names["client"], "tail", "-20", "/tmp/client.log").CombinedOutput()
		slog, _ := exec.Command("docker", "exec", names["server"], "tail", "-20", "/tmp/server.log").CombinedOutput()
		t.Fatalf("client did not connect:\n%s\n--- server\n%s", log, slog)
	}
	if routes := run("docker", "exec", names["client"], "ip", "route"); !strings.Contains(routes, "10.10.0.0/16 via 10.98.0.1") {
		t.Errorf("pushed route missing:\n%s", routes)
	}
	// Revoke budi: the CRL refuses him, sari still connects.
	pki.Sync([]string{"sari"})
	b, _ := os.ReadFile(filepath.Join(dir, "crl.pem"))
	put(names["server"], "/etc/fwos/openvpn/crl.pem", b)
	run("docker", "exec", names["server"], "chmod", "644", "/etc/fwos/openvpn/crl.pem")
	if connect(budi) {
		t.Error("revoked client connected")
	}
	if !connect(sari) {
		t.Error("valid client refused after a revocation")
	}
}
