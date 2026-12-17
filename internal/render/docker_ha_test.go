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

// TestDockerHAFailover runs the rendered keepalived and conntrackd configs
// in two throwaway Alpine containers and checks that the virtual address
// moves on failure and comes back. Needs Docker and internet:
// FWOS_DOCKER=1 go test ./internal/render -run DockerHA
func TestDockerHAFailover(t *testing.T) {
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
	netName := "fwos-ha-" + tag
	run("docker", "network", "create", "--subnet", "172.31.250.0/24", netName)
	defer exec.Command("docker", "network", "rm", netName).Run()
	nodes := map[string]string{"primary": "172.31.250.2", "secondary": "172.31.250.3"}
	names := map[string]string{}
	for role, ip := range nodes {
		name := "fwos-ha-" + role + "-" + tag
		names[role] = name
		run("docker", "run", "-d", "--rm", "--name", name, "--network", netName, "--ip", ip, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
			"python:3.12-alpine", "sh", "-c", "apk add -q keepalived conntrack-tools iproute2 && touch /ready && sleep 3600")
		defer exec.Command("docker", "rm", "-f", name).Run()
	}
	for _, name := range names {
		for i := 0; ; i++ {
			if exec.Command("docker", "exec", name, "test", "-f", "/ready").Run() == nil {
				break
			}
			if i > 120 {
				t.Fatal("container setup timed out")
			}
			time.Sleep(time.Second)
		}
	}
	for role, ip := range nodes {
		peer := nodes["secondary"]
		if role == "secondary" {
			peer = nodes["primary"]
		}
		c := &config.Config{System: config.System{Hostname: "fw-" + role},
			Interfaces: []config.Interface{{Name: "lan", Dev: "eth0", Zone: "lan", Addresses: []string{ip + "/24"}}},
			HA: config.HA{Enabled: true, Role: role, Peer: peer, SyncInterface: "lan", VRID: 61, StateSync: true,
				Virtual: []config.HAVirtual{{Interface: "lan", Address: "172.31.250.10/24"}}}}
		ka, ctd := render.Keepalived(c), render.Conntrackd(c)
		name := names[role]
		write := func(path, body string, mode string) {
			cmd := exec.Command("docker", "exec", "-i", name, "sh", "-c", "mkdir -p $(dirname "+path+") && cat > "+path+" && chmod "+mode+" "+path)
			cmd.Stdin = strings.NewReader(body)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("write %s: %v %s", path, err, out)
			}
		}
		write("/etc/fwos/keepalived.conf", ka, "644")
		write("/etc/fwos/conntrackd.conf", ctd, "644")
		// Stand-in for fwctl ha-notify: record the state.
		write("/usr/local/bin/fwctl", "#!/bin/sh\necho \"$4\" > /tmp/ha-state\n", "755")
		run("docker", "exec", name, "conntrackd", "-C", "/etc/fwos/conntrackd.conf", "-d")
		run("docker", "exec", "-d", name, "keepalived", "--dont-fork", "--log-console", "--use-file=/etc/fwos/keepalived.conf")
	}
	hasVIP := func(role string) bool {
		out, _ := exec.Command("docker", "exec", names[role], "ip", "-4", "addr", "show", "eth0").CombinedOutput()
		return strings.Contains(string(out), "172.31.250.10/24")
	}
	waitVIP := func(role string, d time.Duration) {
		t.Helper()
		start := time.Now()
		for time.Since(start) < d {
			if hasVIP(role) {
				t.Logf("virtual address on %s after %v", role, time.Since(start).Round(100*time.Millisecond))
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("virtual address never reached %s", role)
	}
	waitVIP("primary", 15*time.Second)
	if hasVIP("secondary") {
		t.Fatal("both nodes hold the virtual address")
	}
	if st := strings.TrimSpace(run("docker", "exec", names["primary"], "cat", "/tmp/ha-state")); st != "MASTER" {
		t.Errorf("notify on primary: %q", st)
	}
	if out := run("docker", "exec", names["primary"], "conntrackd", "-C", "/etc/fwos/conntrackd.conf", "-s"); !strings.Contains(out, "cache") {
		t.Errorf("conntrackd not answering:\n%s", out)
	}
	// Primary fails: the secondary takes over.
	run("docker", "exec", names["primary"], "pkill", "keepalived")
	waitVIP("secondary", 10*time.Second)
	if st := strings.TrimSpace(run("docker", "exec", names["secondary"], "cat", "/tmp/ha-state")); st != "MASTER" {
		t.Errorf("notify on secondary: %q", st)
	}
	// Primary returns and, preempting, takes the address back (once the
	// old instance has fully exited and removed its pid files).
	for i := 0; i < 50 && exec.Command("docker", "exec", names["primary"], "pgrep", "keepalived").Run() == nil; i++ {
		time.Sleep(200 * time.Millisecond)
	}
	run("docker", "exec", "-d", names["primary"], "keepalived", "--dont-fork", "--log-console", "--use-file=/etc/fwos/keepalived.conf")
	waitVIP("primary", 15*time.Second)
	time.Sleep(2 * time.Second)
	if hasVIP("secondary") {
		t.Error("secondary kept the virtual address after the primary returned")
	}
}
