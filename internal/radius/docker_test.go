package radius

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestDockerFreeRADIUS signs in against a real FreeRADIUS.
// FWOS_DOCKER=1 go test ./internal/radius -run Docker
func TestDockerFreeRADIUS(t *testing.T) {
	if os.Getenv("FWOS_DOCKER") == "" {
		t.Skip("set FWOS_DOCKER=1 (needs docker and internet)")
	}
	name := fmt.Sprintf("fwos-radius-%d", time.Now().UnixNano()%100000)
	setup := `apk add -q freeradius >/dev/null && D=/etc/raddb &&
printf 'client any {\n ipaddr = 0.0.0.0/0\n secret = rahasia-radius\n require_message_authenticator = yes\n}\n' > $D/clients.conf &&
cat > $D/mods-config/files/authorize <<'USERS'
budi Cleartext-Password := "pass-budi-1"
	Filter-Id = "admin"
sari Cleartext-Password := "pass-sari-1"
	Class = "fwos:viewer"
tamu Cleartext-Password := "pass-tamu-1"
USERS
radiusd -v | head -1 > /version; radiusd -f -l stdout > /tmp/radius.log 2>&1 & sleep 2; touch /ready; sleep 3600`
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "python:3.12-alpine", "sh", "-c", setup).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	defer exec.Command("docker", "rm", "-f", name).Run()
	for i := 0; exec.Command("docker", "exec", name, "test", "-f", "/ready").Run() != nil; i++ {
		if i > 120 {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Fatalf("setup timed out\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	ver, _ := exec.Command("docker", "exec", name, "cat", "/version").Output()
	t.Logf("%s", strings.TrimSpace(string(ver)))
	ipb, _ := exec.Command("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
	ip := strings.TrimSpace(string(ipb))
	cfg := Config{Servers: []string{"192.0.2.1", ip}, Secret: "rahasia-radius", NASID: "fw-uji", Timeout: 500 * time.Millisecond, Retries: 1}
	ctx := context.Background()
	rep, err := Authenticate(ctx, cfg, Request{User: "budi", Password: "pass-budi-1", CallingStation: "10.10.1.5"})
	if err != nil || len(rep.FilterIDs) != 1 || rep.FilterIDs[0] != "admin" || rep.Server != ip {
		logs, _ := exec.Command("docker", "exec", name, "tail", "-30", "/tmp/radius.log").CombinedOutput()
		t.Fatalf("budi (after a dead server): %+v %v\n%s", rep, err, logs)
	}
	cfg.Servers, cfg.Timeout = []string{ip}, 3*time.Second // FreeRADIUS delays rejects by 1 s
	if rep, err := Authenticate(ctx, cfg, Request{User: "sari", Password: "pass-sari-1"}); err != nil || len(rep.Classes) != 1 || rep.Classes[0] != "fwos:viewer" {
		t.Errorf("sari: %+v %v", rep, err)
	}
	// Long password: more than one 16-byte block.
	if _, err := Authenticate(ctx, cfg, Request{User: "budi", Password: "pass-budi-1-tapi-salah-dan-panjang"}); !errors.Is(err, ErrRejected) {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := Authenticate(ctx, cfg, Request{User: "budi", Password: ""}); !errors.Is(err, ErrRejected) {
		t.Errorf("empty password: %v", err)
	}
	if _, err := Authenticate(ctx, cfg, Request{User: "tamu", Password: "pass-tamu-1"}); err != nil {
		t.Errorf("tamu: %v", err)
	}
	bad := cfg
	bad.Secret = "secret-salah"
	if _, err := Authenticate(ctx, bad, Request{User: "budi", Password: "pass-budi-1"}); err == nil {
		t.Error("wrong shared secret accepted")
	}
	logs, _ := exec.Command("docker", "exec", name, "cat", "/tmp/radius.log").CombinedOutput()
	if strings.Contains(string(logs), "Message-Authenticator") && strings.Contains(string(logs), "missing") {
		t.Errorf("server complained about Message-Authenticator:\n%s", logs)
	}
}
