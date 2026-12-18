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

// TestDockerSNMP runs the rendered snmpd.conf in a real net-snmp agent:
// v2c and v3 reads, a wrong community, and traps to snmptrapd.
// FWOS_DOCKER=1 go test ./internal/render -run DockerSNMP
func TestDockerSNMP(t *testing.T) {
	if os.Getenv("FWOS_DOCKER") == "" {
		t.Skip("set FWOS_DOCKER=1 (needs docker and internet)")
	}
	c := loadExample(t)
	c.System.Hostname = "fw-uji"
	c.SNMP = config.SNMP{Zones: []string{c.Interfaces[0].Zone}, Allow: []string{"127.0.0.0/8", "::1/128"}, Location: "Rak 2, Jakarta",
		Contact: "noc@kantor.local", V3User: "zabbix", TrapHost: "127.0.0.1:1162"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	conf := SNMPd(c, SNMPSecret{Community: "rahasia-ro", AuthPass: "auth-pass-123", PrivPass: "priv-pass-456", Internal: "internal-pass-789"})
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "snmpd.conf"), []byte(conf), 0o644)
	name := fmt.Sprintf("fwos-snmp-%d", time.Now().UnixNano()%100000)
	out, err := exec.Command("docker", "run", "-d", "--rm", "--cap-add", "NET_ADMIN", "--name", name, "-v", dir+":/fw:ro", "python:3.12-alpine", "sh", "-c",
		`apk add -q net-snmp net-snmp-tools >/dev/null && mkdir -p /var/lib/fwsnmp &&
echo 'disableAuthorization yes' > /tmp/trapd.conf &&
ip link add uji0 type dummy && ip link set uji0 up && snmptrapd -C -c /tmp/trapd.conf -Lf /tmp/traps.log -f udp:127.0.0.1:1162 & sleep 1;
SNMP_PERSISTENT_DIR=/var/lib/fwsnmp MIBS= snmpd -f -Lf /tmp/snmpd.log -C -c /fw/snmpd.conf & touch /ready; sleep 3600`).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	defer exec.Command("docker", "rm", "-f", name).Run()
	for i := 0; exec.Command("docker", "exec", name, "test", "-f", "/ready").Run() != nil; i++ {
		if i > 120 {
			t.Fatal("container setup timed out")
		}
		time.Sleep(time.Second)
	}
	time.Sleep(2 * time.Second)
	sh := func(cmd string) string {
		out, _ := exec.Command("docker", "exec", name, "sh", "-c", cmd).CombinedOutput()
		return strings.ReplaceAll(strings.TrimSpace(string(out)), `"`, "")
	}
	if got := sh("snmpget -v2c -c rahasia-ro -Ovq 127.0.0.1 1.3.6.1.2.1.1.5.0 1.3.6.1.2.1.1.6.0 1.3.6.1.2.1.1.4.0"); got != "fw-uji\nRak 2, Jakarta\nnoc@kantor.local" {
		t.Errorf("v2c system group: %q\n%s", got, sh("cat /tmp/snmpd.log"))
	}
	if got := sh("snmpwalk -v2c -c rahasia-ro -Ovq udp6:[::1] 1.3.6.1.2.1.2.2.1.2 | head -1"); !strings.Contains(got, "lo") {
		t.Errorf("v2c over IPv6, interfaces: %q", got)
	}
	if got := sh("snmpget -v2c -c salah -t 1 -r 0 127.0.0.1 1.3.6.1.2.1.1.5.0"); !strings.Contains(got, "Timeout") {
		t.Errorf("wrong community answered: %q", got)
	}
	if got := sh("snmpget -v3 -l authPriv -u zabbix -a SHA -A auth-pass-123 -x AES -X priv-pass-456 -Ovq 127.0.0.1 1.3.6.1.2.1.1.5.0"); got != "fw-uji" {
		t.Errorf("v3: %q", got)
	}
	if got := sh("snmpget -v3 -l authPriv -u zabbix -a SHA -A salah-pass-1 -x AES -X priv-pass-456 -t 1 -r 0 127.0.0.1 1.3.6.1.2.1.1.5.0"); !strings.Contains(got, "Authentication failure") && !strings.Contains(got, "Timeout") {
		t.Errorf("v3 wrong password: %q", got)
	}
	if got := sh("snmpset -v2c -c rahasia-ro -t 1 -r 0 127.0.0.1 1.3.6.1.2.1.1.6.0 s x"); !strings.Contains(got, "notWritable") && !strings.Contains(got, "noAccess") && !strings.Contains(got, "Timeout") && !strings.Contains(got, "Error") {
		t.Errorf("community is writable: %q", got)
	}
	// Traps: coldStart on start, authenticationFailure for the bad community.
	var traps string
	for i := 0; i < 20; i++ {
		traps = sh("cat /tmp/traps.log")
		if strings.Contains(traps, "coldStart") && strings.Contains(traps, "authenticationFailure") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	sh("ip link set uji0 down")
	for i := 0; i < 30 && !strings.Contains(sh("cat /tmp/traps.log"), "linkDown"); i++ {
		time.Sleep(time.Second)
	}
	sh("ip link set uji0 up")
	for i := 0; i < 30 && !strings.Contains(sh("cat /tmp/traps.log"), "linkUp"); i++ {
		time.Sleep(time.Second)
	}
	if traps := sh("cat /tmp/traps.log"); !strings.Contains(traps, "linkDown") || !strings.Contains(traps, "linkUp") {
		t.Errorf("link traps:\n%s", traps)
	}
	if log := sh("cat /tmp/snmpd.log"); strings.Contains(log, "Error") || strings.Contains(log, "failed to") {
		t.Errorf("snmpd complained about the config:\n%s", log)
	}
	if !strings.Contains(traps, "coldStart") || !strings.Contains(traps, "authenticationFailure") {
		t.Errorf("traps:\n%s\nsnmpd:\n%s", traps, sh("cat /tmp/snmpd.log"))
	}
}
