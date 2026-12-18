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

// TestDockerFRR runs the rendered frr.conf in a real FRR next to a peer
// router: OSPF adjacency and routes both ways, eBGP session, the peer
// receives only the announced network (no transit), the TCP-MD5
// password is used.
// FWOS_DOCKER=1 go test ./internal/render -run DockerFRR
func TestDockerFRR(t *testing.T) {
	if os.Getenv("FWOS_DOCKER") == "" {
		t.Skip("set FWOS_DOCKER=1 (needs docker and internet)")
	}
	id := time.Now().UnixNano() % 100000
	netName := fmt.Sprintf("fwos-frr-%d", id)
	if out, err := exec.Command("docker", "network", "create", "--subnet", "172.31.250.0/24", netName).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	// Registered first, so it runs after the containers are gone.
	t.Cleanup(func() { exec.Command("docker", "network", "rm", netName).Run() })

	c := &config.Config{
		System:     config.System{Hostname: "fw-uji"},
		Management: config.Management{Allow: []string{"10.0.0.0/8"}},
		Interfaces: []config.Interface{
			{Name: "core", Dev: "eth0", Zone: "core", Addresses: []string{"172.31.250.10/24"}},
			{Name: "lan", Dev: "lan0", Zone: "lan", Addresses: []string{"10.10.1.1/24"}},
		},
		Routing: config.Routing{
			OSPF: config.OSPF{Enabled: true, Interfaces: []config.OSPFInterface{{Interface: "core"}, {Interface: "lan", Passive: true}}},
			BGP: config.BGP{ASN: 65001, Networks: []string{"10.10.1.0/24"}, Neighbors: []config.BGPNeighbor{
				{Address: "172.31.250.20", RemoteAS: 65002, Description: "ISP uji"}}},
		},
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	conf, err := FRR(c, map[string]string{"172.31.250.20": "md5-rahasia"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "frr.conf"), []byte(conf), 0o644)
	os.WriteFile(filepath.Join(dir, "daemons"), []byte(FRRDaemonsFile(c)), 0o644)
	peer := `frr defaults traditional
hostname peer
ip prefix-list ALL seq 5 permit any
route-map ALL permit 10
exit
interface eth0
 ip ospf area 0.0.0.0
exit
interface lo
 ip ospf area 0.0.0.0
exit
router ospf
 ospf router-id 172.31.250.20
exit
router bgp 65002
 bgp router-id 172.31.250.20
 no bgp ebgp-requires-policy
 neighbor 172.31.250.10 remote-as 65001
 neighbor 172.31.250.10 password md5-rahasia
 address-family ipv4 unicast
  network 192.168.99.0/24
  network 198.51.100.0/24
  neighbor 172.31.250.10 route-map ALL in
  neighbor 172.31.250.10 route-map ALL out
 exit-address-family
exit
`
	os.WriteFile(filepath.Join(dir, "peer.conf"), []byte(peer), 0o644)
	start := func(name, ip, setup string) {
		args := []string{"run", "-d", "--rm", "--name", name, "--network", netName, "--ip", ip, "--cap-add", "NET_ADMIN", "--cap-add", "SYS_ADMIN",
			"--sysctl", "net.ipv4.ip_forward=1", "-v", dir + ":/fw:ro", "python:3.12-alpine", "sh", "-c",
			"apk add -q frr >/dev/null && " + setup + " && /usr/lib/frr/frrinit.sh start >/tmp/frr.log 2>&1; touch /ready; sleep 3600"}
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
	}
	fw, pr := fmt.Sprintf("fwos-frr-fw-%d", id), fmt.Sprintf("fwos-frr-peer-%d", id)
	start(fw, "172.31.250.10", "ip link add lan0 type dummy && ip addr add 10.10.1.1/24 dev lan0 && ip link set lan0 up && cp /fw/frr.conf /fw/daemons /etc/frr/")
	start(pr, "172.31.250.20", "ip addr add 192.168.99.1/24 dev lo && ip addr add 198.51.100.1/24 dev lo && cp /fw/peer.conf /etc/frr/frr.conf && sed -i 's/^bgpd=no/bgpd=yes/; s/^ospfd=no/ospfd=yes/' /etc/frr/daemons")
	for _, n := range []string{fw, pr} {
		for i := 0; exec.Command("docker", "exec", n, "test", "-f", "/ready").Run() != nil; i++ {
			if i > 180 {
				t.Fatal("container setup timed out")
			}
			time.Sleep(time.Second)
		}
	}
	sh := func(n, cmd string) string {
		out, _ := exec.Command("docker", "exec", n, "sh", "-c", cmd).CombinedOutput()
		return string(out)
	}
	var routes string
	for i := 0; i < 120; i++ {
		routes = sh(fw, "ip route")
		if strings.Contains(routes, "192.168.99.0/24") && strings.Contains(routes, "198.51.100.0/24") && strings.Contains(sh(pr, "ip route"), "10.10.1.0/24") &&
			strings.Contains(sh(fw, "vtysh -c 'show ip ospf neighbor'"), "Full") {
			break
		}
		time.Sleep(time.Second)
	}
	diag := func() string {
		return sh(fw, "cat /tmp/frr.log; vtysh -c 'show ip ospf neighbor' -c 'show bgp summary' -c 'show ip route'") + "\n--- peer\n" +
			sh(pr, "vtysh -c 'show bgp summary' -c 'show ip bgp' -c 'show ip route'")
	}
	if !strings.Contains(routes, "192.168.99.0/24") {
		t.Fatalf("fw learned nothing:\n%s\n%s", routes, diag())
	}
	if !strings.Contains(sh(fw, "vtysh -c 'show ip ospf neighbor'"), "Full") {
		t.Errorf("no OSPF adjacency:\n%s", diag())
	}
	for i := 0; i < 20 && !strings.Contains(sh(pr, "vtysh -c 'show ip ospf route'"), "10.10.1.0/24"); i++ {
		time.Sleep(time.Second) // SPF runs shortly after the adjacency is full
	}
	if !strings.Contains(sh(pr, "vtysh -c 'show ip ospf route'"), "10.10.1.0/24") {
		t.Errorf("peer has no OSPF route to the passive lan:\n%s", diag())
	}
	bgpSum := sh(fw, "vtysh -c 'show bgp ipv4 unicast summary'")
	if !strings.Contains(bgpSum, "172.31.250.20") || strings.Contains(bgpSum, "Active") || strings.Contains(bgpSum, "Connect") {
		t.Errorf("BGP session:\n%s", bgpSum)
	}
	// The peer gets 10.10.1.0/24 over BGP (announced) and OSPF (passive
	// lan), but via BGP nothing else: not the core subnet, not its own
	// prefixes reflected back.
	peerBGP := sh(pr, "vtysh -c 'show ip bgp neighbors 172.31.250.10 routes'")
	if !strings.Contains(peerBGP, "10.10.1.0/24") || strings.Contains(peerBGP, "172.31.250.0") || strings.Contains(peerBGP, "198.51.100.0") {
		t.Errorf("BGP export:\n%s", peerBGP)
	}
	// The OSPF router on lan0 is passive: no hellos there.
	if strings.Contains(sh(fw, "vtysh -c 'show ip ospf interface lan0'"), "Hello due in") {
		t.Error("passive interface sends hellos")
	}
	if !strings.Contains(sh(fw, "vtysh -c 'show bgp neighbors 172.31.250.20'"), "Peer Authentication Enabled") {
		t.Logf("md5 note:\n%s", sh(fw, "vtysh -c 'show bgp neighbors 172.31.250.20' | head -30"))
	}
}
