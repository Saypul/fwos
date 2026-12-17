package render

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"fwos/internal/config"
)

func servicesExample(t *testing.T) *config.Config {
	c := loadExample(t)
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "lan", Dev: "ens20", Zone: "lan", Addresses: []string{"10.30.0.1/24"}})
	c.DHCP = config.DHCP{
		Servers: []config.DHCPServer{{Interface: "lan", Start: "10.30.0.100", End: "10.30.0.199", LeaseHours: 8, Domain: "kantor.lan",
			Static: []config.DHCPStatic{{MAC: "AA:BB:CC:DD:EE:01", IP: "10.30.0.10", Name: "printer"}}}},
		Relays: []config.DHCPRelay{{Interface: "downstream", Server: "10.20.0.5"}},
	}
	c.DNS = config.DNS{Zones: []string{"lan"}, CacheSize: 5000, Force: true, QueryLog: true,
		Records: []config.DNSRecord{{Name: "nas.kantor.lan", IP: "10.30.0.20"}},
		Filter:  config.DNSFilter{Enabled: true, BlockPage: true, UpdateHours: 24, Block: []string{"judi.example"}}}
	c.NTP = config.NTP{Zones: []string{"lan"}, Servers: []string{"id.pool.ntp.org"}}
	return c
}

func TestServicesRender(t *testing.T) {
	c := servicesExample(t)
	files, err := All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := files[DNSConf]
	for _, want := range []string{"bind-dynamic", "interface=ens20", "interface=ens19", "no-resolv", "server=10.255.0.1", "cache-size=5000",
		"host-record=nas.kantor.lan,10.30.0.20", "log-queries", "conf-file=" + DNSFilterFile, "dhcp-leasefile=" + DHCPLeases,
		"dhcp-range=set:fwlan,10.30.0.100,10.30.0.199,255.255.255.0,8h", "dhcp-option=tag:fwlan,option:router,10.30.0.1",
		"dhcp-option=tag:fwlan,option:dns-server,10.30.0.1", "dhcp-option=tag:fwlan,option:domain-name,kantor.lan",
		"dhcp-option=tag:fwlan,option:ntp-server,10.30.0.1", "dhcp-host=aa:bb:cc:dd:ee:01,10.30.0.10,printer",
		"dhcp-relay=10.255.1.1,10.20.0.5"} {
		if !strings.Contains(d, want+"\n") {
			t.Errorf("dnsmasq.conf missing %q:\n%s", want, d)
		}
	}
	if ntp := files[NTPConf]; !strings.Contains(ntp, "server id.pool.ntp.org iburst") || !strings.Contains(ntp, "allow all") {
		t.Errorf("chrony:\n%s", ntp)
	}
	nft := files[NftFile]
	for _, want := range []string{
		`iifname "ens20" udp dport 67 counter accept comment "fwos:dhcp"`,
		`ip saddr 10.20.0.5 udp dport 67 counter accept comment "fwos:dhcp"`,
		`iifname { "ens20" } meta l4proto { tcp, udp } th dport 53 counter accept comment "fwos:dns"`,
		`iifname { "ens20" } meta l4proto { tcp, udp } th dport 53 counter redirect to :53 comment "fwos:dns-force"`,
		`iifname { "ens20" } tcp dport 853 counter reject with tcp reset comment "fwos:dns-force"`,
		`iifname { "ens20" } ip daddr 10.30.0.1 tcp dport 80 counter redirect to :8081 comment "fwos:blockpage"`,
		`tcp dport 8081 ct status dnat counter accept comment "fwos:blockpage"`,
		`iifname { "ens20" } udp dport 123 counter accept comment "fwos:ntp"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		nft = strings.Replace(nft, BlocklistDir+"/*.nft", t.TempDir()+"/*.nft", 1)
		f := t.TempDir() + "/r.nft"
		os.WriteFile(f, []byte(nft), 0o600)
		if out, err := exec.Command("nft", "-c", "-f", f).CombinedOutput(); err != nil && !strings.Contains(string(out), "Operation not permitted") {
			t.Fatalf("nft rejected: %v\n%s", err, out)
		}
	}
	if _, err := exec.LookPath("dnsmasq"); err == nil {
		dir := t.TempDir()
		conf := strings.NewReplacer(DNSFilterFile, dir+"/filter.conf", DHCPLeases, dir+"/leases").Replace(d)
		os.WriteFile(dir+"/filter.conf", []byte("address=/judi.example/10.30.0.1\n"), 0o644)
		os.WriteFile(dir+"/d.conf", []byte(conf), 0o644)
		if out, err := exec.Command("dnsmasq", "--test", "--conf-file="+dir+"/d.conf").CombinedOutput(); err != nil {
			t.Fatalf("dnsmasq rejected config: %v\n%s\n%s", err, out, conf)
		}
	}

	// DHCP only: dnsmasq without DNS.
	c.DNS = config.DNS{CacheSize: 10000, Filter: config.DNSFilter{UpdateHours: 24}}
	c.NTP = config.NTP{}
	files, err = All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := files[DNSConf]; !strings.Contains(d, "port=0\n") || !strings.Contains(d, "dhcp-option=tag:fwlan,option:dns-server,10.255.0.1") {
		t.Errorf("dhcp-only config:\n%s", d)
	}
	if _, ok := files[NTPConf]; ok {
		t.Error("chrony drop-in rendered with NTP off")
	}
}

func TestServicesValidation(t *testing.T) {
	c := servicesExample(t)
	c.DHCP.Servers = append(c.DHCP.Servers, config.DHCPServer{Interface: "upstream", Start: "10.255.0.1", End: "10.255.0.3", LeaseHours: 1},
		config.DHCPServer{Interface: "nope", Start: "1.1.1.1", End: "1.1.1.2", LeaseHours: 1})
	c.DHCP.Servers[0].Static = append(c.DHCP.Servers[0].Static, config.DHCPStatic{MAC: "zz", IP: "10.30.0.11"},
		config.DHCPStatic{MAC: "aa:bb:cc:dd:ee:02", IP: "10.99.0.1"})
	c.DHCP.Relays = append(c.DHCP.Relays, config.DHCPRelay{Interface: "lan", Server: "x"})
	c.DNS.Records = append(c.DNS.Records, config.DNSRecord{Name: "Bad Name", IP: "1.2.3"})
	c.DNS.Filter.Block = append(c.DNS.Filter.Block, "not a domain")
	c.NTP.Zones = []string{"mars"}
	err := c.Validate()
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"contains the firewall address 10.255.0.2", "dhcp server nope: unknown interface", "MAC must look like",
		`"10.99.0.1" must be a free address`, "dhcp relay lan: the interface already has a DHCP server", `server "x"`,
		`dns record "Bad Name"`, `"not a domain" is not a domain name`, `ntp.zones: unknown zone "mars"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in\n%v", want, err)
		}
	}
}
