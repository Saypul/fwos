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
		`iifname { "ens20" } ip daddr 10.30.0.1 tcp dport 443 counter redirect to :8084 comment "fwos:blockpage"`,
		`tcp dport { 8081, 8084 } ct status dnat counter accept comment "fwos:blockpage"`,
		`iifname { "ens20" } udp dport 123 counter accept comment "fwos:ntp"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	if strings.Contains(nft, "ip daddr 10.30.0.1 tcp dport 443 counter reject") {
		t.Error("HTTPS to the block address is still reset instead of served")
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

func TestGeoIPRender(t *testing.T) {
	c := loadExample(t)
	c.GeoIP = config.GeoIP{Zones: []string{"core"}, Mode: "block", Countries: []string{"CN"}, Outbound: true, Allow: []string{"198.51.100.7"}}
	c.ApplyDefaults()
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"set geo_v4 {", `iifname { "ens18" } ct state new ip saddr @geo_v4 ip saddr != @geo_allow_v4 counter drop comment "fwos:geoip-in"`,
		`oifname { "ens18" } ct state new ip6 daddr @geo_v6 ip6 daddr != @geo_allow_v6 counter reject comment "fwos:geoip-out"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q", want)
		}
	}
	allow := nft[strings.Index(nft, "set geo_allow_v4"):]
	allow = allow[:strings.Index(allow, "}")]
	if !strings.Contains(allow, "198.51.100.7") || !strings.Contains(allow, "10.255.0.1") || strings.Contains(allow, "10.255.0.0/30") {
		t.Errorf("geo allow set: %s", allow)
	}
	c.GeoIP.Mode, c.GeoIP.Outbound = "allow", false
	nft, _ = Nftables(c)
	if !strings.Contains(nft, "ip saddr != @geo_v4 ip saddr != @geo_allow_v4 counter drop") || strings.Contains(nft, "geoip-out") {
		t.Error("allow mode rendered wrong")
	}
	c.GeoIP.Zones = nil
	if nft, _ = Nftables(c); strings.Contains(nft, "chain geoip") || !strings.Contains(nft, "set geo_v4") {
		t.Error("off: chain must go, sets must stay for the element file")
	}
}

func TestQoSRender(t *testing.T) {
	c := loadExample(t)
	c.QoS = config.QoS{
		Links:   []config.QoSLink{{Interface: "upstream", UploadMbit: 45, DownloadMbit: 90}, {Interface: "downstream", UploadMbit: 100}},
		Classes: []config.QoSClass{{Name: "voip", Priority: "voice", Proto: "udp", Ports: []string{"5060"}}, {Name: "nas", Priority: "bulk", Dst: []string{"2001:db8::5"}}},
		Limits:  []config.QoSLimit{{Name: "tamu", Addresses: []string{"10.20.0.0/24"}, DownloadMbit: 5, UploadMbit: 2, PerHost: true}, {Name: "kantor", Addresses: []string{"10.30.0.0/24"}, DownloadMbit: 50}},
	}
	files, err := All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	nft := files[NftFile]
	for _, want := range []string{
		`type filter hook postrouting priority mangle; policy accept;`,
		`meta nfproto ipv4 meta l4proto udp th dport { 5060 } ip dscp set 46 ct mark set ct mark and 0x00ffffff or 0xb9000000 counter comment "fwos:qos-voip"`,
		`meta nfproto ipv6 meta l4proto udp th dport { 5060 } ip6 dscp set 46`,
		`meta nfproto ipv6 ip6 daddr @qos_nas_dst_v6 ip6 dscp set 8 ct mark set ct mark and 0x00ffffff or 0x21000000`,
		`ip daddr @qos_lim_tamu_v4 add @qos_m_tamu_dl_v4 { ip daddr limit rate over 625 kbytes/second burst 156 kbytes } counter drop comment "fwos:qos-limit"`,
		`ip saddr @qos_lim_tamu_v4 add @qos_m_tamu_ul_v4 { ip saddr limit rate over 250 kbytes/second burst 64 kbytes }`,
		`ip daddr @qos_lim_kantor_v4 limit rate over 6250 kbytes/second burst 1562 kbytes counter drop`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	if strings.Contains(nft, "meta nfproto ipv4 ip daddr @qos_nas") {
		t.Error("IPv6-only class rendered for IPv4")
	}
	fwd := nft[strings.Index(nft, "chain forward"):]
	if strings.Index(fwd, "qos-limit") > strings.Index(fwd, "ct state established") {
		t.Error("limits must come before the established accept")
	}
	sh := files[QoSScript]
	for _, want := range []string{"tc qdisc replace dev ens18 root cake bandwidth 45mbit diffserv4 nat dual-srchost", "ip link add fwq0 type ifb",
		"action ctinfo dscp 0xfc000000 0x01000000 action mirred egress redirect dev fwq0", "tc qdisc replace dev fwq0 root cake bandwidth 90mbit diffserv4 nat dual-dsthost ingress",
		"tc qdisc replace dev ens19 root cake bandwidth 100mbit", "tc qdisc del dev ens19 ingress"} {
		if !strings.Contains(sh, want) {
			t.Errorf("qos.sh missing %q:\n%s", want, sh)
		}
	}
	if strings.Contains(sh, "fwq1") {
		t.Error("download IFB for a link without download shaping")
	}
	if _, err := exec.LookPath("nft"); err == nil {
		nft = strings.Replace(nft, BlocklistDir+"/*.nft", t.TempDir()+"/*.nft", 1)
		f := t.TempDir() + "/r.nft"
		os.WriteFile(f, []byte(nft), 0o600)
		if out, err := exec.Command("nft", "-c", "-f", f).CombinedOutput(); err != nil && !strings.Contains(string(out), "Operation not permitted") {
			t.Fatalf("nft rejected: %v\n%s", err, out)
		}
	}
}

func TestHARender(t *testing.T) {
	c := loadExample(t)
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "sync", Dev: "ens20", Zone: "sync", Addresses: []string{"10.255.9.1/30"}})
	c.HA = config.HA{Enabled: true, Role: "primary", Peer: "10.255.9.2", SyncInterface: "sync", VRID: 51, StateSync: true, ConfigSync: true,
		Virtual: []config.HAVirtual{{Interface: "downstream", Address: "10.255.1.3/30"}}}
	files, err := All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	ka := files[KeepalivedConf]
	for _, want := range []string{"router_id bentara", "enable_script_security", `notify "/usr/local/bin/fwctl ha-notify"`,
		"interface ens19", "virtual_router_id 51", "priority 150", "10.255.1.3/30 dev ens19"} {
		if !strings.Contains(ka, want) {
			t.Errorf("keepalived missing %q:\n%s", want, ka)
		}
	}
	ctd := files[ConntrackdConf]
	for _, want := range []string{"IPv4_address 10.255.9.1", "IPv4_Destination_Address 10.255.9.2", "Interface ens20", "Mode FTFW", "IPv4_address 10.255.1.3"} {
		if !strings.Contains(ctd, want) {
			t.Errorf("conntrackd missing %q", want)
		}
	}
	nft := files[NftFile]
	for _, want := range []string{`iifname { "ens19" } ip protocol vrrp counter accept comment "fwos:ha"`,
		`iifname "ens20" ip saddr 10.255.9.2 udp dport 3780 counter accept`, `iifname "ens20" ip saddr 10.255.9.2 tcp dport 8443 counter accept`} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	c.HA.Role, c.HA.NoPreempt, c.HA.StateSync = "secondary", true, false
	files, _ = All(c, nil)
	if !strings.Contains(files[KeepalivedConf], "priority 100") || !strings.Contains(files[KeepalivedConf], "nopreempt") || files[ConntrackdConf] != "" {
		t.Error("secondary / no state sync rendered wrong")
	}
	c.HA.Virtual = append(c.HA.Virtual, config.HAVirtual{Interface: "upstream", Address: "10.255.0.2/30"})
	c.HA.Peer = "10.9.9.9"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ha.peer") || !strings.Contains(err.Error(), "must be a free address") {
		t.Errorf("validation: %v", err)
	}
}

func TestIPsecRender(t *testing.T) {
	c := loadExample(t)
	c.IPsec.Tunnels = []config.IPsecTunnel{{Name: "cabang", Remote: "203.0.113.5", LocalSubnets: []string{"10.10.0.0/16"}, RemoteSubnets: []string{"192.168.50.0/24", "192.168.51.0/24"}},
		{Name: "pasif", Remote: "vpn.example.com", RemoteID: "@cabang2", Passive: true, Version: 1, LocalSubnets: []string{"10.10.0.0/16"}, RemoteSubnets: []string{"172.20.0.0/16"}}}
	c.Rules = append(c.Rules, config.Rule{ID: "fromipsec", Chain: "forward", From: "ipsec", To: "dist", Proto: "any", Action: "accept"})
	c.ApplyDefaults()
	files, err := All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	sw := files[SwanctlConf]
	for _, want := range []string{"cabang {", "remote_addrs = 203.0.113.5", "keyingtries = 0", "id = 203.0.113.5", "local_ts = 10.10.0.0/16",
		"remote_ts = 192.168.50.0/24,192.168.51.0/24", "if_id_in = 100", "start_action = trap|start", "version = 1", "id = @cabang2", "if_id_out = 101", "start_action = none"} {
		if !strings.Contains(sw, want) {
			t.Errorf("swanctl missing %q:\n%s", want, sw)
		}
	}
	if nd := files["networkd/10-fwos-ipsec0.netdev"]; !strings.Contains(nd, "Kind=xfrm") || !strings.Contains(nd, "InterfaceId=100") {
		t.Errorf("netdev:\n%s", nd)
	}
	if n := files["networkd/10-fwos-ipsec0.network"]; !strings.Contains(n, "Destination=192.168.51.0/24") {
		t.Errorf("network:\n%s", n)
	}
	nft := files[NftFile]
	for _, want := range []string{`udp dport { 500, 4500 } counter accept comment "fwos:ipsec"`, `meta l4proto esp counter accept`,
		`oifname "ipsec*" tcp flags syn tcp option maxseg size set rt mtu`, `iifname { "ipsec0", "ipsec1" } oifname { "ens19" }`} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	sec := SwanctlSecrets(c, map[string]string{"cabang": "rahasia-1234567890", "pasif": "rahasia-0987654321"})
	if !strings.Contains(sec, "id = 203.0.113.5") || !strings.Contains(sec, "id = @cabang2") {
		t.Errorf("secrets:\n%s", sec)
	}
	if _, err := exec.LookPath("nft"); err == nil {
		nft = strings.Replace(nft, BlocklistDir+"/*.nft", t.TempDir()+"/*.nft", 1)
		f := t.TempDir() + "/r.nft"
		os.WriteFile(f, []byte(nft), 0o600)
		if out, err := exec.Command("nft", "-c", "-f", f).CombinedOutput(); err != nil && !strings.Contains(string(out), "Operation not permitted") {
			t.Fatalf("nft rejected: %v\n%s", err, out)
		}
	}
}
