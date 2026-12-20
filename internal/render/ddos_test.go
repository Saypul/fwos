package render

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"fwos/internal/config"
)

func ddosExample(t *testing.T) *config.Config {
	t.Helper()
	c := loadExample(t)
	c.DDoS = config.DDoS{Zones: []string{"core"}, SynRate: 100, ConnLimit: 1000, UDPRate: 1000, ICMPRate: 20, BanAfter: 600,
		BadTCP: true, Bogons: true, AntiSpoof: true, Ban: true, ConntrackMax: 262144,
		Services: []config.DDoSService{{Proto: "tcp", Port: "22", Rate: 3}, {Proto: "tcp", Port: "443", Rate: 200, Total: 5000}, {Proto: "udp", Port: "53", Rate: 50}}}
	c.Blocklist.BlockPage = true
	return c
}

func TestDDoSRender(t *testing.T) {
	c := ddosExample(t)
	files, err := All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	nft := files[NftFile]
	for _, want := range []string{
		`iifname { "ens18" } jump ddos_raw`,
		`tcp flags & (fin|syn) == fin|syn counter drop comment "fwos:ddos-badtcp"`,
		`ip saddr @ddos_bogon_v4 counter drop comment "fwos:ddos-bogon"`,
		`fib saddr . iif oif missing counter drop comment "fwos:ddos-spoof"`,
		`ip saddr @bl_auto_v4 counter drop comment "fwos:ddos-ban"`,
		`tcp dport 22 tcp flags & (fin|syn|rst|ack) == syn add @ddos_svc0_v4 { ip saddr limit rate over 3/second burst 6 packets } counter jump ddos_drop`,
		`tcp dport 443 tcp flags & (fin|syn|rst|ack) == syn limit rate over 5000/second burst 10000 packets counter jump ddos_drop`,
		`udp dport 53 add @ddos_svc2_v6 { ip6 saddr limit rate over 50/second burst 100 packets }`,
		`tcp dport != { 22, 443 } tcp flags & (fin|syn|rst|ack) == syn add @ddos_syn_v4 { ip saddr limit rate over 100/second burst 200 packets }`,
		`type filter hook prerouting priority mangle; policy accept;`,
		`ct state new add @ddos_conn_v6 { ip6 saddr ct count over 1000 } counter jump ddos_drop comment "fwos:ddos-conn"`,
		`update @ddos_off_v4 { ip saddr counter }`,
		`add @ddos_strike_v4 { ip saddr limit rate over 600/minute burst 600 packets } add @bl_auto_v4 { ip saddr }`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	// Exemptions come after the checks no legitimate sender fails, before the limits.
	raw := nft[strings.Index(nft, "chain ddos_raw"):]
	if i, j := strings.Index(raw, "ddos-spoof"), strings.Index(raw, "@ddos_allow_v4 return"); i < 0 || j < i {
		t.Error("allowlist return must follow the spoof/bogon checks")
	}
	if j, k := strings.Index(raw, "@ddos_allow_v4 return"), strings.Index(raw, "ddos-syn"); k < j {
		t.Error("allowlist return must precede the rate limits")
	}
	sys := files[SysctlFile]
	if !strings.Contains(sys, "net.netfilter.nf_conntrack_max = 262144") || !strings.Contains(sys, "tcp_synack_retries = 2") {
		t.Errorf("sysctl:\n%s", sys)
	}

	c.DDoS.Zones = nil
	files, _ = All(c, nil)
	if strings.Contains(files[NftFile], "ddos_raw") || strings.Contains(files[SysctlFile], "conntrack") {
		t.Error("ddos rendered while off")
	}
}

func TestDDoSAllow(t *testing.T) {
	c := ddosExample(t)
	c.Management.Allow = append(c.Management.Allow, "0.0.0.0/0")
	c.DDoS.Allow = []string{"::/0", "198.51.100.7"}
	got := map[string]bool{}
	for _, p := range c.DDoSAllow() {
		got[p.String()] = true
	}
	if got["0.0.0.0/0"] || got["::/0"] || !got["198.51.100.7/32"] {
		t.Errorf("allow = %v", got)
	}
	// The protected link is exempt only through its gateway.
	if got["10.255.0.0/30"] || !got["10.255.0.1/32"] || !got["10.10.0.0/16"] {
		t.Errorf("allow = %v", got)
	}
}

func TestBlockPageRender(t *testing.T) {
	c := ddosExample(t)
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`iifname != { "ens18" } ip daddr @bl_manual_v4 tcp dport { 80, 443 } accept`,
		`type nat hook prerouting priority dstnat; policy accept;`,
		`iifname != { "ens18" } ip daddr @bl_manual_v4 tcp dport 80 counter redirect to :8081 comment "fwos:blockpage"`,
		`iifname != { "ens18" } ip daddr @bl_feed_v4 tcp dport 80 counter redirect to :8081`,
		`tcp dport { 8081, 8084 } ct status dnat counter accept comment "fwos:blockpage"`,
		`iifname != { "ens18" } ip6 daddr @bl_manual_v6 tcp dport { 80, 443 } counter reject with tcp reset comment "fwos:blockpage"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	// The web exception sits before the drop it exempts from.
	if strings.Index(nft, "tcp dport { 80, 443 } accept") > strings.Index(nft, `ip daddr @bl_manual_v4 counter drop`) {
		t.Error("block page exception after the manual drop")
	}
	c.Blocklist.BlockPage = false
	nft, _ = Nftables(c)
	if strings.Contains(nft, "blockpage") || strings.Contains(nft, "redirect") {
		t.Error("block page rendered while off")
	}
}

func TestDDoSNftSyntax(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	nft, err := Nftables(ddosExample(t))
	if err != nil {
		t.Fatal(err)
	}
	nft = strings.Replace(nft, BlocklistDir+"/*.nft", t.TempDir()+"/*.nft", 1)
	f := t.TempDir() + "/r.nft"
	os.WriteFile(f, []byte(nft), 0o600)
	out, err := exec.Command("nft", "-c", "-f", f).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "Operation not permitted") {
			t.Skip("nft -c needs CAP_NET_ADMIN")
		}
		t.Fatalf("nft rejected ruleset: %v\n%s", err, out)
	}
}

func TestDDoSValidation(t *testing.T) {
	c := ddosExample(t)
	c.DDoS.Zones = []string{"nope"}
	c.DDoS.SynRate = 0
	c.DDoS.ConntrackMax = 100
	c.DDoS.Services = append(c.DDoS.Services, config.DDoSService{Proto: "icmp", Port: "x", Rate: 0}, config.DDoSService{Proto: "tcp", Port: "22", Rate: 1})
	c.DDoS.Allow = []string{"bogus"}
	c.Management.WebPort = config.BlockPagePort
	err := c.Validate()
	if err == nil {
		t.Fatal("invalid ddos config accepted")
	}
	for _, want := range []string{`ddos.zones: unknown zone "nope"`, "ddos.syn_rate", "ddos.conntrack_max", "proto must be tcp or udp",
		"rate must be", "tcp/22 defined twice", "ddos.allow", "web_port 8081 is reserved"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in\n%v", want, err)
		}
	}
	// Zone renames follow into ddos.zones.
	c = ddosExample(t)
	c.RenameZone("core", "wan")
	if c.DDoS.Zones[0] != "wan" {
		t.Errorf("ddos zones = %v", c.DDoS.Zones)
	}
}
