package render

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"fwos/internal/config"
)

func natExample(t *testing.T) *config.Config {
	c := loadExample(t)
	c.NAT = config.NAT{
		Source: []config.SourceNAT{{ID: "masq", Out: "core", Src: []string{"10.10.0.0/16"}}, {ID: "fixed", Out: "core", To: "10.255.0.2"},
			{ID: "six", Out: "core", Src: []string{"2001:db8:5::/48"}}},
		Forwards: []config.PortForward{{ID: "web", In: "core", Proto: "tcp", Port: "8080", To: "10.10.1.5", ToPort: "80"},
			{ID: "game", In: "core", Proto: "tcp_udp", Port: "27015-27030", To: "10.10.1.9", Src: []string{"198.51.100.0/24"}},
			{ID: "v6", In: "core", Proto: "tcp", Port: "443", To: "2001:db8:5::10", Dst: "2001:db8:ff::1"}},
	}
	c.Routes = c.Routes[1:] // drop the static default route
	c.WAN = config.WAN{Mode: "balance", Interval: 5, DownAfter: 3, Gateways: []config.Gateway{
		{Name: "vyos", Interface: "upstream", Via: "10.255.0.1", Monitor: "1.1.1.1", Priority: 1, Weight: 1},
		{Name: "lte", Interface: "downstream", Via: "10.255.1.2", Monitor: "8.8.8.8", Priority: 2, Weight: 1},
	}}
	return c
}

func TestNATRender(t *testing.T) {
	c := natExample(t)
	files, err := All(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	nft := files[NftFile]
	for _, want := range []string{
		`type nat hook prerouting priority dstnat; policy accept;`,
		`iifname { "ens18" } meta l4proto tcp th dport 8080 counter dnat ip to 10.10.1.5:80 comment "fwos:nat-web"`,
		`iifname { "ens18" } ip saddr @nat_game_src_v4 meta l4proto udp th dport 27015-27030 counter dnat ip to 10.10.1.9 comment "fwos:nat-game"`,
		`iifname { "ens18" } ip6 daddr 2001:db8:ff::1 meta l4proto tcp th dport 443 counter dnat ip6 to [2001:db8:5::10] comment "fwos:nat-v6"`,
		`iifname { "ens18" } ip daddr 10.10.1.5 meta l4proto tcp th dport 80 ct status dnat counter accept comment "fwos:nat-web"`,
		`type nat hook postrouting priority srcnat; policy accept;`,
		`oifname { "ens18" } meta nfproto ipv4 ip saddr @nat_masq_src_v4 counter masquerade comment "fwos:nat-masq"`,
		`oifname { "ens18" } meta nfproto ipv4 counter snat ip to 10.255.0.2 comment "fwos:nat-fixed"`,
		`oifname { "ens18" } meta nfproto ipv6 ip6 saddr @nat_six_src_v6 counter masquerade comment "fwos:nat-six"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	// The forward accept precedes the user rules.
	fwd := nft[strings.Index(nft, "chain forward"):]
	if strings.Index(fwd, "fwos:nat-web") > strings.Index(fwd, "fwos:bogon") {
		t.Error("port forward accept must come before user rules")
	}
	up := files["networkd/10-fwos-ens18.network"]
	for _, want := range []string{"Destination=1.1.1.1/32\nGateway=10.255.0.1", "Destination=0.0.0.0/0\nGateway=10.255.0.1\nMetric=101", "DNS="} {
		if !strings.Contains(up, want) {
			t.Errorf("upstream network missing %q:\n%s", want, up)
		}
	}
	if !strings.Contains(files["networkd/10-fwos-ens19.network"], "Metric=102") {
		t.Error("second gateway fallback route missing")
	}
	if !strings.Contains(files[SysctlFile], "fib_multipath_hash_policy = 1") {
		t.Error("balance mode needs L4 multipath hashing")
	}
	if _, err := exec.LookPath("nft"); err == nil {
		nft = strings.Replace(nft, BlocklistDir+"/*.nft", t.TempDir()+"/*.nft", 1)
		f := t.TempDir() + "/r.nft"
		os.WriteFile(f, []byte(nft), 0o600)
		if out, err := exec.Command("nft", "-c", "-f", f).CombinedOutput(); err != nil && !strings.Contains(string(out), "Operation not permitted") {
			t.Fatalf("nft rejected NAT ruleset: %v\n%s", err, out)
		}
	}
}

func TestNATWANValidation(t *testing.T) {
	c := natExample(t)
	c.Routes = append(c.Routes, config.Route{To: "0.0.0.0/0", Via: "10.255.0.1"})
	c.NAT.Forwards = append(c.NAT.Forwards, config.PortForward{ID: "dup", In: "core", Proto: "tcp", Port: "8080", To: "10.10.1.6"},
		config.PortForward{ID: "bad", In: "nowhere", Proto: "icmp", Port: "x", To: "nope", ToPort: "1-2"})
	c.WAN.Gateways = append(c.WAN.Gateways, config.Gateway{Name: "x", Interface: "upstream", Via: "192.0.2.1", Monitor: "1.1.1.1", Priority: 1, Weight: 1})
	err := c.Validate()
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"remove the IPv4 default route", "8080 from zone core is already forwarded", `unknown zone "nowhere"`,
		"proto must be tcp, udp or tcp_udp", `to "nope" is not an IP`, "to_port", "via 192.0.2.1 is not inside", "monitor 1.1.1.1 is used by another"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in\n%v", want, err)
		}
	}
}
