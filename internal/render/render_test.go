package render

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"fwos/internal/config"
)

func loadExample(t *testing.T) *config.Config {
	t.Helper()
	c, err := config.Load("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExampleRenders(t *testing.T) {
	files, err := All(loadExample(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	nft := files[NftFile]
	for _, want := range []string{
		`ip saddr @mgmt_v4 tcp dport { 22, 8443 } counter accept comment "fwos:mgmt"`,
		`iifname { "ens18" } ip saddr @r_bogon_src_v4 counter drop comment "fwos:bogon"`,
		`iifname { "ens19" } oifname { "ens19" } ip saddr @r_mtkmgmt_src_v4 meta l4proto tcp th dport { 22, 8291 } counter accept`,
		`meta l4proto { icmp, ipv6-icmp } counter log prefix "fwos pingin accept: " level info accept`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset missing %q\n%s", want, nft)
		}
	}
	up := files["networkd/10-fwos-ens18.network"]
	if !strings.Contains(up, "Destination=0.0.0.0/0\nGateway=10.255.0.1") || !strings.Contains(up, "DNS=10.255.0.1") {
		t.Errorf("upstream network file wrong:\n%s", up)
	}
	down := files["networkd/10-fwos-ens19.network"]
	if !strings.Contains(down, "Destination=192.168.0.0/16\nGateway=10.255.1.2") {
		t.Errorf("downstream network file wrong:\n%s", down)
	}
}

// TestNftSyntax checks the generated ruleset with the real nft parser.
func TestNftSyntax(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	c := loadExample(t)
	c.Rules = append(c.Rules, config.Rule{
		ID: "dual", Chain: "forward", From: "dist", Src: []string{"10.0.0.0/8", "2001:db8::/32"},
		Dst: []string{"192.0.2.1", "2001:db8:1::1"}, Proto: "tcp_udp", Ports: []string{"53", "1000-2000"}, Action: "reject",
	})
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	f := t.TempDir() + "/r.nft"
	os.WriteFile(f, []byte(nft), 0o600)
	out, err := exec.Command("nft", "-c", "-f", f).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "Operation not permitted") {
			t.Skip("nft -c needs CAP_NET_ADMIN")
		}
		t.Fatalf("nft rejected ruleset: %v\n%s\n%s", err, out, nft)
	}
	if strings.Count(nft, `comment "fwos:dual"`) != 2 {
		t.Errorf("dual-stack rule should render one line per family")
	}
}

func TestVLANNetworkd(t *testing.T) {
	c := loadExample(t)
	c.Interfaces[1].VLAN = 100
	c.Interfaces[1].Dev = "ens18"
	nd, err := Networkd(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nd["10-fwos-ens18.100.netdev"], "Kind=vlan\n\n[VLAN]\nId=100") {
		t.Errorf("missing vlan netdev: %v", nd)
	}
	if !strings.Contains(nd["10-fwos-ens18.network"], "VLAN=ens18.100") {
		t.Errorf("parent must carry VLAN=: %s", nd["10-fwos-ens18.network"])
	}
}

func TestValidateCatchesMistakes(t *testing.T) {
	c := loadExample(t)
	c.Management.Allow = nil
	c.Rules[0].From = "nope"
	c.Rules[1].Ports = []string{"80"} // proto any
	c.Rules[2].Comment = `bad"quote`
	err := c.Validate()
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"lock yourself out", `unknown zone "nope"`, "ports need proto", "forbidden characters"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
}

func TestMixedFamilyRuleRejected(t *testing.T) {
	c := loadExample(t)
	c.Rules = []config.Rule{{ID: "x", Chain: "forward", Src: []string{"10.0.0.1"}, Dst: []string{"2001:db8::1"}, Proto: "any", Action: "accept"}}
	if _, err := Nftables(c); err == nil {
		t.Fatal("expected error for v4 src + v6 dst")
	}
}

func TestBlocklistRender(t *testing.T) {
	c := loadExample(t)
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	pre := nft[strings.Index(nft, "chain prerouting"):strings.Index(nft, "chain input")]
	order := []string{
		`ip saddr @bl_manual_v4 counter drop`,
		`iifname { "ens18" } ip saddr != @allow_v4 ip saddr @bl_feed_v4 counter drop comment "fwos:bl-feed"`,
		`iifname { "ens18" } ip saddr != @allow_v4 ip saddr @bl_auto_v4 counter drop`,
		`iifname != { "ens18" } ip daddr != @allow_v4 ip daddr @bl_feed_v4 counter drop`,
	}
	// An early allowlist accept would let internal clients skip the outbound check.
	if strings.Contains(pre, "@allow_v4 accept") {
		t.Error("prerouting must not accept allowlisted traffic early")
	}
	last := -1
	for _, want := range order {
		i := strings.Index(pre, want)
		if i < 0 || i < last {
			t.Fatalf("prerouting missing or out of order: %q\n%s", want, pre)
		}
		last = i
	}
	// Internal networks must be in the allowlist so bogon-style feeds
	// (FireHOL includes 10.0.0.0/8) cannot cut off VyOS or the clients.
	allow := nft[strings.Index(nft, "set allow_v4"):]
	allow = allow[:strings.Index(allow, "}")]
	for _, p := range []string{"10.255.0.0/30", "10.255.1.0/30", "10.10.0.0/16", "192.168.0.0/16"} {
		if !strings.Contains(allow, p) {
			t.Errorf("allow_v4 missing %s: %s", p, allow)
		}
	}
	fwd := nft[strings.Index(nft, "chain forward"):]
	ban := strings.Index(fwd, "add @bl_auto_v4 { ip saddr }")
	if ban < 0 || ban > strings.Index(fwd, "fwos drop forward") || !strings.Contains(fwd, "limit rate over 20/minute") {
		t.Errorf("auto-ban must sit right before the default drop:\n%s", fwd)
	}
	if !strings.Contains(nft, "timeout 60m") || !strings.Contains(nft, `include "/etc/fwos/blocklist/*.nft"`) {
		t.Error("ban timeout or include missing")
	}

	c.Blocklist = config.Blocklist{UpdateHours: 6, Auto: config.AutoBan{Threshold: 20, BanMinutes: 60}}
	c.DDoS = config.DDoS{} // its ban also adds to bl_auto
	off, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(off, "bl_feed_v4 counter") || strings.Contains(off, "add @bl_auto") {
		t.Error("feed/auto rules rendered with blocklist off")
	}
	if !strings.Contains(off, "set bl_feed_v4") || !strings.Contains(off, "@bl_manual_v4 counter drop") {
		t.Error("sets and manual blocks must exist even with blocklist off")
	}
}

func TestBlocklistValidation(t *testing.T) {
	c := loadExample(t)
	c.Blocklist.Zones = []string{"wan"}
	c.Blocklist.Feeds = append(c.Blocklist.Feeds, config.Feed{Name: "plain", URL: "http://example.com/x"})
	c.Blocklist.Auto.Threshold = 1
	err := c.Validate()
	for _, want := range []string{`unknown zone "wan"`, "url must be https", "threshold must be"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
}
