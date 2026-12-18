package render

import (
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestSNMP(t *testing.T) {
	c := loadExample(t)
	z := c.Interfaces[len(c.Interfaces)-1].Zone
	c.SNMP = config.SNMP{Zones: []string{z}, Allow: []string{"10.10.0.20/32", "fd00::/64"}, V3User: "zabbix"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if SNMPd(c, SNMPSecret{}) != "" || SNMPd(c, SNMPSecret{AuthPass: "short"}) != "" {
		t.Error("agent without a way to log in")
	}
	conf := SNMPd(c, SNMPSecret{Community: "rahasia-ro", AuthPass: "auth-pass-1", PrivPass: "priv-pass-1"})
	for _, want := range []string{"rocommunity rahasia-ro 10.10.0.20/32 -V all", "rocommunity6 rahasia-ro fd00::/64 -V all",
		`createUser zabbix SHA "auth-pass-1" AES "priv-pass-1"`, "rouser zabbix priv"} {
		if !strings.Contains(conf, want) {
			t.Errorf("snmpd.conf lacks %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "trap2sink") || strings.Contains(conf, "rwcommunity") {
		t.Error("traps without trap_host / writable community")
	}
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nft, `ip saddr { 10.10.0.20/32 } udp dport 161 counter accept comment "fwos:snmp"`) ||
		!strings.Contains(nft, `ip6 saddr { fd00::/64 } udp dport 161`) {
		t.Error("nft rules for snmp")
	}
	for _, bad := range []config.SNMP{
		{Zones: []string{z}},
		{Zones: []string{z}, Allow: []string{"0.0.0.0/0"}},
		{Zones: []string{z}, Allow: []string{"10.0.0.1/32"}, Location: `x" rwcommunity`},
		{Zones: []string{z}, Allow: []string{"10.0.0.1/32"}, TrapHost: "nms:99999"},
		{Zones: []string{"nope"}, Allow: []string{"10.0.0.1/32"}},
	} {
		c.SNMP = bad
		if c.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
