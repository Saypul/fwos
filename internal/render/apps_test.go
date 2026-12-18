package render

import (
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestAppsRender(t *testing.T) {
	c := loadExample(t)
	z := c.Interfaces[len(c.Interfaces)-1].Zone
	c.DNS.Zones = []string{z}
	if len(c.DNS.Upstream) == 0 && len(c.System.DNS) == 0 {
		c.DNS.Upstream = []string{"1.1.1.1"}
	}
	c.Apps = config.Apps{Rules: []config.AppRule{
		{Name: "malam", Zones: []string{z}, Apps: []string{"tiktok", "telegram"}, Days: []string{"mon", "fri"}, From: "22:00", To: "06:00"},
	}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"set app_tiktok_v4", "timeout 6h", `meta day { "Monday", "Friday" } meta hour "22:00"-"23:59:59"`,
		`meta hour "00:00"-"06:00"`, "ip daddr { 91.108.4.0/22", "type filter hook forward priority filter - 5", `reject with tcp reset comment "fwos:app-malam"`} {
		if !strings.Contains(nft, want) {
			t.Errorf("nft lacks %q", want)
		}
	}
	if strings.Contains(nft, "set app_telegram_v4") == false {
		t.Error("telegram has domains, needs its set too")
	}
	// BitTorrent needs IDS in ips mode on the zone.
	c.Apps.Rules = append(c.Apps.Rules, config.AppRule{Name: "p2p", Zones: []string{z}, Apps: []string{"bittorrent"}})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ips mode") {
		t.Errorf("bittorrent without IPS: %v", err)
	}
	c.IDS.Enabled, c.IDS.Mode, c.IDS.Zones = true, "ips", []string{z}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	rules := AppsSuricata(c)
	if strings.Count(rules, "sid:91000") != 3 || !strings.Contains(rules, "bittorrent-dht") {
		t.Errorf("suricata rules:\n%s", rules)
	}
	if y, _, _ := Suricata(c); !strings.Contains(y, AppsRulesPath+" # apps: bittorrent,telegram,tiktok") {
		t.Errorf("suricata.yaml does not list the app rules:\n%s", y)
	}
	for _, bad := range []config.AppRule{
		{Name: "a", Zones: []string{z}, Apps: []string{"tidak-ada"}},
		{Name: "b", Zones: []string{z}, Apps: []string{"tiktok"}, From: "08:00"},
		{Name: "c", Zones: []string{z}, Apps: []string{"tiktok"}, Days: []string{"senin"}},
		{Name: "d", Zones: []string{c.Interfaces[0].Zone}, Apps: []string{"tiktok"}},
	} {
		c.Apps.Rules = []config.AppRule{bad}
		if c.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
