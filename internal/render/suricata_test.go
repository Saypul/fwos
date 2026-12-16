package render

import (
	"strings"
	"testing"
)

func TestSuricataIPS(t *testing.T) {
	c := loadExample(t)
	c.IDS.Enabled = true
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	yaml, env, drop := Suricata(c)
	// Regression: an included vars: block wipes HTTP_SERVERS etc. (verified
	// against Suricata 7.0.10), so HOME_NET must only go through --set.
	if strings.Contains(yaml, "vars:") {
		t.Error("override must not contain a vars: block")
	}
	if !strings.Contains(env, "SURICATA_ARGS=-q 0 --set vars.address-groups.HOME_NET=[10.255.0.0/30,10.255.1.0/30,10.10.0.0/16,192.168.0.0/16,10.99.0.0/24]") {
		t.Errorf("env: %s", env)
	}
	if !strings.Contains(yaml, "nfq:\n  mode: accept\n  fail-open: yes") || strings.Contains(yaml, "af-packet") {
		t.Errorf("ips yaml: %s", yaml)
	}
	if !strings.Contains(drop, "group:emerging-malware.rules\n") {
		t.Errorf("drop: %s", drop)
	}
	nft, _ := Nftables(c)
	if !strings.Contains(nft, `iifname { "ens18" } counter queue flags bypass to 0 comment "fwos:ips"`) ||
		!strings.Contains(nft, "hook forward priority filter + 10") {
		t.Errorf("ips chain missing:\n%s", nft)
	}

	c.IDS.Threads = 4
	_, env, _ = Suricata(c)
	nft, _ = Nftables(c)
	if !strings.Contains(env, "-q 0 -q 1 -q 2 -q 3 --set") || !strings.Contains(nft, "queue flags bypass,fanout to 0-3") {
		t.Errorf("multi-queue: %s", env)
	}
}

func TestSuricataIDS(t *testing.T) {
	c := loadExample(t)
	c.IDS.Enabled, c.IDS.Mode, c.IDS.Drop = true, "ids", nil
	c.IDS.Zones = []string{"core", "dist"}
	c.IDS.HomeNet = []string{"clients"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	yaml, env, _ := Suricata(c)
	if !strings.Contains(yaml, "af-packet:\n  - interface: ens18\n    cluster-id: 99") || !strings.Contains(yaml, "interface: ens19\n    cluster-id: 98") {
		t.Errorf("af-packet: %s", yaml)
	}
	if !strings.Contains(env, "SURICATA_ARGS=--af-packet --set vars.address-groups.HOME_NET=[10.10.0.0/16,192.168.0.0/16]") {
		t.Errorf("env with home_net object: %s", env)
	}
	if nft, _ := Nftables(c); strings.Contains(nft, "chain ips") {
		t.Error("passive ids mode must not queue packets")
	}

	c.IDS.Zones = []string{"vpn"}
	c.IDS.Drop = []string{"group:x.rules"}
	err := c.Validate()
	for _, want := range []string{"WireGuard; passive ids mode", "drop only works in ips mode"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
	c.IDS.Mode = "ips"
	c.IDS.Drop = []string{"2019401", "re:trojan", "bad\nline"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `ids.drop "bad\nline"`) {
		t.Errorf("bad drop matcher accepted: %v", err)
	}
}
