package render

import (
	"strings"
	"testing"

	"fwos/internal/config"
)

// A LACP bond of two NICs carries a VLAN; a bridge joins a NIC and a
// second bond and holds an address itself.
func TestBondBridgeNetworkd(t *testing.T) {
	c := loadExample(t)
	c.Bonds = []config.Bond{
		{Name: "bond0", Members: []string{"ens20", "ens21"}},
		{Name: "bond1", Members: []string{"ens22", "ens23"}, Mode: "active-backup"},
	}
	c.Bridges = []config.Bridge{{Name: "br0", Members: []string{"ens24", "bond1"}, STP: true}}
	c.Interfaces = append(c.Interfaces,
		config.Interface{Name: "kantor", Dev: "bond0", VLAN: 20, Zone: "kantor", Addresses: []string{"10.20.0.1/24"}},
		config.Interface{Name: "lab", Dev: "br0", Zone: "lab", Addresses: []string{"10.30.0.1/24"}})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	nd, err := Networkd(c)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"10-fwos-bond0.netdev":     {"Kind=bond", "Mode=802.3ad", "LACPTransmitRate=fast", "TransmitHashPolicy=layer3+4"},
		"10-fwos-bond1.netdev":     {"Kind=bond", "Mode=active-backup"},
		"10-fwos-br0.netdev":       {"Kind=bridge", "STP=yes"},
		"10-fwos-ens20.network":    {"Name=ens20", "Bond=bond0"},
		"10-fwos-ens21.network":    {"Bond=bond0"},
		"10-fwos-ens22.network":    {"Bond=bond1"},
		"10-fwos-ens24.network":    {"Bridge=br0"},
		"10-fwos-bond1.network":    {"Name=bond1", "Bridge=br0"},
		"10-fwos-bond0.network":    {"VLAN=bond0.20"},
		"10-fwos-bond0.20.network": {"Address=10.20.0.1/24"},
		"10-fwos-br0.network":      {"Address=10.30.0.1/24"},
	}
	for f, lines := range want {
		for _, l := range lines {
			if !strings.Contains(nd[f], l+"\n") {
				t.Errorf("%s lacks %q:\n%s", f, l, nd[f])
			}
		}
	}
	if strings.Contains(nd["10-fwos-bond1.netdev"], "LACP") {
		t.Error("active-backup bond must not set LACP options")
	}

	// A bond with no interface still comes up (carrier only).
	c.Interfaces = c.Interfaces[:2]
	c.Bridges = nil
	nd, err = Networkd(c)
	if err != nil {
		t.Fatal(err)
	}
	if b := nd["10-fwos-bond1.network"]; !strings.Contains(b, "Name=bond1") || strings.Contains(b, "Address=") {
		t.Errorf("idle bond1 .network = %q", b)
	}
}

func TestBondBridgeValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(c *config.Config)
		want string
	}{
		{"no members", func(c *config.Config) { c.Bonds = []config.Bond{{Name: "bond0"}} }, "has no members"},
		{"member twice", func(c *config.Config) {
			c.Bonds = []config.Bond{{Name: "bond0", Members: []string{"ens20"}}, {Name: "bond1", Members: []string{"ens20"}}}
		}, "already a member of bond0"},
		{"bad mode", func(c *config.Config) {
			c.Bonds = []config.Bond{{Name: "bond0", Members: []string{"ens20"}, Mode: "fancy"}}
		}, "mode"},
		{"interface on member", func(c *config.Config) { c.Bonds = []config.Bond{{Name: "bond0", Members: []string{"ens18"}}} }, "member of bond0; use bond0"},
		{"bond in bond", func(c *config.Config) {
			c.Bonds = []config.Bond{{Name: "bond0", Members: []string{"ens20"}}, {Name: "bond1", Members: []string{"bond0"}}}
		}, "must be a NIC"},
		{"bridge in bridge", func(c *config.Config) {
			c.Bridges = []config.Bridge{{Name: "br0", Members: []string{"ens20"}}, {Name: "br1", Members: []string{"br0"}}}
		}, "member br0 is a bridge"},
		{"same name", func(c *config.Config) {
			c.Bonds = []config.Bond{{Name: "x0", Members: []string{"ens20"}}}
			c.Bridges = []config.Bridge{{Name: "x0", Members: []string{"ens21"}}}
		}, "name already used"},
	} {
		c := loadExample(t)
		tc.mod(c)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}
