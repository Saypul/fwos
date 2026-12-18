package render

import (
	"fmt"
	"strings"
	"testing"

	"fwos/internal/config"
)

func TestBalanceByHost(t *testing.T) {
	c := &config.Config{
		Interfaces: []config.Interface{{Name: "a", Dev: "ens18"}, {Name: "b", Dev: "ens20"}},
		WAN: config.WAN{Mode: "balance", Sticky: "host", Gateways: []config.Gateway{
			{Name: "isp1", Interface: "a", Via: "45.0.0.1", Weight: 3},
			{Name: "off", Interface: "a", Via: "45.0.0.9", Weight: 5, Disabled: true},
			{Name: "isp2", Interface: "b", Via: "100.64.0.1", Weight: 1},
			{Name: "lte", Interface: "b", Via: "100.64.0.9", Weight: 7, Backup: true},
		}},
	}
	want := "jhash ip saddr mod 4 map { 0-2 : " + fmt.Sprintf("0x%08x", config.PBRMark(0, false)) + ", 3 : " + fmt.Sprintf("0x%08x", config.PBRMark(2, false)) + " }"
	if got := balanceByHost(c); !strings.Contains(got, want) {
		t.Errorf("got %s\nwant %s", got, want)
	}
	for _, w := range []config.WAN{{Mode: "failover", Sticky: "host", Gateways: c.WAN.Gateways}, {Mode: "balance", Sticky: "connection", Gateways: c.WAN.Gateways}} {
		c.WAN = w
		if got := balanceByHost(c); got != "" {
			t.Errorf("%s/%s: %s", w.Mode, w.Sticky, got)
		}
	}
}
