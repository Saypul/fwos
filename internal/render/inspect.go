package render

import (
	"fmt"
	"slices"

	"fwos/internal/config"
)

// inspectRules redirects HTTPS of the inspected zones to the proxy (guests
// of a captive portal only once signed in) and optionally rejects QUIC so
// browsers fall back to TCP.
func inspectRules(c *config.Config) (natChain string, input, forward []string) {
	in := c.Inspect
	if !in.Active() {
		return "", nil, nil
	}
	nat := "\tchain inspect_nat {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n"
	for _, z := range in.Zones {
		zs := devSet(c.ZoneDevices(z))
		if c.Captive.Active() && slices.Contains(c.Captive.Zones, z) {
			for _, f := range families {
				nat += fmt.Sprintf("\t\tiifname %s %s saddr @captive_ok_%s tcp dport 443 counter redirect to :%d comment \"fwos:inspect\"\n", zs, f.ip, f.fam, config.InspectPort)
			}
		} else {
			nat += fmt.Sprintf("\t\tiifname %s tcp dport 443 counter redirect to :%d comment \"fwos:inspect\"\n", zs, config.InspectPort)
		}
		input = append(input, fmt.Sprintf(`iifname %s tcp dport %d ct status dnat counter accept comment "fwos:inspect"`, zs, config.InspectPort))
		if in.BlockQUIC {
			forward = append(forward, fmt.Sprintf(`iifname %s udp dport 443 counter reject comment "fwos:inspect-quic"`, zs))
		}
	}
	nat += "\t}\n\n"
	return nat, input, forward
}
