package render

import (
	"fmt"
	"net/netip"

	"fwos/internal/config"
)

// CaptiveFile is the runtime element file of signed-in portal clients,
// rewritten by fwos-web so sessions survive a ruleset reload.
const CaptiveFile = "captive.nft"

// captive declares the session sets (always, for the element file) and
// returns the portal's nat chain and its input and forward rules.
func captive(c *config.Config, w *nftWriter) (natChain string, input, forward []string) {
	for _, f := range families {
		fmt.Fprintf(&w.sets, "\tset captive_ok_%s {\n\t\ttype %s\n\t\tflags timeout\n\t}\n\n", f.fam, f.typ)
	}
	p := c.Captive
	if !p.Active() {
		return "", nil, nil
	}
	var devs []string
	for _, z := range p.Zones {
		devs = append(devs, c.ZoneDevices(z)...)
	}
	zs := devSet(devs)
	allow, _ := c.ResolveAddrs(p.Allow)
	a4, a6 := split(allow)
	w.set("captive_allow_v4", false, append(a4, netip.MustParsePrefix("255.255.255.255/32")))
	w.set("captive_allow_v6", true, append(a6, netip.MustParsePrefix("ff00::/8")))
	nat := "\tchain captive_nat {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n"
	for _, f := range families {
		nat += fmt.Sprintf("\t\tiifname %s %s saddr != @captive_ok_%s %s daddr != @captive_allow_%s tcp dport 80 counter redirect to :%d comment \"fwos:captive\"\n",
			zs, f.ip, f.fam, f.ip, f.fam, config.CaptivePort)
		// DNS works before signing in: phones resolve their connectivity
		// check host, get redirected and open the portal by themselves.
		forward = append(forward,
			fmt.Sprintf(`iifname %s %s saddr != @captive_ok_%s meta l4proto { tcp, udp } th dport 53 counter accept comment "fwos:captive"`, zs, f.ip, f.fam),
			fmt.Sprintf(`iifname %s %s saddr != @captive_ok_%s %s daddr != @captive_allow_%s tcp dport 443 counter reject with tcp reset comment "fwos:captive"`, zs, f.ip, f.fam, f.ip, f.fam),
			fmt.Sprintf(`iifname %s %s saddr != @captive_ok_%s %s daddr != @captive_allow_%s counter drop comment "fwos:captive"`, zs, f.ip, f.fam, f.ip, f.fam))
	}
	nat += "\t}\n\n"
	input = []string{fmt.Sprintf(`iifname %s tcp dport %d counter accept comment "fwos:captive"`, zs, config.CaptivePort)}
	return nat, input, forward
}
