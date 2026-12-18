package render

import (
	"fmt"
	"strings"

	"fwos/internal/config"
)

// pbr marks connections for policy-based routing (see config.PBRTable):
// new connections arriving from a gateway are answered through it, policy
// matches go out of their gateway; the mark is copied to every packet of
// the connection, also to the firewall's own replies.
func pbr(c *config.Config, w *nftWriter) (string, error) {
	if !c.WAN.Active() {
		return "", nil
	}
	set := func(m uint32) string {
		return fmt.Sprintf("ct mark set ct mark and 0x%08x or 0x%08x", ^uint32(config.PBRMask), m)
	}
	const fresh = "ct state new ct mark and 0x0000ff00 == 0x00000000 "
	var lines []string
	for i, g := range c.WAN.Gateways {
		if g.Disabled {
			continue
		}
		if iface := c.Iface(g.Interface); iface != nil {
			lines = append(lines, fmt.Sprintf(`%siifname "%s" %s comment "fwos:pbr-in-%s"`, fresh, iface.Device(), set(config.PBRMark(i, false)), g.Name))
		}
	}
	for n, p := range c.WAN.Policies {
		gi := c.WAN.GatewayIndex(p.Gateway)
		if p.Disabled || gi < 0 || c.WAN.Gateways[gi].Disabled {
			continue
		}
		r := config.Rule{ID: fmt.Sprintf("pbr%d", n), From: p.From, Src: p.Src, Dst: p.Dst, Proto: p.Proto, Ports: p.Ports,
			Action: set(config.PBRMark(gi, p.Strict))}
		rl, err := ruleLines(c, w, r)
		if err != nil {
			return "", fmt.Errorf("wan policy %s: %w", p.Name, err)
		}
		for _, l := range rl {
			l = strings.Replace(l, `comment "fwos:`+r.ID+`"`, `comment "fwos:pbr-`+p.Name+`"`, 1)
			lines = append(lines, fresh+l)
		}
	}
	restore := "\t\tct mark and 0x0000ff00 != 0x00000000 meta mark set ct mark and 0x0000ff00\n"
	var b strings.Builder
	b.WriteString("\tchain pbr {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	for _, l := range lines {
		b.WriteString("\t\t" + l + "\n")
	}
	b.WriteString(restore + "\t}\n\n")
	b.WriteString("\tchain pbr_out {\n\t\ttype route hook output priority mangle; policy accept;\n" + restore + "\t}\n\n")
	return b.String(), nil
}

// pbrNetworkd returns the routes and rules of gateway i for its .network
// file; the first gateway also carries the rule that keeps connected and
// static routes ahead of the policy tables.
func pbrNetworkd(c *config.Config, i int) string {
	g := c.WAN.Gateways[i]
	if g.Disabled {
		return ""
	}
	var b strings.Builder
	if i == firstGateway(c) {
		b.WriteString("\n[RoutingPolicyRule]\nTable=main\nSuppressPrefixLength=0\nPriority=900\n")
	}
	for _, strict := range []bool{false, true} {
		table := config.PBRTable + i
		if strict {
			table = config.PBRStrictTable + i
		}
		fmt.Fprintf(&b, "\n[Route]\nDestination=0.0.0.0/0\nGateway=%s\nTable=%d\n", g.Via, table)
		fmt.Fprintf(&b, "\n[RoutingPolicyRule]\nFirewallMark=0x%x/0x%x\nTable=%d\nPriority=%d\n", config.PBRMark(i, strict), config.PBRMask, table, 1000+table)
	}
	return b.String()
}

func firstGateway(c *config.Config) int {
	for i, g := range c.WAN.Gateways {
		if !g.Disabled && c.Iface(g.Interface) != nil {
			return i
		}
	}
	return -1
}
