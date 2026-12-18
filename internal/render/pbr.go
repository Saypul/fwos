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
	if l := balanceByHost(c); l != "" {
		lines = append(lines, fresh+l)
	}
	restore := "\t\tct mark and 0x0000ff00 != 0x00000000 meta mark set ct mark and 0x0000ff00\n"
	var b strings.Builder
	b.WriteString("\tchain pbr {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	for _, l := range lines {
		b.WriteString("\t\t" + l + "\n")
	}
	b.WriteString(restore + "\t}\n\n")
	b.WriteString("\tchain pbr_out {\n\t\ttype route hook output priority mangle; policy accept;\n" + restore + "\t}\n\n")
	// A connection stays on the gateway its first packet left through, so
	// it is not moved (and broken by the other link's NAT address) when the
	// default route changes as gateways go down and come back.
	b.WriteString("\tchain pbr_pin {\n\t\ttype filter hook postrouting priority mangle; policy accept;\n")
	devs := map[string]int{}
	for _, i := range balanced(c) {
		devs[c.Iface(c.WAN.Gateways[i].Interface).Device()]++
	}
	for _, i := range balanced(c) {
		g := c.WAN.Gateways[i]
		dev := c.Iface(g.Interface).Device()
		hop := ""
		if devs[dev] > 1 {
			hop = "rt ip nexthop " + g.Via + " "
		}
		fmt.Fprintf(&b, "\t\tmeta nfproto ipv4 ct mark and 0x0000ff00 == 0x00000000 oifname \"%s\" %s%s counter comment \"fwos:wan-%s\"\n", dev, hop, set(config.PBRMark(i, false)), g.Name)
	}
	b.WriteString("\t}\n\n")
	return b.String(), nil
}

// balanced returns the indexes of the gateways in use.
func balanced(c *config.Config) []int {
	var out []int
	for i, g := range c.WAN.Gateways {
		if !g.Disabled && c.Iface(g.Interface) != nil {
			out = append(out, i)
		}
	}
	return out
}

// balanceByHost spreads internal addresses over the gateways by weight
// (sticky "host"): a hash of the source address picks the gateway's table.
// Backup gateways are left out: their traffic comes from the default
// route once no other gateway is up. Only the packet mark is set; pbr_pin
// records the gateway actually used, which is another one while the
// picked gateway is down.
func balanceByHost(c *config.Config) string {
	var gws []int
	for _, i := range balanced(c) {
		if !c.WAN.Gateways[i].Backup {
			gws = append(gws, i)
		}
	}
	if c.WAN.Mode != "balance" || c.WAN.Sticky != "host" || len(gws) < 2 {
		return ""
	}
	total := 0
	for _, i := range gws {
		total += c.WAN.Gateways[i].Weight
	}
	var elems []string
	from := 0
	for _, i := range gws {
		to := from + c.WAN.Gateways[i].Weight - 1
		r := fmt.Sprint(from)
		if to > from {
			r = fmt.Sprintf("%d-%d", from, to)
		}
		elems = append(elems, fmt.Sprintf("%s : 0x%08x", r, config.PBRMark(i, false)))
		from = to + 1
	}
	return fmt.Sprintf(`meta nfproto ipv4 meta mark set jhash ip saddr mod %d map { %s } comment "fwos:wan-host"`, total, strings.Join(elems, ", "))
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
