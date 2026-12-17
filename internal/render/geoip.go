package render

import (
	"fmt"
	"net/netip"
	"strings"

	"fwos/internal/config"
)

// GeoFile is the runtime element file of the country sets, written by
// fwos-web into the blocklist include directory.
const GeoFile = "geo.nft"

// geoip declares the country sets (always, so the element file loads) and
// returns the chain filtering new connections by country, plus the
// forward rules for outbound blocking.
func geoip(c *config.Config, w *nftWriter) (chain string, forward []string) {
	for _, f := range families {
		fmt.Fprintf(&w.sets, "\tset geo_%s {\n\t\ttype %s\n\t\tflags interval\n\t\tauto-merge\n\t}\n\n", f.fam, f.typ)
	}
	g := c.GeoIP
	if !g.Active() {
		return "", nil
	}
	a4, a6 := split(c.Exempt(g.Zones, g.Allow))
	w.set("geo_allow_v4", false, append(a4, netip.MustParsePrefix("127.0.0.0/8")))
	w.set("geo_allow_v6", true, append(a6, netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128")))
	var devs []string
	for _, z := range g.Zones {
		devs = append(devs, c.ZoneDevices(z)...)
	}
	zs := devSet(devs)
	var b strings.Builder
	b.WriteString("\tchain geoip {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	for _, f := range families {
		match := "@geo_" + f.fam
		if g.Mode == "allow" {
			match = "!= @geo_" + f.fam
		}
		fmt.Fprintf(&b, "\t\tiifname %s ct state new %s saddr %s %s saddr != @geo_allow_%s counter drop comment \"fwos:geoip-in\"\n",
			zs, f.ip, match, f.ip, f.fam)
		if g.Outbound && g.Mode == "block" {
			forward = append(forward, fmt.Sprintf(`oifname %s ct state new %s daddr @geo_%s %s daddr != @geo_allow_%s counter reject comment "fwos:geoip-out"`,
				zs, f.ip, f.fam, f.ip, f.fam))
		}
	}
	b.WriteString("\t}\n\n")
	return b.String(), forward
}
