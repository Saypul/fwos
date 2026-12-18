package web

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"fwos/internal/config"
)

// Settings forms for the parts of config.yaml that are not lists of
// things: management access, blocklist, WireGuard server and IDS. Each
// edits the candidate like the YAML editor does.

// formInt parses an optional number field; empty keeps cur.
func formInt(r *http.Request, name string, cur int) (int, error) {
	v := strings.TrimSpace(r.PostFormValue(name))
	if v == "" {
		return cur, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s: %q bukan angka", name, v)
	}
	return n, nil
}

// formZones returns the checked zone boxes named name.
func formZones(r *http.Request, name string) []string {
	r.PostFormValue(name) // parses the form
	var out []string
	for _, z := range r.PostForm[name] {
		if z = strings.TrimSpace(z); z != "" && !slices.Contains(out, z) {
			out = append(out, z)
		}
	}
	return out
}

// lines splits a textarea into its non-empty trimmed lines.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func checked(r *http.Request, name string) bool { return r.PostFormValue(name) == "on" }

func (s *Server) managementSave(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/network", func(c *config.Config) error {
		port, err := formInt(r, "web_port", c.Management.WebPort)
		if err != nil {
			return err
		}
		c.Management.Allow = fields(r.PostFormValue("allow"))
		c.Management.SSH = checked(r, "ssh")
		c.Management.WebPort = port
		// Only admins decide whether accounts need a second factor.
		if sess := sessionOf(r); sess != nil && sess.role == "admin" {
			c.Management.Require2FA = checked(r, "require_2fa")
		}
		return nil
	})
}

func (s *Server) blocklistSettings(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/blocklist", func(c *config.Config) error {
		b := &c.Blocklist
		var err error
		if b.UpdateHours, err = formInt(r, "update_hours", b.UpdateHours); err != nil {
			return err
		}
		if b.Auto.Threshold, err = formInt(r, "threshold", b.Auto.Threshold); err != nil {
			return err
		}
		if b.Auto.BanMinutes, err = formInt(r, "ban_minutes", b.Auto.BanMinutes); err != nil {
			return err
		}
		b.Zones = formZones(r, "zones")
		b.Outbound = checked(r, "outbound")
		b.BlockPage = checked(r, "block_page")
		b.Auto.Enabled = checked(r, "auto")
		b.Allow = fields(r.PostFormValue("allow"))
		return nil
	})
}

func (s *Server) feedSave(w http.ResponseWriter, r *http.Request) {
	name, u := strings.TrimSpace(r.PostFormValue("name")), strings.TrimSpace(r.PostFormValue("url"))
	s.mutate(w, r, "/blocklist", func(c *config.Config) error {
		if name == "" || u == "" {
			return fmt.Errorf("nama dan URL feed wajib diisi")
		}
		if orig := r.PostFormValue("orig"); orig != "" {
			i := slices.IndexFunc(c.Blocklist.Feeds, func(f config.Feed) bool { return f.Name == orig })
			if i < 0 {
				return fmt.Errorf("feed %q tidak ada", orig)
			}
			if name != orig && slices.ContainsFunc(c.Blocklist.Feeds, func(f config.Feed) bool { return f.Name == name }) {
				return fmt.Errorf("feed %q sudah ada", name)
			}
			c.Blocklist.Feeds[i].Name, c.Blocklist.Feeds[i].URL = name, u
			return nil
		}
		if slices.ContainsFunc(c.Blocklist.Feeds, func(f config.Feed) bool { return f.Name == name }) {
			return fmt.Errorf("feed %q sudah ada", name)
		}
		c.Blocklist.Feeds = append(c.Blocklist.Feeds, config.Feed{Name: name, URL: u})
		return nil
	})
}

func (s *Server) feedOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	s.mutate(w, r, "/blocklist", func(c *config.Config) error {
		i := slices.IndexFunc(c.Blocklist.Feeds, func(f config.Feed) bool { return f.Name == name })
		if i < 0 {
			return fmt.Errorf("feed %q tidak ada", name)
		}
		switch op {
		case "toggle":
			c.Blocklist.Feeds[i].Disabled = !c.Blocklist.Feeds[i].Disabled
		case "delete":
			c.Blocklist.Feeds = slices.Delete(c.Blocklist.Feeds, i, i+1)
		default:
			return fmt.Errorf("operasi %q tidak dikenal", op)
		}
		return nil
	})
}

func (s *Server) wireguardSettings(w http.ResponseWriter, r *http.Request) {
	s.mutateMsg(w, r, "/wireguard", func(c *config.Config) (string, error) {
		g := &c.WireGuard
		var err error
		if g.ListenPort, err = formInt(r, "listen_port", g.ListenPort); err != nil {
			return "", err
		}
		if g.MTU, err = formInt(r, "mtu", g.MTU); err != nil {
			return "", err
		}
		g.Enabled = checked(r, "enabled")
		g.ListenZones = formZones(r, "listen_zones")
		g.Addresses = fields(r.PostFormValue("addresses"))
		g.Endpoint = strings.TrimSpace(r.PostFormValue("endpoint"))
		g.ClientDNS = fields(r.PostFormValue("client_dns"))
		g.ClientAllowedIPs = fields(r.PostFormValue("client_allowed_ips"))
		g.AllowManagement = checked(r, "allow_management")
		// The endpoint's port is the listen port unless one is given.
		if g.Endpoint != "" && !strings.Contains(strings.TrimPrefix(g.Endpoint, "["), ":") {
			g.Endpoint += ":" + strconv.Itoa(g.ListenPort)
		}
		if g.Enabled && len(g.Addresses) == 0 {
			p, ok := freeTunnelNet(c)
			if !ok {
				return "", fmt.Errorf("isi alamat tunnel server (CIDR, mis. 10.97.0.1/24)")
			}
			g.Addresses = []string{p.String()}
			return "Alamat tunnel diisi otomatis: " + p.String() + ".", nil
		}
		return "", nil
	})
}

// freeTunnelNet picks a /24 for a VPN's own addresses (the server's
// address in it) that overlaps no interface, route or other VPN network.
func freeTunnelNet(c *config.Config) (netip.Prefix, bool) {
	var used []netip.Prefix
	add := func(s string) {
		if p, err := netip.ParsePrefix(s); err == nil {
			used = append(used, p.Masked())
		}
	}
	for _, i := range c.Interfaces {
		for _, a := range i.Addresses {
			add(a)
		}
	}
	for _, rt := range c.Routes {
		if p, err := netip.ParsePrefix(rt.To); err == nil && p.Bits() > 0 {
			used = append(used, p.Masked())
		}
	}
	add(c.OpenVPN.Network)
	for _, t := range c.IPsec.Tunnels {
		for _, s := range append(append([]string{}, t.LocalSubnets...), t.RemoteSubnets...) {
			add(s)
		}
	}
	for third := 97; third > 60; third-- {
		p := netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/24", third))
		if !slices.ContainsFunc(used, p.Overlaps) {
			return netip.PrefixFrom(p.Addr().Next(), 24), true
		}
	}
	return netip.Prefix{}, false
}

func (s *Server) idsSettings(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/ids", func(c *config.Config) error {
		d := &c.IDS
		var err error
		if d.Threads, err = formInt(r, "threads", d.Threads); err != nil {
			return err
		}
		if d.UpdateHours, err = formInt(r, "update_hours", d.UpdateHours); err != nil {
			return err
		}
		d.Enabled = checked(r, "enabled")
		d.Mode = r.PostFormValue("mode")
		d.Zones = formZones(r, "zones")
		d.HomeNet = fields(r.PostFormValue("home_net"))
		d.Drop = lines(r.PostFormValue("drop"))
		return nil
	})
}
