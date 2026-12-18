package web

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"fwos/internal/config"
	"fwos/internal/netinfo"
)

// nic is a physical network device, marked when already configured.
type nic struct {
	netinfo.NIC
	Used bool
}

func detectNICs(c *config.Config) []nic {
	var res []nic
	for _, n := range netinfo.Physical() {
		used := slices.ContainsFunc(c.Interfaces, func(i config.Interface) bool { return i.Dev == n.Dev })
		if m, _ := c.Master(n.Dev); m != "" {
			used = true
		}
		res = append(res, nic{n, used})
	}
	return res
}

type ifaceRow struct {
	config.Interface
	Status ifaceStatus
	Yours  bool // the browser reaches the firewall through this interface
}

type routeRow struct {
	config.Route
	Out string // interface the gateway is reached through
}

func (s *Server) networkPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var yours string
	if ip, err := netip.ParseAddr(clientIP(r)); err == nil {
		if i := c.InterfaceFor(ip.Unmap()); i != nil {
			yours = i.Name
		}
	}
	var devs []string
	for _, i := range c.Interfaces {
		devs = append(devs, i.Device())
	}
	st := interfaceStatus(devs)
	ifaces := make([]ifaceRow, len(c.Interfaces))
	for i, iface := range c.Interfaces {
		ifaces[i] = ifaceRow{iface, st[i], iface.Name == yours}
	}
	routes := make([]routeRow, len(c.Routes))
	for i, rt := range c.Routes {
		routes[i] = routeRow{Route: rt}
		if via, err := netip.ParseAddr(rt.Via); err == nil {
			if out := c.InterfaceFor(via); out != nil {
				routes[i].Out = out.Name + " (" + out.Device() + ")"
			}
		}
	}

	edit := config.Interface{}
	if name := r.URL.Query().Get("edit"); name != "" {
		if i := slices.IndexFunc(c.Interfaces, func(i config.Interface) bool { return i.Name == name }); i >= 0 {
			edit = c.Interfaces[i]
		}
	} else if dev := r.URL.Query().Get("dev"); dev != "" {
		edit.Dev = dev
	}
	editRoute := config.Route{}
	if to := r.URL.Query().Get("route"); to != "" {
		if i := slices.IndexFunc(c.Routes, func(rt config.Route) bool { return rt.To == to }); i >= 0 {
			editRoute = c.Routes[i]
		}
	}
	link, linkFound := linkEdit(c, r)
	// Member choices: detected NICs plus, for a bridge, the bonds; members
	// already configured stay listed even when not detected.
	// Only devices not already taken by an interface or another link.
	free := func(dev string) bool {
		m, _ := c.Master(dev)
		return (m == "" || m == link.Name) &&
			!slices.ContainsFunc(c.Interfaces, func(i config.Interface) bool { return i.Dev == dev })
	}
	var choices []string
	for _, n := range netinfo.Physical() {
		if free(n.Dev) {
			choices = append(choices, n.Dev)
		}
	}
	if link.Kind == "bridge" {
		for _, b := range c.Bonds {
			if free(b.Name) {
				choices = append(choices, b.Name)
			}
		}
	}
	for _, m := range link.Members {
		if !slices.Contains(choices, m) {
			choices = append(choices, m)
		}
	}
	var devs2 []string
	for _, l := range linkRows(c) {
		devs2 = append(devs2, l.Name)
	}
	s.render(w, r, "network", c, map[string]any{
		"Interfaces": ifaces, "Routes": routes, "NICs": detectNICs(c), "Zones": c.Zones(),
		"Edit": edit, "EditRoute": editRoute, "Yours": yours,
		"Links": linkRows(c), "Link": link, "LinkFound": linkFound, "LinkChoices": choices,
		"LinkDevs": devs2, "BondModes": config.BondModes,
	})
}

func (s *Server) interfaceSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	vlan, _ := strconv.Atoi(strings.TrimSpace(f("vlan")))
	mtu, _ := strconv.Atoi(strings.TrimSpace(f("mtu")))
	in := config.Interface{
		Name: strings.TrimSpace(f("name")), Dev: strings.TrimSpace(f("dev")), VLAN: vlan,
		Zone: strings.TrimSpace(f("zone")), Addresses: fields(f("addresses")), MTU: mtu,
	}
	orig := f("orig")
	s.mutateMsg(w, r, "/network", func(c *config.Config) (string, error) {
		if orig == "" {
			c.Interfaces = append(c.Interfaces, in)
			return "", nil
		}
		i := slices.IndexFunc(c.Interfaces, func(x config.Interface) bool { return x.Name == orig })
		if i < 0 {
			return "", fmt.Errorf("interface %s tidak ditemukan", orig)
		}
		old := c.Interfaces[i]
		c.Interfaces[i] = in
		if old.Zone == in.Zone {
			return "", nil
		}
		// Changing the zone of the only interface in it, to a zone nobody
		// uses yet, is a rename: carry rules and other references along.
		others := func(zone string) bool {
			for j, x := range c.Interfaces {
				if j != i && x.Zone == zone {
					return true
				}
			}
			return c.WireGuard.Enabled && c.WireGuard.Zone == zone
		}
		if others(old.Zone) || others(in.Zone) {
			return "", nil
		}
		refs := c.ZoneRefs(old.Zone)
		c.RenameZone(old.Zone, in.Zone)
		if len(refs) == 0 {
			return "", nil
		}
		return fmt.Sprintf("Zona %s diganti nama menjadi %s; %d referensi ikut diperbarui (%s).",
			old.Zone, in.Zone, len(refs), strings.Join(refs, ", ")), nil
	})
}

func (s *Server) interfaceDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("name")
	s.mutate(w, r, "/network", func(c *config.Config) error {
		i := slices.IndexFunc(c.Interfaces, func(x config.Interface) bool { return x.Name == name })
		if i < 0 {
			return fmt.Errorf("interface %s tidak ditemukan", name)
		}
		zone := c.Interfaces[i].Zone
		c.Interfaces = slices.Delete(c.Interfaces, i, i+1)
		if !slices.Contains(c.Zones(), zone) {
			if refs := c.ZoneRefs(zone); len(refs) > 0 {
				return fmt.Errorf("zona %s masih dipakai oleh %s; ubah atau hapus itu dulu", zone, strings.Join(refs, ", "))
			}
		}
		return nil
	})
}

func (s *Server) routeSave(w http.ResponseWriter, r *http.Request) {
	rt := config.Route{To: strings.TrimSpace(r.PostFormValue("to")), Via: strings.TrimSpace(r.PostFormValue("via"))}
	if p, err := config.ParsePrefix(rt.To); err == nil {
		rt.To = p.String()
	}
	orig := r.PostFormValue("orig")
	s.mutate(w, r, "/network", func(c *config.Config) error {
		if i := slices.IndexFunc(c.Routes, func(x config.Route) bool { return x.To == orig }); orig != "" && i >= 0 {
			c.Routes[i] = rt
		} else {
			c.Routes = append(c.Routes, rt)
		}
		return nil
	})
}

func (s *Server) routeDelete(w http.ResponseWriter, r *http.Request) {
	to := r.PostFormValue("to")
	s.mutate(w, r, "/network", func(c *config.Config) error {
		n := len(c.Routes)
		c.Routes = slices.DeleteFunc(c.Routes, func(x config.Route) bool { return x.To == to })
		if len(c.Routes) == n {
			return fmt.Errorf("route %s tidak ditemukan", to)
		}
		return nil
	})
}

func (s *Server) systemSave(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/network", func(c *config.Config) error {
		c.System.Hostname = strings.TrimSpace(r.PostFormValue("hostname"))
		c.System.DNS = fields(r.PostFormValue("dns"))
		return nil
	})
}

// linkRow is a bond or bridge in the panel's table.
type linkRow struct {
	Kind, Name, Mode string
	Members          []string
	STP              bool
	UsedBy           []string // interfaces (and the bridge) that use it
}

func linkRows(c *config.Config) []linkRow {
	usedBy := func(name string) []string {
		var u []string
		for _, i := range c.Interfaces {
			if i.Dev == name {
				u = append(u, i.Name)
			}
		}
		if m, _ := c.Master(name); m != "" {
			u = append(u, m)
		}
		return u
	}
	var rows []linkRow
	for _, b := range c.Bonds {
		rows = append(rows, linkRow{Kind: "bond", Name: b.Name, Mode: b.BondMode(), Members: b.Members, UsedBy: usedBy(b.Name)})
	}
	for _, b := range c.Bridges {
		rows = append(rows, linkRow{Kind: "bridge", Name: b.Name, Members: b.Members, STP: b.STP, UsedBy: usedBy(b.Name)})
	}
	return rows
}

// linkEdit fills the bond/bridge form: an existing one from ?link=, or a
// new one of the kind in ?add=.
func linkEdit(c *config.Config, r *http.Request) (linkRow, bool) {
	q := r.URL.Query()
	for _, l := range linkRows(c) {
		if l.Name == q.Get("link") {
			return l, true
		}
	}
	switch q.Get("add") {
	case "bond":
		return linkRow{Kind: "bond", Name: nextLinkName(c, "bond"), Mode: "802.3ad"}, false
	case "bridge":
		return linkRow{Kind: "bridge", Name: nextLinkName(c, "br")}, false
	}
	return linkRow{}, false
}

func nextLinkName(c *config.Config, prefix string) string {
	for n := 0; ; n++ {
		name := fmt.Sprintf("%s%d", prefix, n)
		if c.Iface(name) == nil && !slices.ContainsFunc(c.Bonds, func(b config.Bond) bool { return b.Name == name }) &&
			!slices.ContainsFunc(c.Bridges, func(b config.Bridge) bool { return b.Name == name }) {
			return name
		}
	}
}

func (s *Server) linkSave(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	f := r.PostFormValue
	kind, name, orig := f("kind"), strings.TrimSpace(f("name")), f("orig")
	var members []string
	for _, m := range r.PostForm["members"] {
		if m = strings.TrimSpace(m); m != "" && !slices.Contains(members, m) {
			members = append(members, m)
		}
	}
	members = append(members, fields(f("members_extra"))...)
	s.mutate(w, r, "/network", func(c *config.Config) error {
		switch kind {
		case "bond":
			mode := f("mode")
			if mode == "802.3ad" {
				mode = ""
			}
			c.Bonds = putNamed(c.Bonds, orig, config.Bond{Name: name, Members: members, Mode: mode}, func(b config.Bond) string { return b.Name })
		case "bridge":
			c.Bridges = putNamed(c.Bridges, orig, config.Bridge{Name: name, Members: members, STP: f("stp") != ""}, func(b config.Bridge) string { return b.Name })
		default:
			return fmt.Errorf("jenis %q tidak dikenal", kind)
		}
		if orig != "" && orig != name {
			// Renamed: interfaces and a bridge that used it follow along.
			for i := range c.Interfaces {
				if c.Interfaces[i].Dev == orig {
					c.Interfaces[i].Dev = name
				}
			}
			for i := range c.Bridges {
				for j, m := range c.Bridges[i].Members {
					if m == orig {
						c.Bridges[i].Members[j] = name
					}
				}
			}
		}
		return nil
	})
}

// putNamed replaces the item called orig in place, or appends v when orig
// is empty or not found.
func putNamed[T any](list []T, orig string, v T, name func(T) string) []T {
	if i := slices.IndexFunc(list, func(x T) bool { return name(x) == orig }); orig != "" && i >= 0 {
		list[i] = v
		return list
	}
	return append(list, v)
}

// removeLink drops a bond or bridge from the config.
func removeLink(c *config.Config, name string) error {
	if i := slices.IndexFunc(c.Bonds, func(b config.Bond) bool { return b.Name == name }); i >= 0 {
		c.Bonds = slices.Delete(c.Bonds, i, i+1)
		return nil
	}
	if i := slices.IndexFunc(c.Bridges, func(b config.Bridge) bool { return b.Name == name }); i >= 0 {
		c.Bridges = slices.Delete(c.Bridges, i, i+1)
		return nil
	}
	return fmt.Errorf("%s tidak ditemukan", name)
}

func (s *Server) linkDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("name")
	s.mutate(w, r, "/network", func(c *config.Config) error {
		for _, l := range linkRows(c) {
			if l.Name == name && len(l.UsedBy) > 0 {
				return fmt.Errorf("%s masih dipakai oleh %s; ubah atau hapus itu dulu", name, strings.Join(l.UsedBy, ", "))
			}
		}
		return removeLink(c, name)
	})
}
