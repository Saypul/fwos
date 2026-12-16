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
	s.render(w, r, "network", c, map[string]any{
		"Interfaces": ifaces, "Routes": routes, "NICs": detectNICs(c), "Zones": c.Zones(),
		"Edit": edit, "EditRoute": editRoute, "Yours": yours,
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
