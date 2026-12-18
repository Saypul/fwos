package web

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"fwos/internal/config"
)

func (s *Server) natPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// Forms default to the internet side for forwards and source NAT alike.
	def := ""
	if zs := c.Zones(); len(zs) > 0 {
		def = zs[0]
		for _, z := range append(append([]string{}, c.DDoS.Zones...), c.Blocklist.Zones...) {
			def = z
			break
		}
	}
	fwd := config.PortForward{In: def, Proto: "tcp"}
	if i := slices.IndexFunc(c.NAT.Forwards, func(x config.PortForward) bool { return x.ID == r.URL.Query().Get("fwd") }); i >= 0 {
		fwd = c.NAT.Forwards[i]
	}
	snat := config.SourceNAT{Out: def}
	if i := slices.IndexFunc(c.NAT.Source, func(x config.SourceNAT) bool { return x.ID == r.URL.Query().Get("snat") }); i >= 0 {
		snat = c.NAT.Source[i]
	}
	s.render(w, r, "nat", c, map[string]any{"Counters": ruleCounters(), "Zones": c.Zones(), "Fwd": fwd, "Snat": snat,
		"Protos": []string{"tcp", "udp", "tcp_udp"}})
}

func (s *Server) natForwardSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	fw := config.PortForward{ID: f("id"), In: f("in"), Proto: f("proto"), Port: strings.TrimSpace(f("port")),
		Dst: strings.TrimSpace(f("dst")), Src: fields(f("src")), To: strings.TrimSpace(f("to")), ToPort: strings.TrimSpace(f("to_port")),
		Disabled: checked(r, "disabled"), Comment: strings.TrimSpace(f("comment"))}
	s.mutate(w, r, "/nat", func(c *config.Config) error {
		if i := slices.IndexFunc(c.NAT.Forwards, func(x config.PortForward) bool { return x.ID == fw.ID }); fw.ID != "" && i >= 0 {
			c.NAT.Forwards[i] = fw
			return nil
		}
		fw.ID = config.NewID()
		c.NAT.Forwards = append(c.NAT.Forwards, fw)
		return nil
	})
}

func (s *Server) natSourceSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	sn := config.SourceNAT{ID: f("id"), Out: f("out"), Src: fields(f("src")), To: strings.TrimSpace(f("to")),
		Disabled: checked(r, "disabled"), Comment: strings.TrimSpace(f("comment"))}
	s.mutate(w, r, "/nat", func(c *config.Config) error {
		if i := slices.IndexFunc(c.NAT.Source, func(x config.SourceNAT) bool { return x.ID == sn.ID }); sn.ID != "" && i >= 0 {
			c.NAT.Source[i] = sn
			return nil
		}
		sn.ID = config.NewID()
		c.NAT.Source = append(c.NAT.Source, sn)
		return nil
	})
}

func (s *Server) natOp(w http.ResponseWriter, r *http.Request) {
	kind, id, op := r.PathValue("kind"), r.PathValue("id"), r.PathValue("op")
	s.mutate(w, r, "/nat", func(c *config.Config) error {
		var i int
		switch kind {
		case "forwards":
			i = slices.IndexFunc(c.NAT.Forwards, func(x config.PortForward) bool { return x.ID == id })
		case "source":
			i = slices.IndexFunc(c.NAT.Source, func(x config.SourceNAT) bool { return x.ID == id })
		default:
			return fmt.Errorf("jenis %q tidak dikenal", kind)
		}
		if i < 0 {
			return fmt.Errorf("entri %s tidak ada", id)
		}
		switch {
		case op == "toggle" && kind == "forwards":
			c.NAT.Forwards[i].Disabled = !c.NAT.Forwards[i].Disabled
		case op == "toggle":
			c.NAT.Source[i].Disabled = !c.NAT.Source[i].Disabled
		case op == "delete" && kind == "forwards":
			c.NAT.Forwards = slices.Delete(c.NAT.Forwards, i, i+1)
		case op == "delete":
			c.NAT.Source = slices.Delete(c.NAT.Source, i, i+1)
		default:
			return fmt.Errorf("operasi %q tidak dikenal", op)
		}
		return nil
	})
}

// wanLoop runs the multi-WAN gateway monitor on the running config.
func (s *Server) wanLoop() {
	s.wan.Loop(context.Background())
}

func (s *Server) wanPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	run, _ := s.running()
	if run == nil {
		run = c
	}
	// Static IPv4 default routes are links the monitor does not watch yet.
	type defRoute struct{ Via, Interface string }
	var def []defRoute
	for _, rt := range c.Routes {
		if p, err := config.ParsePrefix(rt.To); err == nil && p.Bits() == 0 && p.Addr().Is4() {
			d := defRoute{Via: rt.Via}
			if via, err := netip.ParseAddr(rt.Via); err == nil {
				if i := c.InterfaceFor(via); i != nil {
					d.Interface = i.Name
				}
			}
			def = append(def, d)
		}
	}
	edit := config.Gateway{Weight: 1}
	if i := slices.IndexFunc(c.WAN.Gateways, func(x config.Gateway) bool { return x.Name == r.URL.Query().Get("edit") }); i >= 0 {
		edit = c.WAN.Gateways[i]
	}
	pol := config.WANPolicy{}
	if i := slices.IndexFunc(c.WAN.Policies, func(x config.WANPolicy) bool { return x.Name == r.URL.Query().Get("policy") }); i >= 0 {
		pol = c.WAN.Policies[i]
	}
	cnt := ruleCounters()
	s.render(w, r, "wan", c, map[string]any{"State": s.wan.Status(), "RunActive": run.WAN.Active(), "DefaultRoutes": def, "Edit": edit,
		"Policy": pol, "Counters": cnt, "Protos": config.Protos, "Load": wanLoad(run, cnt)})
}

// gwLoad is a gateway's part of the traffic: Share is its weight's
// percentage in balance mode, Conns the connections that went out through
// it since the ruleset was loaded.
type gwLoad struct {
	Share, ConnPct int
	Conns          uint64
}

func wanLoad(c *config.Config, cnt map[string]counter) map[string]gwLoad {
	res := map[string]gwLoad{}
	weights, conns := 0, uint64(0)
	for _, g := range c.WAN.Gateways {
		if !g.Disabled {
			if !g.Backup {
				weights += g.Weight
			}
			conns += cnt["wan-"+g.Name].Packets
		}
	}
	for _, g := range c.WAN.Gateways {
		if g.Disabled {
			continue
		}
		l := gwLoad{Conns: cnt["wan-"+g.Name].Packets}
		if c.WAN.Mode == "balance" && weights > 0 && !g.Backup {
			l.Share = (g.Weight*100 + weights/2) / weights
		}
		if conns > 0 {
			l.ConnPct = int((l.Conns*100 + conns/2) / conns)
		}
		res[g.Name] = l
	}
	return res
}

func (s *Server) wanSettings(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/wan", func(c *config.Config) error {
		var err error
		if c.WAN.Interval, err = formInt(r, "interval", c.WAN.Interval); err != nil {
			return err
		}
		if c.WAN.DownAfter, err = formInt(r, "down_after", c.WAN.DownAfter); err != nil {
			return err
		}
		c.WAN.Mode = r.PostFormValue("mode")
		if v := r.PostFormValue("sticky"); v != "" {
			c.WAN.Sticky = v
		}
		return nil
	})
}

func (s *Server) wanGatewaySave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutateMsg(w, r, "/wan", func(c *config.Config) (string, error) {
		prio, err := formInt(r, "priority", 0)
		if err != nil {
			return "", err
		}
		weight, err := formInt(r, "weight", 1)
		if err != nil {
			return "", err
		}
		g := config.Gateway{Name: strings.TrimSpace(f("name")), Interface: f("interface"), Via: strings.TrimSpace(f("via")),
			Monitor: strings.TrimSpace(f("monitor")), Priority: prio, Weight: weight, Backup: checked(r, "backup"), Disabled: checked(r, "disabled")}
		if g.Priority == 0 {
			g.Priority = len(c.WAN.Gateways) + 1
		}
		if orig := f("orig"); orig != "" {
			i := slices.IndexFunc(c.WAN.Gateways, func(x config.Gateway) bool { return x.Name == orig })
			if i < 0 {
				return "", fmt.Errorf("gateway %s tidak ada", orig)
			}
			c.WAN.Gateways[i] = g
			return "", nil
		}
		msg := ""
		// The first gateway takes over the static default route: keep it as
		// a gateway of its own so the existing link stays in use.
		if !c.WAN.Active() {
			var keep []config.Route
			for _, rt := range c.Routes {
				p, err := config.ParsePrefix(rt.To)
				if err != nil || p.Bits() != 0 || !p.Addr().Is4() {
					keep = append(keep, rt)
					continue
				}
				via, _ := netip.ParseAddr(rt.Via)
				if rt.Via == g.Via {
					msg = "Route default lama via " + rt.Via + " sekarang dikelola sebagai gateway " + g.Name + "."
					continue
				}
				iface := c.InterfaceFor(via)
				if iface == nil {
					keep = append(keep, rt)
					continue
				}
				mon := "1.1.1.1"
				if g.Monitor == mon {
					mon = "9.9.9.9"
				}
				c.WAN.Gateways = append(c.WAN.Gateways, config.Gateway{Name: "utama", Interface: iface.Name, Via: rt.Via, Monitor: mon, Priority: 1, Weight: 1})
				if g.Priority <= 1 {
					g.Priority = 2
				}
				msg = "Route default lama via " + rt.Via + " dijadikan gateway \"utama\" (monitor " + mon + ")."
			}
			c.Routes = keep
		}
		c.WAN.Gateways = append(c.WAN.Gateways, g)
		return msg, nil
	})
}

// wanAdopt makes the static default route via the posted address the
// first gateway ("utama"), so a single link is monitored too.
func (s *Server) wanAdopt(w http.ResponseWriter, r *http.Request) {
	via := r.PostFormValue("via")
	s.mutateMsg(w, r, "/wan", func(c *config.Config) (string, error) {
		addr, err := netip.ParseAddr(via)
		if err != nil {
			return "", fmt.Errorf("alamat gateway %q tidak valid", via)
		}
		iface := c.InterfaceFor(addr)
		if iface == nil {
			return "", fmt.Errorf("gateway %s tidak berada di subnet interface mana pun", via)
		}
		found := false
		var keep []config.Route
		for _, rt := range c.Routes {
			if p, err := config.ParsePrefix(rt.To); err == nil && p.Bits() == 0 && p.Addr().Is4() && rt.Via == via {
				found = true
				continue
			}
			keep = append(keep, rt)
		}
		if !found {
			return "", fmt.Errorf("route default via %s tidak ada", via)
		}
		name := "utama"
		for i := 2; c.WAN.GatewayIndex(name) >= 0; i++ {
			name = fmt.Sprintf("utama%d", i)
		}
		c.Routes = keep
		c.WAN.Gateways = append(c.WAN.Gateways, config.Gateway{Name: name, Interface: iface.Name, Via: via, Monitor: "1.1.1.1",
			Priority: len(c.WAN.Gateways) + 1, Weight: 1})
		return "Route default via " + via + " sekarang dipantau sebagai gateway \"" + name + "\" (monitor 1.1.1.1; ubah bila perlu).", nil
	})
}

func (s *Server) wanGatewayOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	s.mutate(w, r, "/wan", func(c *config.Config) error {
		i := slices.IndexFunc(c.WAN.Gateways, func(x config.Gateway) bool { return x.Name == name })
		if i < 0 {
			return fmt.Errorf("gateway %s tidak ada", name)
		}
		switch op {
		case "toggle":
			c.WAN.Gateways[i].Disabled = !c.WAN.Gateways[i].Disabled
		case "delete":
			for _, p := range c.WAN.Policies {
				if p.Gateway == name {
					return fmt.Errorf("gateway %s masih dipakai kebijakan routing %s; ubah atau hapus kebijakannya dulu", name, p.Name)
				}
			}
			g := c.WAN.Gateways[i]
			c.WAN.Gateways = slices.Delete(c.WAN.Gateways, i, i+1)
			// The last gateway gone: its link becomes the plain default route.
			if len(c.WAN.Gateways) == 0 {
				c.Routes = append(c.Routes, config.Route{To: "0.0.0.0/0", Via: g.Via})
			}
		default:
			return fmt.Errorf("operasi %q tidak dikenal", op)
		}
		return nil
	})
}

func (s *Server) wanPolicySave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/wan", func(c *config.Config) error {
		p := config.WANPolicy{Name: strings.TrimSpace(f("name")), From: f("from"), Src: fields(f("src")), Dst: fields(f("dst")),
			Proto: f("proto"), Ports: fields(f("ports")), Gateway: f("gateway"), Strict: checked(r, "strict"), Disabled: checked(r, "disabled")}
		if orig := f("orig"); orig != "" {
			i := slices.IndexFunc(c.WAN.Policies, func(x config.WANPolicy) bool { return x.Name == orig })
			if i < 0 {
				return fmt.Errorf("kebijakan %s tidak ada", orig)
			}
			c.WAN.Policies[i] = p
			return nil
		}
		c.WAN.Policies = append(c.WAN.Policies, p)
		return nil
	})
}

func (s *Server) wanPolicyOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	s.mutate(w, r, "/wan", func(c *config.Config) error {
		ps := c.WAN.Policies
		i := slices.IndexFunc(ps, func(x config.WANPolicy) bool { return x.Name == name })
		if i < 0 {
			return fmt.Errorf("kebijakan %s tidak ada", name)
		}
		switch op {
		case "toggle":
			ps[i].Disabled = !ps[i].Disabled
		case "up":
			if i > 0 {
				ps[i-1], ps[i] = ps[i], ps[i-1]
			}
		case "down":
			if i < len(ps)-1 {
				ps[i+1], ps[i] = ps[i], ps[i+1]
			}
		case "delete":
			c.WAN.Policies = slices.Delete(ps, i, i+1)
		default:
			return fmt.Errorf("operasi %q tidak dikenal", op)
		}
		return nil
	})
}
