package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"fwos/internal/config"
)

type ospfNeighbor struct {
	ID, State, Address, Interface string
	Up                            time.Duration
}

type bgpPeer struct {
	Address, State, Desc string
	RemoteAS             uint32
	Received, Sent       int
	Uptime               string
	Family               string
}

// vtysh runs one FRR show command (replaced in tests). FRR's own message
// ("bgpd is not running", ...) comes back in the error.
var vtysh = func(cmd string) ([]byte, error) {
	var stderr strings.Builder
	c := exec.Command("vtysh", "-c", cmd)
	c.Stderr = &stderr
	out, err := c.Output()
	if msg := strings.TrimSpace(stderr.String()); err != nil && msg != "" {
		err = errors.New(msg)
	}
	return out, err
}

// routingStatus asks FRR only about the protocols that are configured:
// vtysh fails for a daemon that is not running.
func routingStatus(rt config.Routing) (ospf []ospfNeighbor, bgp []bgpPeer, err error) {
	var errs []error
	if rt.OSPF.Enabled {
		ospf, err = ospfNeighbors()
		errs = append(errs, err)
	}
	if rt.BGP.ASN != 0 {
		bgp, err = bgpPeers()
		errs = append(errs, err)
	}
	return ospf, bgp, errors.Join(errs...)
}

func ospfNeighbors() ([]ospfNeighbor, error) {
	out, err := vtysh("show ip ospf neighbor json")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Neighbors map[string][]struct {
			NbrState string `json:"nbrState"`
			Address  string `json:"ifaceAddress"`
			Iface    string `json:"ifaceName"`
			UpTimeMs int64  `json:"upTimeInMsec"`
		} `json:"neighbors"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	var res []ospfNeighbor
	for id, list := range doc.Neighbors {
		for _, n := range list {
			iface, _, _ := strings.Cut(n.Iface, ":")
			res = append(res, ospfNeighbor{ID: id, State: n.NbrState, Address: n.Address, Interface: iface, Up: time.Duration(n.UpTimeMs) * time.Millisecond})
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].ID < res[j].ID })
	return res, nil
}

func bgpPeers() ([]bgpPeer, error) {
	out, err := vtysh("show bgp summary json")
	if err != nil {
		return nil, err
	}
	var doc map[string]struct {
		Peers map[string]struct {
			RemoteAS uint32 `json:"remoteAs"`
			State    string `json:"state"`
			Rcvd     int    `json:"pfxRcd"`
			Sent     int    `json:"pfxSnt"`
			Uptime   string `json:"peerUptime"`
			Desc     string `json:"desc"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	var res []bgpPeer
	for fam, f := range doc {
		for addr, p := range f.Peers {
			res = append(res, bgpPeer{Address: addr, State: p.State, Desc: p.Desc, RemoteAS: p.RemoteAS, Received: p.Rcvd, Sent: p.Sent, Uptime: p.Uptime, Family: fam})
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Address+res[i].Family < res[j].Address+res[j].Family })
	return res, nil
}

func (s *Server) routingPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	data := map[string]any{"RouterID": c.RoutingRouterID(), "Passwords": s.a.BGPPasswords()}
	if run, _ := s.running(); run != nil && run.Routing.Active() {
		ospf, bgp, err := routingStatus(run.Routing)
		data["OSPF"], data["BGP"], data["Live"] = ospf, bgp, true
		data["OSPFStuck"] = slices.ContainsFunc(ospf, func(n ospfNeighbor) bool {
			return strings.HasPrefix(n.State, "ExStart") || strings.HasPrefix(n.State, "Exchange")
		})
		if err != nil {
			data["StatusErr"] = "FRR belum menjawab: " + err.Error() + ". Cek dengan: systemctl status frr; journalctl -u frr"
		}
	}
	ospfIf := map[string]config.OSPFInterface{}
	for _, oi := range c.Routing.OSPF.Interfaces {
		ospfIf[oi.Interface] = oi
	}
	data["OSPFIf"] = ospfIf
	data["MTU"] = linkMTU(c)
	nb := config.BGPNeighbor{}
	if i := slices.IndexFunc(c.Routing.BGP.Neighbors, func(x config.BGPNeighbor) bool { return x.Address == r.URL.Query().Get("neighbor") }); i >= 0 {
		nb = c.Routing.BGP.Neighbors[i]
	}
	data["Neighbor"] = nb
	s.render(w, r, "routing", c, data)
}

// routingSettings saves one step of the page ("part": general, ospf or
// bgp); without a part every field is taken from the form.
func (s *Server) routingSettings(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	part := f("part")
	s.mutate(w, r, "/routing", func(c *config.Config) error {
		rt := &c.Routing
		if part == "" || part == "general" {
			rt.RouterID = strings.TrimSpace(f("router_id"))
		}
		switch part {
		case "general":
			return nil
		case "bgp":
			return routingBGP(rt, f)
		}
		o := &rt.OSPF
		o.Enabled, o.DefaultOriginate = checked(r, "ospf"), checked(r, "default_originate")
		o.Redistribute = formZones(r, "redistribute")
		o.Interfaces = nil
		for _, i := range c.Interfaces {
			if !checked(r, "ospf_"+i.Name) {
				continue
			}
			cost, err := formInt(r, "cost_"+i.Name, 0)
			if err != nil {
				return err
			}
			o.Interfaces = append(o.Interfaces, config.OSPFInterface{Interface: i.Name, Area: strings.TrimSpace(f("area_" + i.Name)),
				Cost: cost, Passive: checked(r, "passive_"+i.Name), MTUIgnore: checked(r, "mtuign_"+i.Name)})
		}
		if part == "ospf" {
			return nil
		}
		return routingBGP(rt, f)
	})
}

// routingBGP takes the local AS and the announced networks from the form.
func routingBGP(rt *config.Routing, f func(string) string) error {
	rt.BGP.ASN = 0
	if asn := strings.TrimSpace(f("asn")); asn != "" {
		n, err := strconv.ParseUint(asn, 10, 32)
		if err != nil {
			return fmt.Errorf("ASN %q bukan angka", asn)
		}
		rt.BGP.ASN = uint32(n)
	}
	rt.BGP.Networks = fields(f("networks"))
	return nil
}

func (s *Server) bgpNeighborSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	addr := strings.TrimSpace(f("address"))
	a, err := netip.ParseAddr(addr)
	if err != nil {
		redirect(w, r, "/routing", "err", "Alamat neighbor bukan IP.")
		return
	}
	addr = a.String()
	if pw := f("password"); pw != "" || checked(r, "no_password") {
		if strings.ContainsAny(pw, " \t\"\\\n") || len(pw) > 80 {
			redirect(w, r, "/routing", "err", "Password BGP: tanpa spasi, tanda kutip atau \\, maksimal 80 karakter.")
			return
		}
		if err := s.a.SetBGPPassword(addr, pw); err != nil {
			redirect(w, r, "/routing", "err", err.Error())
			return
		}
		s.a.RefreshSecrets()
	}
	s.mutate(w, r, "/routing", func(c *config.Config) error {
		as, err := strconv.ParseUint(strings.TrimSpace(f("remote_as")), 10, 32)
		if err != nil {
			return fmt.Errorf("remote AS bukan angka")
		}
		hop, err := formInt(r, "multihop", 0)
		if err != nil {
			return err
		}
		max, err := formInt(r, "max_prefixes", 0)
		if err != nil {
			return err
		}
		n := config.BGPNeighbor{Address: addr, RemoteAS: uint32(as), Description: strings.TrimSpace(f("description")), Multihop: hop,
			MaxPrefixes: max, DefaultOriginate: checked(r, "default_originate"), Disabled: checked(r, "disabled")}
		ns := &c.Routing.BGP.Neighbors
		if i := slices.IndexFunc(*ns, func(x config.BGPNeighbor) bool { return x.Address == addr }); i >= 0 {
			(*ns)[i] = n
		} else {
			*ns = append(*ns, n)
		}
		return nil
	})
}

func (s *Server) bgpNeighborOp(w http.ResponseWriter, r *http.Request) {
	addr, op := r.PathValue("addr"), r.PathValue("op")
	s.mutate(w, r, "/routing", func(c *config.Config) error {
		ns := c.Routing.BGP.Neighbors
		i := slices.IndexFunc(ns, func(x config.BGPNeighbor) bool { return x.Address == addr })
		if i < 0 {
			return fmt.Errorf("neighbor %s tidak ada", addr)
		}
		switch op {
		case "toggle":
			ns[i].Disabled = !ns[i].Disabled
		case "delete":
			c.Routing.BGP.Neighbors = slices.Delete(ns, i, i+1)
			s.a.SetBGPPassword(addr, "")
		default:
			return fmt.Errorf("operasi %q tidak dikenal", op)
		}
		return nil
	})
}

// linkMTU reads each interface's current MTU (shown next to OSPF
// interfaces: a mismatch with the neighbor stops the adjacency).
var linkMTU = func(c *config.Config) map[string]string {
	m := map[string]string{}
	for _, i := range c.Interfaces {
		if b, err := os.ReadFile("/sys/class/net/" + i.Device() + "/mtu"); err == nil {
			m[i.Device()] = strings.TrimSpace(string(b))
		}
	}
	return m
}
