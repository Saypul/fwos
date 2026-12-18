package web

import (
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"slices"
	"strings"

	"fwos/internal/config"
)

type ipsecSA struct {
	IKE, Child        string // state, e.g. ESTABLISHED / INSTALLED
	BytesIn, BytesOut string
}

// ipsecStatus parses swanctl --list-sas per connection name.
func ipsecStatus() map[string]ipsecSA {
	out := map[string]ipsecSA{}
	b, err := exec.Command("swanctl", "--list-sas").Output()
	if err != nil {
		return out
	}
	cur := ""
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		name, rest, ok := strings.Cut(t, ": #")
		switch {
		case ok && !strings.HasPrefix(l, " "):
			cur = name
			sa := out[cur]
			if f := strings.Split(rest, ", "); len(f) > 1 {
				sa.IKE = f[1]
			}
			out[cur] = sa
		case ok && cur != "":
			sa := out[cur]
			if f := strings.Split(rest, ", "); len(f) > 2 {
				sa.Child = f[2]
			}
			out[cur] = sa
		case strings.HasPrefix(t, "in ") && cur != "":
			sa := out[cur]
			if f := strings.Split(t, ", "); len(f) > 1 {
				sa.BytesIn = f[1]
			}
			out[cur] = sa
		case strings.HasPrefix(t, "out ") && cur != "":
			sa := out[cur]
			if f := strings.Split(t, ", "); len(f) > 1 {
				sa.BytesOut = f[1]
			}
			out[cur] = sa
		}
	}
	return out
}

func (s *Server) ipsecPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	status := map[string]ipsecSA{}
	if s.a.Root == "/" {
		status = ipsecStatus()
	}
	edit := config.IPsecTunnel{Version: 2, Zone: "ipsec"}
	if i := slices.IndexFunc(c.IPsec.Tunnels, func(t config.IPsecTunnel) bool { return t.Name == r.URL.Query().Get("edit") }); i >= 0 {
		edit = c.IPsec.Tunnels[i]
	}
	psk := s.a.IPsecPSK()
	has := map[string]bool{}
	for k := range psk {
		has[k] = true
	}
	var wanAddr string
	for _, i := range c.Interfaces {
		if slices.Contains(c.DDoS.Zones, i.Zone) || slices.Contains(c.Blocklist.Zones, i.Zone) {
			if p, ok := i.Addr4(); ok {
				wanAddr = p.Addr().String()
				break
			}
		}
	}
	s.render(w, r, "ipsec", c, map[string]any{"Status": status, "Edit": edit, "HasPSK": has, "Devices": ipsecDevices(c), "WanAddr": wanAddr})
}

func ipsecDevices(c *config.Config) map[string]string {
	m := map[string]string{}
	for i, t := range c.IPsec.Tunnels {
		m[t.Name] = config.IPsecDevice(i)
	}
	return m
}

func (s *Server) ipsecSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	name := strings.TrimSpace(f("name"))
	if key := f("psk"); key != "" {
		if err := s.a.SetIPsecPSK(name, key); err != nil {
			redirect(w, r, "/ipsec", "err", err.Error())
			return
		}
		// A tunnel already running picks up its new key now.
		if err := s.a.RefreshSecrets(); err != nil {
			log.Printf("ipsec: reload keys: %v", err)
		}
	}
	s.mutate(w, r, "/ipsec", func(c *config.Config) error {
		ver, err := formInt(r, "version", 2)
		if err != nil {
			return err
		}
		t := config.IPsecTunnel{Name: name, Remote: strings.TrimSpace(f("remote")), Local: strings.TrimSpace(f("local")),
			LocalID: strings.TrimSpace(f("local_id")), RemoteID: strings.TrimSpace(f("remote_id")), LocalSubnets: fields(f("local_subnets")),
			RemoteSubnets: fields(f("remote_subnets")), Zone: strings.TrimSpace(f("zone")), Version: ver, Proposals: strings.TrimSpace(f("proposals")),
			ESPProposals: strings.TrimSpace(f("esp_proposals")), Passive: checked(r, "passive"), Disabled: checked(r, "disabled"),
			Comment: strings.TrimSpace(f("comment"))}
		if _, ok := s.a.IPsecPSK()[name]; !ok {
			return fmt.Errorf("isi pre-shared key untuk tunnel baru")
		}
		orig := f("orig")
		if i := slices.IndexFunc(c.IPsec.Tunnels, func(x config.IPsecTunnel) bool { return x.Name == orig }); orig != "" && i >= 0 {
			c.IPsec.Tunnels[i] = t
		} else {
			c.IPsec.Tunnels = append(c.IPsec.Tunnels, t)
		}
		c.ApplyDefaults()
		return nil
	})
}

func (s *Server) ipsecOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	switch op {
	case "up", "down":
		args := []string{"--initiate", "--child", name}
		if op == "down" {
			args = []string{"--terminate", "--ike", name}
		}
		if err := s.a.Run("swanctl", args...); err != nil {
			redirect(w, r, "/ipsec", "err", err.Error())
			return
		}
		redirect(w, r, "/ipsec", "msg", map[string]string{"up": "Tunnel " + name + " disambungkan.", "down": "Tunnel " + name + " diputus."}[op])
		return
	}
	s.mutate(w, r, "/ipsec", func(c *config.Config) error {
		i := slices.IndexFunc(c.IPsec.Tunnels, func(x config.IPsecTunnel) bool { return x.Name == name })
		if i < 0 {
			return fmt.Errorf("tunnel %s tidak ada", name)
		}
		switch op {
		case "toggle":
			c.IPsec.Tunnels[i].Disabled = !c.IPsec.Tunnels[i].Disabled
		case "delete":
			c.IPsec.Tunnels = slices.Delete(c.IPsec.Tunnels, i, i+1)
			s.a.SetIPsecPSK(name, "")
		default:
			return fmt.Errorf("operasi tidak dikenal")
		}
		return nil
	})
}
