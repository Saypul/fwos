package web

import (
	"bufio"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"fwos/internal/config"
	"fwos/internal/ovpn"
)

type ovpnSession struct {
	Name, Real, Virtual, Since string
	RxBytes, TxBytes           string
}

// ovpnSessions reads the server's status file (status-version 2).
func ovpnSessions(path string) map[string]ovpnSession {
	out := map[string]ovpnSession{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ",")
		if len(p) >= 8 && p[0] == "CLIENT_LIST" {
			out[p[1]] = ovpnSession{Name: p[1], Real: p[2], Virtual: p[3], RxBytes: p[5], TxBytes: p[6], Since: p[7]}
		}
	}
	return out
}

func (s *Server) ovpnPKI() ovpn.PKI { return ovpn.PKI{Dir: filepath.Join(s.a.StateDir(), "openvpn")} }

func (s *Server) openvpnPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "openvpn", c, map[string]any{"Sessions": ovpnSessions(filepath.Join(s.a.Root, "run/fwos-openvpn.status")),
		"Issued": s.ovpnPKI().Clients(), "Counters": ruleCounters()})
}

func (s *Server) openvpnSettings(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/openvpn", func(c *config.Config) error {
		o := &c.OpenVPN
		port, err := formInt(r, "port", o.Port)
		if err != nil {
			return err
		}
		o.Enabled, o.Port, o.Proto = checked(r, "enabled"), port, f("proto")
		o.Network, o.Endpoint = strings.TrimSpace(f("network")), strings.TrimSpace(f("endpoint"))
		o.ListenZones, o.Routes, o.DNS = formZones(r, "listen_zones"), fields(f("routes")), fields(f("dns"))
		o.FullTunnel = checked(r, "full_tunnel")
		return nil
	})
}

func (s *Server) openvpnClient(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	name := strings.ToLower(strings.TrimSpace(f("name")))
	s.mutate(w, r, "/openvpn", func(c *config.Config) error {
		i := slices.IndexFunc(c.OpenVPN.Clients, func(x config.OVPNClient) bool { return x.Name == name })
		switch f("op") {
		case "add":
			if i >= 0 {
				return fmt.Errorf("klien %s sudah ada", name)
			}
			c.OpenVPN.Clients = append(c.OpenVPN.Clients, config.OVPNClient{Name: name, Comment: strings.TrimSpace(f("comment"))})
		case "toggle":
			if i < 0 {
				return fmt.Errorf("klien %s tidak ada", name)
			}
			c.OpenVPN.Clients[i].Disabled = !c.OpenVPN.Clients[i].Disabled
		case "edit":
			// The name is the certificate's: only the comment changes.
			if i < 0 {
				return fmt.Errorf("klien %s tidak ada", name)
			}
			c.OpenVPN.Clients[i].Comment = strings.TrimSpace(f("comment"))
		case "delete":
			if i < 0 {
				return fmt.Errorf("klien %s tidak ada", name)
			}
			c.OpenVPN.Clients = slices.Delete(c.OpenVPN.Clients, i, i+1)
		default:
			return fmt.Errorf("operasi tidak dikenal")
		}
		return nil
	})
}

// openvpnDownload serves a client's .ovpn (issued at apply).
func (s *Server) openvpnDownload(w http.ResponseWriter, r *http.Request) {
	c, err := s.running()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	name := r.PathValue("name")
	if !slices.ContainsFunc(c.OpenVPN.Clients, func(x config.OVPNClient) bool { return x.Name == name && !x.Disabled }) {
		redirect(w, r, "/openvpn", "err", "Klien "+name+" belum aktif di konfigurasi yang berjalan: Terapkan dulu.")
		return
	}
	b, err := s.ovpnPKI().ClientConfig(name, c.OpenVPN.Endpoint, c.OpenVPN.Port, c.OpenVPN.Proto)
	if err != nil {
		redirect(w, r, "/openvpn", "err", err.Error())
		return
	}
	s.emit("login", "info", "", "Profil OpenVPN diunduh: "+name, "Oleh "+who(r)+".")
	attach(w, c.System.Hostname+"-"+name+".ovpn", "application/x-openvpn-profile", b)
}
