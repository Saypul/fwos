package web

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"rsc.io/qr"

	"fwos/internal/config"
	"fwos/internal/render"
	"fwos/internal/wireguard"
)

// qrSVG renders text as an inline SVG QR code (no external image, so the
// page CSP stays default-src 'self').
func qrSVG(text string) (template.HTML, error) {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return "", err
	}
	const quiet = 4
	n := code.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="qr" viewBox="0 0 %d %d" role="img" aria-label="QR code konfigurasi WireGuard" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n, n, n)
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String()), nil
}

type peerRow struct {
	config.WGPeer
	Status  wireguard.PeerStatus
	Running bool // present in the running config
}

func (s *Server) wireguardPage(w http.ResponseWriter, r *http.Request) {
	cand, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	running, _ := s.running()
	live := wireguard.Status()
	var rows []peerRow
	for _, p := range cand.WireGuard.Peers {
		inRunning := running != nil && slices.ContainsFunc(running.WireGuard.Peers, func(q config.WGPeer) bool {
			return q.PublicKey == p.PublicKey && !q.Disabled
		})
		rows = append(rows, peerRow{p, live[p.PublicKey], inRunning})
	}
	data := map[string]any{"WG": cand.WireGuard, "Peers": rows, "Running": running != nil && running.WireGuard.Enabled}
	if cand.WireGuard.Enabled {
		if key, err := s.a.WGStore().ServerKey(); err == nil {
			data["ServerPub"], _ = wireguard.PublicKey(key)
		}
		if next, err := cand.WireGuard.NextPeerAddress(false); err == nil {
			data["Next"] = next.String()
		}
		data["DefaultAllowed"] = strings.Join(wireguard.ClientAllowedIPs(cand), ", ")
		data["TunnelNets"] = cand.WireGuard.Prefixes()
		data["DNS"] = cand.WireGuard.ClientDNS
		if len(cand.WireGuard.ClientDNS) == 0 {
			data["DNS"] = cand.System.DNS
		}
	}
	s.render(w, r, "wireguard", cand, data)
}

// wireguardAdd creates a peer in the candidate config and, unlike other
// edits, answers with a page instead of a redirect: the generated client
// private key is shown exactly once and never stored.
func (s *Server) wireguardAdd(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	name := strings.TrimSpace(f("name"))
	own := f("mode") == "own"
	full := f("full_tunnel") == "on"
	keepalive, _ := strconv.Atoi(f("keepalive"))

	s.mu.Lock()
	c, peer, clientPriv, psk, err := s.addPeer(name, own, strings.TrimSpace(f("public_key")), fields(f("networks")), keepalive, strings.TrimSpace(f("comment")))
	s.mu.Unlock()
	if err != nil {
		redirect(w, r, "/wireguard", "err", err.Error())
		return
	}
	key, err := s.a.WGStore().ServerKey()
	if err != nil {
		redirect(w, r, "/wireguard", "err", err.Error())
		return
	}
	serverPub, _ := wireguard.PublicKey(key)
	if own {
		clientPriv = "<private key perangkat Anda>"
	}
	conf := wireguard.ClientConf(c, serverPub, peer, clientPriv, psk, full)
	data := map[string]any{"Peer": peer, "Conf": conf, "Own": own, "NoEndpoint": c.WireGuard.Endpoint == ""}
	if !own {
		if svg, err := qrSVG(conf); err == nil {
			data["QR"] = svg
		}
	}
	s.render(w, r, "wg_peer", c, data)
}

func (s *Server) addPeer(name string, own bool, pub string, networks []string, keepalive int, comment string) (*config.Config, config.WGPeer, string, string, error) {
	c, err := s.load()
	if err != nil {
		return nil, config.WGPeer{}, "", "", err
	}
	if !c.WireGuard.Enabled {
		return nil, config.WGPeer{}, "", "", errors.New("WireGuard belum aktif: set wireguard.enabled di Konfigurasi")
	}
	var priv string
	if own {
		if !config.ValidKey(pub) {
			return nil, config.WGPeer{}, "", "", errors.New("public key tidak valid (44 karakter base64 dari aplikasi WireGuard)")
		}
	} else if priv, pub, err = wireguard.GenerateKey(); err != nil {
		return nil, config.WGPeer{}, "", "", err
	}
	addr, err := c.WireGuard.NextPeerAddress(false)
	if err != nil {
		return nil, config.WGPeer{}, "", "", err
	}
	peer := config.WGPeer{Name: name, PublicKey: pub, Address: addr.String(), Networks: networks, Keepalive: keepalive, Comment: comment}
	c.WireGuard.Peers = append(c.WireGuard.Peers, peer)
	if _, err := render.All(c, nil); err != nil {
		return nil, config.WGPeer{}, "", "", err
	}
	psk, err := s.a.WGStore().NewPSK(name)
	if err != nil {
		return nil, config.WGPeer{}, "", "", err
	}
	if err := c.Save(s.a.CandidatePath()); err != nil {
		return nil, config.WGPeer{}, "", "", err
	}
	return c, peer, priv, psk, nil
}

func (s *Server) wireguardPeerOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	s.mutate(w, r, "/wireguard", func(c *config.Config) error {
		i := slices.IndexFunc(c.WireGuard.Peers, func(p config.WGPeer) bool { return p.Name == name })
		if i < 0 {
			return fmt.Errorf("peer %s tidak ditemukan", name)
		}
		switch op {
		case "delete":
			c.WireGuard.Peers = slices.Delete(c.WireGuard.Peers, i, i+1)
		case "toggle":
			c.WireGuard.Peers[i].Disabled = !c.WireGuard.Peers[i].Disabled
		case "edit":
			// Key and tunnel address stay: they identify the device.
			ka, err := formInt(r, "keepalive", 0)
			if err != nil {
				return err
			}
			p := &c.WireGuard.Peers[i]
			p.Networks, p.Keepalive, p.Comment = fields(r.PostFormValue("networks")), ka, strings.TrimSpace(r.PostFormValue("comment"))
		default:
			return fmt.Errorf("operasi %q tidak dikenal", op)
		}
		return nil
	})
}
