package web

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"fwos/internal/fleet"
)

func (s *Server) fleetLoop() {
	s.fleet.OnChange = func(d fleet.Device, st fleet.Status) {
		if st.Online {
			s.emit("fleet", "info", "fleet:"+d.Name, "Perangkat "+d.Name+" online lagi", d.URL)
		} else {
			s.emit("fleet", "critical", "fleet:"+d.Name, "Perangkat "+d.Name+" tidak bisa dihubungi", st.Error)
		}
	}
	s.fleet.Loop(context.Background(), time.Minute)
}

func (s *Server) fleetPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	devs, st := s.fleet.Devices()
	online, updates, attention := 0, 0, 0
	for _, d := range devs {
		x := st[d.Name]
		if x.Online {
			online++
		}
		if x.Update != "" {
			updates++
		}
		if !x.Online || len(x.WANDown) > 0 || x.Pending {
			attention++
		}
	}
	s.render(w, r, "fleet", c, map[string]any{"Devices": devs, "Status": st, "Online": online, "Updates": updates, "Attention": attention})
}

func (s *Server) fleetAdd(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	dev := fleet.Device{Name: strings.TrimSpace(f("name")), URL: f("url"), Token: strings.TrimSpace(f("token"))}
	if orig := f("orig"); orig != "" {
		d, st, err := s.fleet.Update(ctx, orig, dev)
		if err != nil {
			redirect(w, r, "/fleet", "err", err.Error())
			return
		}
		s.emit("fleet", "info", "", "Perangkat "+d.Name+" diubah", "Oleh "+who(r)+"; sidik jari sertifikat "+d.Fingerprint)
		redirect(w, r, "/fleet", "msg", fmt.Sprintf("%s (%s, versi %s) disimpan. Sidik jari sertifikat: %s", d.Name, st.Hostname, st.Version, d.Fingerprint))
		return
	}
	st, err := s.fleet.Add(ctx, dev)
	if err != nil {
		redirect(w, r, "/fleet", "err", err.Error())
		return
	}
	d, _ := s.fleet.Device(strings.TrimSpace(f("name")))
	s.emit("fleet", "info", "", "Perangkat "+d.Name+" ditambahkan", "Oleh "+who(r)+"; sidik jari sertifikat "+d.Fingerprint)
	redirect(w, r, "/fleet", "msg", fmt.Sprintf("%s (%s, versi %s) ditambahkan. Sidik jari sertifikat yang dipin: %s — cocokkan dengan Sistem → Update di perangkat itu.",
		d.Name, st.Hostname, st.Version, d.Fingerprint))
}

func (s *Server) fleetOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	d, ok := s.fleet.Device(name)
	if !ok {
		redirect(w, r, "/fleet", "err", "Perangkat tidak ada.")
		return
	}
	switch op {
	case "delete":
		if err := s.fleet.Remove(name); err != nil {
			redirect(w, r, "/fleet", "err", err.Error())
			return
		}
		redirect(w, r, "/fleet", "msg", name+" dihapus dari daftar.")
	case "repin":
		fp, err := s.fleet.Repin(ctx, name)
		if err != nil {
			redirect(w, r, "/fleet", "err", err.Error())
			return
		}
		s.emit("fleet", "warning", "", "Sertifikat "+name+" dipin ulang", "Oleh "+who(r)+"; sidik jari baru "+fp)
		redirect(w, r, "/fleet", "msg", "Sertifikat "+name+" dipin ulang: "+fp)
	case "config":
		var b []byte
		if err := fleet.Call(ctx, d, "GET", "/api/v1/config?source=running", nil, &b); err != nil {
			redirect(w, r, "/fleet", "err", name+": "+err.Error())
			return
		}
		attach(w, filepath.Base(name)+"-config-"+time.Now().Format("20060102")+".yaml", "application/yaml", b)
	default:
		redirect(w, r, "/fleet", "err", "Operasi tidak dikenal.")
	}
}

// fleetBlock blocks an address on every device.
func (s *Server) fleetBlock(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	addr, dur, note := strings.TrimSpace(f("addr")), strings.TrimSpace(f("duration")), strings.TrimSpace(f("comment"))
	if addr == "" {
		redirect(w, r, "/fleet", "err", "Isi alamat yang diblokir.")
		return
	}
	note = strings.TrimSpace(note + " (dari " + who(r) + " lewat manajemen terpusat)")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := s.fleet.Each(ctx, func(ctx context.Context, d fleet.Device) (string, error) {
		return "", fleet.Call(ctx, d, "POST", "/api/v1/blocklist", map[string]string{"addr": addr, "duration": dur, "comment": note}, nil)
	})
	var ok, bad []string
	for _, x := range res {
		if x.Err != nil {
			bad = append(bad, x.Device+" ("+x.Err.Error()+")")
		} else {
			ok = append(ok, x.Device)
		}
	}
	if local := checked(r, "local"); local {
		d, _ := time.ParseDuration(dur)
		if _, err := s.addBlockFor(ctx, addr, note, d); err != nil {
			bad = append(bad, "firewall ini ("+err.Error()+")")
		} else {
			ok = append(ok, "firewall ini")
		}
	}
	s.emit("fleet", "info", "", "Blokir "+addr+" di "+fmt.Sprint(len(ok))+" perangkat", "Oleh "+who(r))
	if len(bad) > 0 {
		redirect(w, r, "/fleet", "err", fmt.Sprintf("%s diblokir di %d perangkat; gagal di: %s", addr, len(ok), strings.Join(bad, "; ")))
		return
	}
	redirect(w, r, "/fleet", "msg", fmt.Sprintf("%s diblokir di: %s.", addr, strings.Join(ok, ", ")))
}
