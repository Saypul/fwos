package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fwos/internal/config"
	"fwos/internal/hasync"
)

// HAStatePath is written by fwctl ha-notify on every VRRP transition.
const HAStatePath = "/run/fwos/ha-state.json"

type HAState struct {
	State string    `json:"state"` // MASTER | BACKUP | FAULT | STOP
	Time  time.Time `json:"time"`
}

type haSyncState struct {
	mu               sync.Mutex
	sent, received   time.Time
	sendErr, recvErr string
	lastFrom         string
}

func readHAState(path string) HAState {
	var st HAState
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

// haPush sends the running configuration to the secondary (primary only).
func (s *Server) haPush() error {
	c, err := config.Load(s.a.RunningPath())
	if err != nil {
		return err
	}
	h := c.HA
	if !h.Enabled || !h.ConfigSync || h.Role != "primary" {
		return nil
	}
	secret := hasync.LoadSecret(s.a.StateDir())
	if secret == "" {
		return fmt.Errorf("rahasia HA belum diisi")
	}
	cfg, err := os.ReadFile(s.a.RunningPath())
	if err != nil {
		return err
	}
	msg, err := hasync.Pack(s.a.StateDir(), c.System.Hostname, cfg, secret)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		err = hasync.Push(ctx, h.Peer, s.haPeerPort(c), msg)
		cancel()
	}
	s.hasync.mu.Lock()
	s.hasync.sent = time.Now()
	s.hasync.sendErr = ""
	if err != nil {
		s.hasync.sendErr = err.Error()
	}
	s.hasync.mu.Unlock()
	if err != nil {
		s.emit("ha", "warning", "ha-sync", "Sinkronisasi ke node cadangan gagal", err.Error())
	}
	return err
}

// haPeerPort is the panel port the peer listens on (the same as ours).
func (s *Server) haPeerPort(c *config.Config) int {
	if s.haTestPort != 0 {
		return s.haTestPort
	}
	return c.Management.WebPort
}

// haReceive applies a configuration pushed by the primary.
func (s *Server) haReceive(w http.ResponseWriter, r *http.Request) {
	fail := func(code int, msg string) {
		s.hasync.mu.Lock()
		s.hasync.recvErr = msg
		s.hasync.mu.Unlock()
		http.Error(w, msg, code)
	}
	local, err := config.Load(s.a.RunningPath())
	if err != nil {
		fail(409, "node ini belum punya konfigurasi berjalan")
		return
	}
	h := local.HA
	if !h.Enabled || h.Role != "secondary" || !h.ConfigSync {
		fail(403, "node ini bukan secondary dengan config_sync")
		return
	}
	if ip, err := netip.ParseAddr(clientIP(r)); err != nil || ip.Unmap().String() != h.Peer {
		fail(403, "hanya diterima dari peer "+h.Peer)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		fail(400, err.Error())
		return
	}
	p, err := hasync.Unpack(body, hasync.LoadSecret(s.a.StateDir()), time.Now())
	if err != nil {
		fail(403, err.Error())
		return
	}
	tmp, err := os.CreateTemp("", "fwos-hasync-*.yaml")
	if err != nil {
		fail(500, err.Error())
		return
	}
	tmp.Write(p.Config)
	tmp.Close()
	defer os.Remove(tmp.Name())
	incoming, err := config.Load(tmp.Name())
	if err != nil {
		fail(400, err.Error())
		return
	}
	merged := hasync.Merge(local, incoming)
	if err := merged.Validate(); err != nil {
		fail(422, "konfigurasi primary tidak cocok untuk node ini: "+err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for rel, b := range p.Files {
		dst := filepath.Join(s.a.StateDir(), filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(dst), 0o700)
		os.WriteFile(dst, b, 0o600)
	}
	if err := merged.Save(s.a.CandidatePath()); err != nil {
		fail(500, err.Error())
		return
	}
	if err := s.bl.Preserve(func() error { return s.a.ApplyNote(merged, 0, "ha sync dari "+p.From) }); err != nil {
		fail(500, "apply: "+err.Error())
		s.emit("ha", "critical", "ha-recv", "Konfigurasi dari primary gagal diterapkan", err.Error())
		return
	}
	s.hasync.mu.Lock()
	s.hasync.received, s.hasync.recvErr, s.hasync.lastFrom = time.Now(), "", p.From
	s.hasync.mu.Unlock()
	s.emit("ha", "info", "ha-recv", "Konfigurasi diterima dari "+p.From, "Diterapkan di node cadangan.")
	w.Write([]byte("ok\n"))
}

type haView struct {
	State          HAState
	VIPs           map[string]bool // virtual address -> present on this node
	Sent, Received time.Time
	SendErr        string
	RecvErr        string
	From           string
	HasSecret      bool
	Conntrack      string
}

func (s *Server) haPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	v := haView{State: readHAState(s.haStatePath), VIPs: map[string]bool{}, HasSecret: hasync.LoadSecret(s.a.StateDir()) != ""}
	s.hasync.mu.Lock()
	v.Sent, v.Received, v.SendErr, v.RecvErr, v.From = s.hasync.sent, s.hasync.received, s.hasync.sendErr, s.hasync.recvErr, s.hasync.lastFrom
	s.hasync.mu.Unlock()
	if s.a.Root == "/" {
		out, _ := exec.Command("ip", "-o", "-4", "addr", "show").Output()
		for _, vip := range c.HA.Virtual {
			v.VIPs[vip.Address] = strings.Contains(string(out), " "+vip.Address+" ")
		}
		if c.HA.StateSync {
			if b, err := exec.Command("conntrackd", "-C", "/etc/fwos/conntrackd.conf", "-s").CombinedOutput(); err == nil {
				v.Conntrack = string(b)
			}
		}
	}
	s.render(w, r, "ha", c, v)
}

func (s *Server) haSettings(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	if sec := strings.TrimSpace(f("secret")); sec != "" {
		if err := hasync.SaveSecret(s.a.StateDir(), sec); err != nil {
			redirect(w, r, "/ha", "err", err.Error())
			return
		}
	}
	s.mutate(w, r, "/ha", func(c *config.Config) error {
		h := &c.HA
		vrid, err := formInt(r, "vrid", h.VRID)
		if err != nil {
			return err
		}
		h.Enabled, h.Role, h.Peer, h.SyncInterface, h.VRID = checked(r, "enabled"), f("role"), strings.TrimSpace(f("peer")), f("sync_interface"), vrid
		h.ConfigSync, h.StateSync, h.NoPreempt = checked(r, "config_sync"), checked(r, "state_sync"), checked(r, "no_preempt")
		h.Virtual = nil
		for _, i := range c.Interfaces {
			if a := strings.TrimSpace(f("vip_" + i.Name)); a != "" {
				h.Virtual = append(h.Virtual, config.HAVirtual{Interface: i.Name, Address: a})
			}
		}
		return nil
	})
}

func (s *Server) haSyncNow(w http.ResponseWriter, r *http.Request) {
	if err := s.haPush(); err != nil {
		redirect(w, r, "/ha", "err", "Sinkronisasi gagal: "+err.Error())
		return
	}
	redirect(w, r, "/ha", "msg", "Konfigurasi terkirim ke node cadangan.")
}
