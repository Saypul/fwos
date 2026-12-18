package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"fwos/internal/config"
	"fwos/internal/render"
)

// cakeTin is one priority tin of a CAKE qdisc.
type cakeTin struct {
	Name           string
	Bytes, Packets uint64
	Drops          uint64
	AvgDelayUS     uint64
}

type linkStats struct {
	Interface        string
	Upload, Download []cakeTin
	UpBW, DownBW     uint64 // bits per second
}

var tinNames = []string{"Bulk", "Normal", "Video", "Voice"}

// qdiscStats reads a CAKE qdisc's tins (tc -s -j).
func qdiscStats(dev string) ([]cakeTin, uint64) {
	out, err := exec.Command("tc", "-s", "-j", "qdisc", "show", "dev", dev).Output()
	if err != nil {
		return nil, 0
	}
	var qs []struct {
		Kind    string `json:"kind"`
		Options struct {
			Bandwidth uint64 `json:"bandwidth"` // bytes per second
		} `json:"options"`
		Tins []struct {
			SentBytes   uint64 `json:"sent_bytes"`
			SentPackets uint64 `json:"sent_packets"`
			Drops       uint64 `json:"drops"`
			AvgDelayUS  uint64 `json:"avg_delay_us"`
		} `json:"tins"`
	}
	if json.Unmarshal(out, &qs) != nil {
		return nil, 0
	}
	for _, q := range qs {
		if q.Kind != "cake" {
			continue
		}
		var tins []cakeTin
		for i, t := range q.Tins {
			name := strconv.Itoa(i)
			if i < len(tinNames) {
				name = tinNames[i]
			}
			tins = append(tins, cakeTin{name, t.SentBytes, t.SentPackets, t.Drops, t.AvgDelayUS})
		}
		return tins, q.Options.Bandwidth * 8
	}
	return nil, 0
}

func (s *Server) qosPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	run, _ := s.running()
	if run == nil {
		run = c
	}
	var stats []linkStats
	if s.a.Root == "/" {
		for n, l := range run.QoS.Links {
			if i := run.Iface(l.Interface); i != nil {
				st := linkStats{Interface: l.Interface}
				st.Upload, st.UpBW = qdiscStats(i.Device())
				if l.DownloadMbit > 0 {
					st.Download, st.DownBW = qdiscStats(render.IFB(n))
				}
				stats = append(stats, st)
			}
		}
	}
	editClass := config.QoSClass{Priority: "voice", Proto: "udp"}
	if i := slices.IndexFunc(c.QoS.Classes, func(k config.QoSClass) bool { return k.Name == r.URL.Query().Get("class") }); i >= 0 {
		editClass = c.QoS.Classes[i]
	}
	s.render(w, r, "qos", c, map[string]any{"Stats": stats, "Counters": ruleCounters(), "EditClass": editClass,
		"Priorities": []string{"voice", "video", "normal", "bulk"}, "Protos": []string{"udp", "tcp", "tcp_udp", "any"}})
}

func (s *Server) qosLink(w http.ResponseWriter, r *http.Request) {
	s.mutate(w, r, "/qos", func(c *config.Config) error {
		name, orig := r.PostFormValue("interface"), r.PostFormValue("orig")
		c.QoS.Links = slices.DeleteFunc(c.QoS.Links, func(l config.QoSLink) bool { return l.Interface == name || l.Interface == orig })
		if r.PostFormValue("delete") != "" {
			return nil
		}
		up, err := formInt(r, "upload", 0)
		if err != nil {
			return err
		}
		down, err := formInt(r, "download", 0)
		if err != nil {
			return err
		}
		c.QoS.Links = append(c.QoS.Links, config.QoSLink{Interface: name, UploadMbit: up, DownloadMbit: down})
		return nil
	})
}

func (s *Server) qosClass(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/qos", func(c *config.Config) error {
		name := strings.TrimSpace(f("name"))
		orig := f("orig")
		if orig == "" {
			orig = name
		}
		i := slices.IndexFunc(c.QoS.Classes, func(k config.QoSClass) bool { return k.Name == orig })
		switch f("op") {
		case "delete", "toggle":
			if i < 0 {
				return fmt.Errorf("kelas %s tidak ada", orig)
			}
			if f("op") == "delete" {
				c.QoS.Classes = slices.Delete(c.QoS.Classes, i, i+1)
			} else {
				c.QoS.Classes[i].Disabled = !c.QoS.Classes[i].Disabled
			}
			return nil
		}
		k := config.QoSClass{Name: name, Priority: f("priority"), Proto: f("proto"), Ports: fields(f("ports")), Src: fields(f("src")),
			Dst: fields(f("dst")), Comment: strings.TrimSpace(f("comment"))}
		if k.Proto == "any" {
			k.Proto = ""
		}
		if i >= 0 && f("orig") != "" {
			c.QoS.Classes[i] = k
		} else {
			c.QoS.Classes = append(c.QoS.Classes, k)
		}
		return nil
	})
}

func (s *Server) qosLimit(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	s.mutate(w, r, "/qos", func(c *config.Config) error {
		name := strings.TrimSpace(f("name"))
		i := slices.IndexFunc(c.QoS.Limits, func(l config.QoSLimit) bool { return l.Name == name })
		switch f("op") {
		case "delete":
			if i >= 0 {
				c.QoS.Limits = slices.Delete(c.QoS.Limits, i, i+1)
			}
			return nil
		case "toggle":
			if i >= 0 {
				c.QoS.Limits[i].Disabled = !c.QoS.Limits[i].Disabled
			}
			return nil
		}
		parse := func(k string) (float64, error) {
			v := strings.TrimSpace(strings.ReplaceAll(f(k), ",", "."))
			if v == "" {
				return 0, nil
			}
			return strconv.ParseFloat(v, 64)
		}
		down, err1 := parse("download")
		up, err2 := parse("upload")
		if err1 != nil || err2 != nil {
			return fmt.Errorf("kecepatan harus angka (Mbit)")
		}
		l := config.QoSLimit{Name: name, Addresses: fields(f("addresses")), DownloadMbit: down, UploadMbit: up, PerHost: checked(r, "per_host")}
		if orig := f("orig"); orig != "" && orig != name {
			j := slices.IndexFunc(c.QoS.Limits, func(x config.QoSLimit) bool { return x.Name == orig })
			if i >= 0 || j < 0 {
				return fmt.Errorf("batas %q sudah ada atau %q tidak ada", name, orig)
			}
			i = j
		}
		if i >= 0 {
			l.Disabled = c.QoS.Limits[i].Disabled
			c.QoS.Limits[i] = l
		} else {
			c.QoS.Limits = append(c.QoS.Limits, l)
		}
		return nil
	})
}
