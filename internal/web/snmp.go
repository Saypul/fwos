package web

import (
	"net/http"
	"strings"

	"fwos/internal/config"
)

func (s *Server) snmpPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	sec := s.a.SNMPSecret()
	s.render(w, r, "snmp", c, map[string]any{"HasCommunity": sec.Community != "", "HasV3": sec.AuthPass != "" && sec.PrivPass != "",
		"Counters": ruleCounters()})
}

func (s *Server) snmpSave(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	sec := s.a.SNMPSecret()
	switch comm := f("community"); {
	case checked(r, "no_community"):
		sec.Community = ""
	case comm != "":
		if len(comm) < 8 || strings.ContainsAny(comm, " \t\"\\#") {
			redirect(w, r, "/snmp", "err", "Community minimal 8 karakter, tanpa spasi, tanda kutip, \\ atau #.")
			return
		}
		sec.Community = comm
	}
	if ap, pp := f("v3_auth"), f("v3_priv"); ap != "" || pp != "" {
		if len(ap) < 8 || len(pp) < 8 || strings.ContainsAny(ap+pp, "\"\\\n") {
			redirect(w, r, "/snmp", "err", "Password SNMPv3 (auth dan privacy) minimal 8 karakter, tanpa tanda kutip atau \\.")
			return
		}
		sec.AuthPass, sec.PrivPass = ap, pp
	}
	if err := s.a.SetSNMPSecret(sec); err != nil {
		redirect(w, r, "/snmp", "err", err.Error())
		return
	}
	if err := s.a.RefreshSecrets(); err != nil {
		redirect(w, r, "/snmp", "err", "Rahasia tersimpan, tapi snmpd gagal dimuat ulang: "+err.Error())
		return
	}
	s.mutate(w, r, "/snmp", func(c *config.Config) error {
		sn := &c.SNMP
		sn.Zones, sn.Allow = formZones(r, "zones"), fields(f("allow"))
		sn.Location, sn.Contact = strings.TrimSpace(f("location")), strings.TrimSpace(f("contact"))
		sn.V3User, sn.TrapHost = strings.TrimSpace(f("v3_user")), strings.TrimSpace(f("trap_host"))
		return nil
	})
}
