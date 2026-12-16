// Package setup is the first-boot console wizard (`fwctl setup`): it asks
// for the minimum needed to reach the web UI, writes config.yaml and
// applies it.
package setup

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"fwos/internal/apply"
	"fwos/internal/config"
	"fwos/internal/netinfo"
	"fwos/internal/render"
)

// Answers is everything the wizard asks.
type Answers struct {
	UpDev, UpAddr, Gateway     string // towards VyOS (zone core)
	DownDev, DownAddr, DownGW  string // towards MikroTik (zone dist), optional
	ClientNets, MgmtAllow, DNS []string
}

// Build turns the answers into a complete config with fwos defaults:
// bogon filter, clients may reach the internet, Spamhaus blocklist with
// auto-ban, WireGuard and IDS off.
func Build(a Answers) (*config.Config, error) {
	c := &config.Config{
		System:     config.System{Hostname: "fwos", DNS: a.DNS},
		Management: config.Management{Allow: []string{"admin"}, SSH: true, WebPort: 8443},
		Interfaces: []config.Interface{{Name: "upstream", Dev: a.UpDev, Zone: "core", Addresses: []string{a.UpAddr}}},
		Routes:     []config.Route{{To: "0.0.0.0/0", Via: a.Gateway}},
		Objects: []config.Object{
			{Name: "admin", Addresses: a.MgmtAllow, Comment: "boleh mengakses panel dan SSH"},
			{Name: "bogons", Addresses: []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"}},
		},
		Rules: []config.Rule{{ID: "bogon", Chain: config.ChainForward, From: "core", Src: []string{"bogons"}, Proto: "any",
			Action: "drop", Comment: "buang sumber bogon dari arah core"}},
		Blocklist: config.Blocklist{
			Zones: []string{"core"}, Outbound: true, UpdateHours: 6,
			Feeds: []config.Feed{
				{Name: "spamhaus-drop", URL: "https://www.spamhaus.org/drop/drop_v4.json"},
				{Name: "spamhaus-drop-v6", URL: "https://www.spamhaus.org/drop/drop_v6.json"},
			},
			Auto: config.AutoBan{Enabled: true, Threshold: 20, BanMinutes: 60},
		},
		WireGuard: config.WireGuard{Zone: "vpn", ListenPort: 51820},
		IDS:       config.IDS{Mode: "ids", Threads: 1, UpdateHours: 24},
	}
	if a.DownDev != "" {
		c.Interfaces = append(c.Interfaces, config.Interface{Name: "downstream", Dev: a.DownDev, Zone: "dist", Addresses: []string{a.DownAddr}})
		if len(a.ClientNets) > 0 {
			c.Objects = append(c.Objects, config.Object{Name: "clients", Addresses: a.ClientNets, Comment: "jaringan klien di belakang MikroTik"})
			for _, n := range a.ClientNets {
				c.Routes = append(c.Routes, config.Route{To: n, Via: a.DownGW})
			}
			c.Rules = append(c.Rules, config.Rule{ID: "cliout", Chain: config.ChainForward, From: "dist", To: "core",
				Src: []string{"clients"}, Proto: "any", Action: "accept", Comment: "klien boleh keluar ke internet"})
		}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if _, err := render.All(c, nil); err != nil {
		return nil, err
	}
	return c, nil
}

// Env is what the wizard talks to; tests swap every part.
type Env struct {
	In      *bufio.Reader
	Out     io.Writer
	Secret  func(prompt string) (string, error) // reads without echo
	Hash    func(password string) (string, error)
	NICs    []netinfo.NIC
	Applier *apply.Applier
}

var ErrAborted = errors.New("setup dibatalkan")

func (e Env) printf(format string, a ...any) { fmt.Fprintf(e.Out, format, a...) }

// ask prompts until check accepts the answer; def is used on empty input.
func (e Env) ask(label, def string, check func(string) error) (string, error) {
	for {
		if def != "" {
			e.printf("%s [%s]: ", label, def)
		} else {
			e.printf("%s: ", label)
		}
		line, err := e.In.ReadString('\n')
		if err != nil && line == "" {
			return "", ErrAborted
		}
		v := strings.TrimSpace(line)
		if v == "" {
			v = def
		}
		if err := check(v); err != nil {
			e.printf("  ! %v\n", err)
			continue
		}
		return v, nil
	}
}

func list(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

func checkCIDRHost(v string) error {
	p, err := netip.ParsePrefix(v)
	if err != nil || !p.Addr().Is4() {
		return errors.New("tulis alamat IPv4 dengan prefix, mis. 10.255.0.2/30")
	}
	if p.Addr() == p.Masked().Addr() {
		return errors.New("itu alamat jaringan, bukan alamat host")
	}
	return nil
}

func checkIn(subnet string) func(string) error {
	return func(v string) error {
		a, err := netip.ParseAddr(v)
		p, _ := netip.ParsePrefix(subnet)
		if err != nil {
			return errors.New("bukan alamat IP")
		}
		if !p.Masked().Contains(a) || a == p.Addr() {
			return fmt.Errorf("gateway harus di subnet %s dan bukan alamat firewall sendiri", p.Masked())
		}
		return nil
	}
}

func checkNets(optional bool) func(string) error {
	return func(v string) error {
		if v == "" && optional {
			return nil
		}
		items := list(v)
		if len(items) == 0 {
			return errors.New("isi minimal satu jaringan")
		}
		for _, n := range items {
			if _, err := netip.ParsePrefix(n); err != nil {
				return fmt.Errorf("%q bukan CIDR, mis. 10.10.0.0/16", n)
			}
		}
		return nil
	}
}

func (e Env) checkDev(optional bool) func(string) error {
	return func(v string) error {
		if v == "" && optional {
			return nil
		}
		for _, n := range e.NICs {
			if n.Dev == v {
				return nil
			}
		}
		return fmt.Errorf("NIC %q tidak ditemukan", v)
	}
}

// Run is the whole wizard. A config baked into the image (config.yaml
// present, never applied) is applied without questions.
func Run(e Env) error {
	a := e.Applier
	passFile := filepath.Join(a.StateDir(), "admin.pass")
	if _, err := os.Stat(a.RunningPath()); err == nil {
		e.printf("fwos sudah dikonfigurasi. Ubah lewat web UI atau 'fwctl apply'.\n")
		return nil
	}

	e.printf("\n=== fwos: setup awal ===\n\n")
	if c, err := config.Load(a.CandidatePath()); err == nil {
		e.printf("Konfigurasi bawaan ditemukan di %s.\n", a.CandidatePath())
		if err := e.ensurePassword(passFile); err != nil {
			return err
		}
		return e.apply(c)
	}

	if len(e.NICs) == 0 {
		return errors.New("tidak ada NIC yang terdeteksi")
	}
	e.printf("NIC terdeteksi:\n")
	for _, n := range e.NICs {
		state := "down"
		if n.Up {
			state = "up"
		}
		e.printf("  %-10s %s  %s\n", n.Dev, n.MAC, state)
	}
	e.printf("\nTekan Enter untuk memakai nilai di dalam [kurung].\n\n")

	for {
		ans, err := e.questions()
		if err != nil {
			return err
		}
		c, err := Build(ans)
		if err != nil {
			e.printf("\nKonfigurasi tidak valid:\n%v\n\n", err)
			continue
		}
		e.summary(ans)
		ok, err := e.ask("Simpan dan terapkan? (y = ya, n = ulangi pertanyaan)", "y", func(v string) error {
			if v != "y" && v != "n" {
				return errors.New("jawab y atau n")
			}
			return nil
		})
		if err != nil {
			return err
		}
		if ok == "n" {
			e.printf("\n")
			continue
		}
		if err := e.ensurePassword(passFile); err != nil {
			return err
		}
		if err := c.Save(a.CandidatePath()); err != nil {
			return err
		}
		return e.apply(c)
	}
}

func (e Env) questions() (Answers, error) {
	var a Answers
	var err error
	step := func(dst *string, label, def string, check func(string) error) {
		if err == nil {
			*dst, err = e.ask(label, def, check)
		}
	}
	defUp, defDown := e.NICs[0].Dev, ""
	if len(e.NICs) > 1 {
		defDown = e.NICs[1].Dev
	}
	e.printf("-- Upstream: ke VyOS / router core (zona core) --\n")
	step(&a.UpDev, "NIC upstream", defUp, e.checkDev(false))
	step(&a.UpAddr, "Alamat firewall di upstream (CIDR)", "10.255.0.2/30", checkCIDRHost)
	if err != nil {
		return a, err
	}
	up, _ := netip.ParsePrefix(a.UpAddr)
	defGW := up.Masked().Addr().Next().String()
	if defGW == up.Addr().String() {
		defGW = up.Addr().Next().String()
	}
	step(&a.Gateway, "Gateway default (alamat VyOS)", defGW, checkIn(a.UpAddr))

	e.printf("\n-- Downstream: ke MikroTik / jaringan klien (zona dist) --\n")
	step(&a.DownDev, "NIC downstream (ketik - jika tidak ada)", defDown, func(v string) error {
		if v == "-" {
			return nil
		}
		return e.checkDev(true)(v)
	})
	if a.DownDev == "-" {
		a.DownDev = ""
	}
	var clients, mgmt, dns string
	if a.DownDev != "" && err == nil {
		if a.DownDev == a.UpDev {
			return a, errors.New("NIC downstream sama dengan upstream; pakai VLAN lewat web UI setelah setup")
		}
		step(&a.DownAddr, "Alamat firewall di downstream (CIDR)", "10.255.1.1/30", checkCIDRHost)
		if err != nil {
			return a, err
		}
		down, _ := netip.ParsePrefix(a.DownAddr)
		def := down.Masked().Addr().Next().String()
		if def == down.Addr().String() {
			def = down.Addr().Next().String()
		}
		step(&a.DownGW, "Gateway ke jaringan klien (alamat MikroTik)", def, checkIn(a.DownAddr))
		step(&clients, "Jaringan klien di belakang MikroTik (CIDR, pisahkan koma)", "10.10.0.0/16, 192.168.0.0/16", checkNets(false))
		a.ClientNets = list(clients)
	}
	if err != nil {
		return a, err
	}

	e.printf("\n-- Akses & DNS --\n")
	defMgmt := ""
	if len(a.ClientNets) > 0 {
		defMgmt = a.ClientNets[0]
	}
	step(&mgmt, "Jaringan yang boleh membuka panel & SSH (CIDR)", defMgmt, checkNets(false))
	step(&dns, "DNS (pisahkan koma)", a.Gateway, func(v string) error {
		for _, d := range list(v) {
			if _, err := netip.ParseAddr(d); err != nil {
				return fmt.Errorf("%q bukan alamat IP", d)
			}
		}
		return nil
	})
	a.MgmtAllow, a.DNS = list(mgmt), list(dns)
	return a, err
}

func (e Env) summary(a Answers) {
	e.printf("\n-- Ringkasan --\n")
	e.printf("  upstream   %-8s %-18s gateway %s\n", a.UpDev, a.UpAddr, a.Gateway)
	if a.DownDev != "" {
		e.printf("  downstream %-8s %-18s klien %s via %s\n", a.DownDev, a.DownAddr, strings.Join(a.ClientNets, ", "), a.DownGW)
	}
	e.printf("  panel/SSH dari %s, DNS %s\n", strings.Join(a.MgmtAllow, ", "), strings.Join(a.DNS, ", "))
	e.printf("  blocklist Spamhaus + auto-ban aktif; VPN dan IDS nonaktif (aktifkan lewat web UI)\n\n")
}

func (e Env) ensurePassword(passFile string) error {
	if _, err := os.Stat(passFile); err == nil {
		return nil
	}
	for {
		p1, err := e.Secret("Password admin web UI (min. 10 karakter): ")
		if err != nil {
			return ErrAborted
		}
		if len(p1) < 10 {
			e.printf("  ! terlalu pendek\n")
			continue
		}
		p2, err := e.Secret("Ulangi password: ")
		if err != nil {
			return ErrAborted
		}
		if p1 != p2 {
			e.printf("  ! tidak sama, ulangi\n")
			continue
		}
		h, err := e.Hash(p1)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(passFile), 0o700); err != nil {
			return err
		}
		return os.WriteFile(passFile, []byte(h+"\n"), 0o600)
	}
}

func (e Env) apply(c *config.Config) error {
	e.printf("\nMenerapkan konfigurasi...\n")
	// No commit-confirm: the operator is at the console, and there is no
	// earlier state to roll back to.
	if err := e.Applier.Apply(c, 0); err != nil {
		return fmt.Errorf("gagal menerapkan: %w", err)
	}
	allow, _ := c.ResolveAddrs(c.Management.Allow)
	var nets []string
	for _, p := range allow {
		nets = append(nets, p.String())
	}
	e.printf("\nSelesai. Buka panel dari jaringan %s:\n", strings.Join(nets, ", "))
	for _, i := range c.Interfaces {
		for _, addr := range i.Addresses {
			if p, err := netip.ParsePrefix(addr); err == nil {
				e.printf("  https://%s:%d   (%s)\n", p.Addr(), c.Management.WebPort, i.Name)
			}
		}
	}
	e.printf("\n")
	return nil
}
