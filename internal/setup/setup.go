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
	"slices"
	"strconv"
	"strings"

	"fwos/internal/apply"
	"fwos/internal/brand"
	"fwos/internal/config"
	"fwos/internal/netinfo"
	"fwos/internal/render"
)

// Answers is everything the wizard asks: one management interface, the
// way a FortiGate's console setup only sets the mgmt port. Everything
// else (more interfaces, zones, rules, VPN, IDS) is done afterwards in
// the web UI or with fwctl.
type Answers struct {
	Dev, Addr, Gateway string
	VLAN               int // 0 = untagged
	MgmtAllow, DNS     []string
	// Bonds and bridges made in the installer's Network Configuration;
	// Dev may be one of them.
	Bonds   []config.Bond
	Bridges []config.Bridge
}

// Build turns the answers into a complete config with fwos defaults:
// Spamhaus blocklist with auto-ban, WireGuard and IDS off.
func Build(a Answers) (*config.Config, error) {
	c := &config.Config{
		System:     config.System{Hostname: brand.Hostname, DNS: a.DNS},
		Management: config.Management{Allow: []string{"admin"}, SSH: true, WebPort: 8443},
		Interfaces: []config.Interface{{Name: "mgmt", Dev: a.Dev, VLAN: a.VLAN, Zone: "mgmt", Addresses: []string{a.Addr}}},
		Bonds:      a.Bonds,
		Bridges:    a.Bridges,
		Objects: []config.Object{
			{Name: "admin", Addresses: a.MgmtAllow, Comment: "boleh mengakses panel dan SSH"},
		},
		Blocklist: config.Blocklist{
			Zones: []string{"mgmt"}, Outbound: true, UpdateHours: 6,
			Feeds: []config.Feed{
				{Name: "spamhaus-drop", URL: "https://www.spamhaus.org/drop/drop_v4.json"},
				{Name: "spamhaus-drop-v6", URL: "https://www.spamhaus.org/drop/drop_v6.json"},
			},
			Auto: config.AutoBan{Enabled: true, Threshold: 20, BanMinutes: 60},
		},
		WireGuard: config.WireGuard{Zone: "vpn", ListenPort: 51820},
		IDS:       config.IDS{Mode: "ids", Threads: 1, UpdateHours: 24},
	}
	if a.Gateway != "" {
		c.Routes = []config.Route{{To: "0.0.0.0/0", Via: a.Gateway}}
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if _, err := render.All(c, nil); err != nil {
		return nil, err
	}
	return c, nil
}

// Detected is the network the Debian installer used (saved by
// install-target.sh), offered as the wizard's defaults so the firewall
// keeps the address it was installed with.
type Detected struct {
	Dev, MAC, Addr, Gateway string
	VLAN                    int // the installer ran on Dev.VLAN
	DNS                     []string
	Bonds                   []config.Bond
	Bridges                 []config.Bridge
}

// IsLink reports whether dev is a bond or bridge made in the installer.
func (d Detected) IsLink(dev string) bool {
	return slices.ContainsFunc(d.Bonds, func(b config.Bond) bool { return b.Name == dev }) ||
		slices.ContainsFunc(d.Bridges, func(b config.Bridge) bool { return b.Name == dev })
}

// Links copies the installer's bonds and bridges into a, unless the
// chosen device is a member of one (then the plain NIC is meant).
func (d Detected) Links(a *Answers) {
	c := config.Config{Bonds: d.Bonds, Bridges: d.Bridges}
	if m, _ := c.Master(a.Dev); m != "" {
		return
	}
	a.Bonds, a.Bridges = d.Bonds, d.Bridges
}

// splitVLAN splits the installer's <parent>.<id> interface name.
func splitVLAN(v string) (string, int) {
	if parent, id, ok := strings.Cut(v, "."); ok {
		if n, err := strconv.Atoi(id); err == nil && n >= 1 && n <= 4094 && parent != "" {
			return parent, n
		}
	}
	return v, 0
}

// LoadDetected reads the KEY=value file written at install time; a
// missing or broken file yields no defaults.
func LoadDetected(path string) Detected {
	var d Detected
	b, err := os.ReadFile(path)
	if err != nil {
		return d
	}
	var mgmt string
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "DEV":
			// The installer names a VLAN interface <parent>.<id>.
			d.Dev, d.VLAN = splitVLAN(v)
		case "MGMT":
			// Network Configuration's choice, when the installer had to
			// stand in for it with another device.
			mgmt = v
		case "BOND":
			// BOND=<name> <mode> <member>,<member>
			if f := strings.Fields(v); len(f) == 3 {
				mode := f[1]
				if mode == "802.3ad" {
					mode = ""
				}
				d.Bonds = append(d.Bonds, config.Bond{Name: f[0], Mode: mode, Members: strings.Split(f[2], ",")})
			}
		case "BRIDGE":
			// BRIDGE=<name> <member>,<member>
			if f := strings.Fields(v); len(f) == 2 {
				d.Bridges = append(d.Bridges, config.Bridge{Name: f[0], Members: strings.Split(f[1], ",")})
			}
		case "MAC":
			d.MAC = strings.ToLower(v)
		case "ADDR":
			if checkCIDRHost(v) == nil {
				d.Addr = v
			}
		case "GATEWAY":
			if _, err := netip.ParseAddr(v); err == nil {
				d.Gateway = v
			}
		case "DNS":
			for _, x := range list(v) {
				if a, err := netip.ParseAddr(x); err == nil && a.Is4() && !a.IsLoopback() {
					d.DNS = append(d.DNS, x)
				}
			}
		}
	}
	if mgmt != "" {
		d.Dev, d.VLAN = splitVLAN(mgmt)
	}
	return d
}

// Env is what the wizard talks to; tests swap every part.
type Env struct {
	In       *bufio.Reader
	Out      io.Writer
	Secret   func(prompt string) (string, error) // reads without echo
	Hash     func(password string) (string, error)
	NICs     []netinfo.NIC
	Detected Detected
	Applier  *apply.Applier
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
		if e.Detected.IsLink(v) {
			return nil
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
		e.printf(brand.Name + " sudah dikonfigurasi. Ubah lewat web UI atau 'fwctl apply'.\n")
		return nil
	}

	e.printf("\n=== %s: setup awal ===\n\n", brand.Name)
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
	e.printf("\nIsi alamat manajemen perangkat: IP ini dipakai untuk SSH dan panel web.\n")
	e.printf("Interface lain, zona, rule, VPN dan IDS diatur nanti lewat panel web.\n")
	if e.Detected.Addr != "" {
		e.printf("Installer tadi memakai IP %s; tekan Enter untuk menjadikannya IP tetap perangkat ini.\n", e.Detected.Addr)
		e.printf("(Jika IP itu dari DHCP, reservasikan di server DHCP agar tidak dipakai perangkat lain.)\n")
	}
	e.printf("Tekan Enter untuk memakai nilai di dalam [kurung].\n\n")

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
	d := e.Detected
	defDev, defAddr := e.NICs[0].Dev, ""
	// Match by MAC first: NIC names can differ between installer and
	// installed system.
	for _, n := range e.NICs {
		if d.MAC != "" && strings.EqualFold(n.MAC, d.MAC) {
			defDev, defAddr = n.Dev, d.Addr
		}
	}
	// A bond or bridge shares its MAC with a member NIC: keep its name.
	if d.IsLink(d.Dev) {
		defDev, defAddr = d.Dev, d.Addr
	}
	if defAddr == "" && d.MAC == "" && e.checkDev(false)(d.Dev) == nil {
		defDev, defAddr = d.Dev, d.Addr
	}
	step(&a.Dev, "NIC manajemen", defDev, e.checkDev(false))
	if a.Dev != defDev {
		defAddr = ""
	}
	defVLAN := "0"
	if defAddr != "" && d.VLAN > 0 {
		defVLAN = strconv.Itoa(d.VLAN)
	}
	var vlan string
	step(&vlan, "VLAN ID (0 = tanpa VLAN; isi bila NIC terhubung ke port trunk)", defVLAN, func(v string) error {
		if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 4094 {
			return errors.New("isi angka 0-4094")
		}
		return nil
	})
	a.VLAN, _ = strconv.Atoi(vlan)
	step(&a.Addr, "IP perangkat (CIDR, mis. 192.168.1.10/24)", defAddr, checkCIDRHost)
	if err != nil {
		return a, err
	}
	p, _ := netip.ParsePrefix(a.Addr)
	defGW := d.Gateway
	if gw, e2 := netip.ParseAddr(defGW); e2 != nil || !p.Masked().Contains(gw) || gw == p.Addr() {
		defGW = p.Masked().Addr().Next().String()
		if defGW == p.Addr().String() {
			defGW = p.Addr().Next().String()
		}
	}
	step(&a.Gateway, "Gateway (ketik - jika tidak ada)", defGW, func(v string) error {
		if v == "-" {
			return nil
		}
		return checkIn(a.Addr)(v)
	})
	if a.Gateway == "-" {
		a.Gateway = ""
	}
	defDNS := strings.Join(d.DNS, ", ")
	if defDNS == "" {
		defDNS = a.Gateway
	}
	var mgmt, dns string
	step(&dns, "DNS (pisahkan koma)", defDNS, func(v string) error {
		if len(list(v)) == 0 {
			return errors.New("isi minimal satu DNS")
		}
		for _, x := range list(v) {
			if _, err := netip.ParseAddr(x); err != nil {
				return fmt.Errorf("%q bukan alamat IP", x)
			}
		}
		return nil
	})
	step(&mgmt, "Boleh akses SSH & panel dari (CIDR, 0.0.0.0/0 = semua)", p.Masked().String(), checkNets(false))
	a.MgmtAllow, a.DNS = list(mgmt), list(dns)
	d.Links(&a)
	return a, err
}

func (e Env) summary(a Answers) {
	gw := a.Gateway
	if gw == "" {
		gw = "(tidak ada)"
	}
	e.printf("\n-- Ringkasan --\n")
	nic := a.Dev
	if a.VLAN > 0 {
		nic = fmt.Sprintf("%s VLAN %d", a.Dev, a.VLAN)
	}
	e.printf("  NIC %s  IP %s  gateway %s  DNS %s\n", nic, a.Addr, gw, strings.Join(a.DNS, ", "))
	for _, b := range a.Bonds {
		e.printf("  bond %s (%s): %s\n", b.Name, b.BondMode(), strings.Join(b.Members, " + "))
	}
	for _, b := range a.Bridges {
		e.printf("  bridge %s: %s\n", b.Name, strings.Join(b.Members, " + "))
	}
	e.printf("  SSH & panel boleh dari %s\n", strings.Join(a.MgmtAllow, ", "))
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
	e.printf("\nSelesai. Dari jaringan %s:\n", strings.Join(nets, ", "))
	for _, i := range c.Interfaces {
		for _, addr := range i.Addresses {
			if p, err := netip.ParsePrefix(addr); err == nil {
				e.printf("  Panel web : https://%s:%d   (login: password admin)\n", p.Addr(), c.Management.WebPort)
				e.printf("  SSH       : ssh root@%s   (password root dari installer)\n", p.Addr())
			}
		}
	}
	e.printf("\n")
	return nil
}
