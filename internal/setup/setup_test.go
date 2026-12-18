package setup

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fwos/internal/apply"
	"fwos/internal/config"
	"fwos/internal/netinfo"
)

func env(t *testing.T, input string, secrets ...string) (Env, *bytes.Buffer, *apply.Applier) {
	t.Helper()
	a := &apply.Applier{Root: t.TempDir(), Self: "fwctl", Run: func(string, ...string) error { return nil }}
	os.MkdirAll(a.StateDir(), 0o700)
	out := &bytes.Buffer{}
	e := Env{
		In:  bufio.NewReader(strings.NewReader(input)),
		Out: out,
		Secret: func(string) (string, error) {
			if len(secrets) == 0 {
				return "", os.ErrClosed
			}
			s := secrets[0]
			secrets = secrets[1:]
			return s, nil
		},
		Hash:    func(p string) (string, error) { return "hash:" + p, nil },
		NICs:    []netinfo.NIC{{Dev: "ens18", MAC: "bc:24:11:00:00:01", Up: true}, {Dev: "ens19", MAC: "bc:24:11:00:00:02", Up: true}},
		Applier: a,
	}
	return e, out, a
}

func TestWizardInstallerDefaults(t *testing.T) {
	// The installer's network is offered; accept every default, confirm,
	// then a short password, a mismatch and finally a good one.
	e, out, a := env(t, strings.Repeat("\n", 6)+"y\n", "short", "password-123", "password-124", "password-123", "password-123")
	e.Detected = Detected{MAC: "bc:24:11:00:00:02", Addr: "192.168.1.50/24", Gateway: "192.168.1.1", DNS: []string{"1.1.1.1"}}
	if err := Run(e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c, err := config.Load(a.RunningPath())
	if err != nil {
		t.Fatalf("not applied: %v\n%s", err, out)
	}
	if len(c.Interfaces) != 1 || c.Interfaces[0].Dev != "ens19" || c.Interfaces[0].Addresses[0] != "192.168.1.50/24" {
		t.Errorf("interfaces: %+v", c.Interfaces)
	}
	if len(c.Routes) != 1 || c.Routes[0].Via != "192.168.1.1" {
		t.Errorf("routes: %+v", c.Routes)
	}
	if obj := c.Object("admin"); obj == nil || obj.Addresses[0] != "192.168.1.0/24" {
		t.Errorf("management: %+v", obj)
	}
	if c.System.DNS[0] != "1.1.1.1" || c.WireGuard.Enabled || c.IDS.Enabled || !c.Blocklist.Active() {
		t.Errorf("defaults wrong: dns=%v wg=%v ids=%v", c.System.DNS, c.WireGuard.Enabled, c.IDS.Enabled)
	}
	pass, _ := os.ReadFile(filepath.Join(a.StateDir(), "admin.pass"))
	if strings.TrimSpace(string(pass)) != "hash:password-123" {
		t.Errorf("admin.pass = %q", pass)
	}
	for _, want := range []string{"terlalu pendek", "tidak sama", "NIC manajemen [ens19]", "IP perangkat (CIDR, mis. 192.168.1.10/24) [192.168.1.50/24]",
		"https://192.168.1.50:8443", "ssh root@192.168.1.50", "Dari jaringan 192.168.1.0/24"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(a.Root, "etc/fwos/nftables.nft")); err != nil {
		t.Error("ruleset not installed")
	}
}

func TestWizardValidatesAndRetries(t *testing.T) {
	input := strings.Join([]string{
		"eth9", "ens18", // unknown NIC, then ok
		"x", "0", // VLAN must be a number
		"",                           // no installer address: must answer
		"10.0.0.0/24", "10.0.0.5/24", // network address rejected
		"10.9.9.9", "-", // gateway outside subnet, then none
		"", "9.9.9.9", // DNS required without a gateway
		"bogus", "0.0.0.0/0", // mgmt from anywhere
		"n",                                    // redo
		"", "", "10.0.0.6/24", "", "", "", "y", // gateway defaults to .1 now
	}, "\n") + "\n"
	e, out, a := env(t, input, "password-123", "password-123")
	if err := Run(e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{`NIC "eth9" tidak ditemukan`, "itu alamat jaringan", "gateway harus di subnet 10.0.0.0/24",
		"isi minimal satu DNS", `"bogus" bukan CIDR`, "gateway (tidak ada)", "-- Ringkasan --", "isi angka 0-4094"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
	c, err := config.Load(a.RunningPath())
	if err != nil {
		t.Fatal(err)
	}
	if c.Interfaces[0].Addresses[0] != "10.0.0.6/24" || len(c.Routes) != 1 || c.Routes[0].Via != "10.0.0.1" || c.System.DNS[0] != "10.0.0.1" {
		t.Errorf("second round result: %+v %+v dns=%v", c.Interfaces, c.Routes, c.System.DNS)
	}
	if obj := c.Object("admin"); obj == nil || obj.Addresses[0] != "10.0.0.0/24" {
		t.Errorf("management: %+v", obj)
	}
}

func TestLoadDetected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "installer-net")
	os.WriteFile(p, []byte("MAC=BC:24:11:00:00:01\nADDR=192.168.1.50/24\nGATEWAY=192.168.1.1\nDNS=127.0.0.53 8.8.8.8 fe80::1\n"), 0o644)
	d := LoadDetected(p)
	if d.MAC != "bc:24:11:00:00:01" || d.Addr != "192.168.1.50/24" || d.Gateway != "192.168.1.1" || len(d.DNS) != 1 || d.DNS[0] != "8.8.8.8" {
		t.Errorf("detected = %+v", d)
	}
	os.WriteFile(p, []byte("ADDR=192.168.1.0/24\n"), 0o644)
	if d := LoadDetected(p); d.Addr != "" {
		t.Errorf("network address accepted: %+v", d)
	}
	if d := LoadDetected(filepath.Join(t.TempDir(), "none")); d.Addr != "" {
		t.Error("missing file must give no defaults")
	}

	// A VLAN interface of the installer is its parent NIC plus the VLAN.
	os.WriteFile(p, []byte("DEV=ens18.100\nMAC=bc:24:11:00:00:01\nADDR=10.20.0.5/24\n"), 0o644)
	if d := LoadDetected(p); d.Dev != "ens18" || d.VLAN != 100 || d.Addr != "10.20.0.5/24" {
		t.Errorf("vlan detected = %+v", d)
	}
	os.WriteFile(p, []byte("DEV=ens18.0\n"), 0o644)
	if d := LoadDetected(p); d.Dev != "ens18.0" || d.VLAN != 0 {
		t.Errorf("vlan 0 accepted: %+v", d)
	}

	// Without a MAC the device name is used.
	e, out, _ := env(t, "\n\n")
	e.Detected = Detected{Dev: "ens19", Addr: "192.168.1.50/24"}
	e.questions()
	if !strings.Contains(out.String(), "NIC manajemen [ens19]") || !strings.Contains(out.String(), "[192.168.1.50/24]") {
		t.Errorf("device-name fallback not offered:\n%s", out)
	}
	if d := LoadDetected(filepath.Join(t.TempDir(), "none")); d.Addr != "" {
		t.Error("missing file must give no defaults")
	}
}

func TestWizardBakedConfigAndAbort(t *testing.T) {
	e, out, a := env(t, "", "password-123", "password-123")
	c, _ := config.Load("../../examples/config.yaml")
	c.Save(a.CandidatePath())
	if err := Run(e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "Konfigurasi bawaan ditemukan") {
		t.Error("baked config not detected")
	}
	if _, err := os.Stat(a.RunningPath()); err != nil {
		t.Error("baked config not applied")
	}
	out.Reset()
	if err := Run(e); err != nil || !strings.Contains(out.String(), "sudah dikonfigurasi") {
		t.Errorf("second run must be a no-op: %v %s", err, out)
	}

	e2, _, _ := env(t, "ens18\n")
	if err := Run(e2); err != ErrAborted {
		t.Errorf("EOF mid-way must abort, got %v", err)
	}
}

func TestBuildRejectsBrokenInput(t *testing.T) {
	_, err := Build(Answers{Dev: "ens18", Addr: "10.255.0.2/30", Gateway: "10.255.9.9",
		MgmtAllow: []string{"10.10.0.0/24"}, DNS: []string{"10.255.0.1"}})
	if err == nil || !strings.Contains(err.Error(), "gateway is not inside any interface subnet") {
		t.Errorf("unreachable gateway must fail: %v", err)
	}
}

func TestWizardInstallerVLAN(t *testing.T) {
	// Installed over VLAN 100 of the NIC with this MAC: NIC, VLAN and
	// address are all offered, and the result is a tagged interface.
	e, out, a := env(t, strings.Repeat("\n", 6)+"y\n", "password-123", "password-123")
	e.Detected = Detected{Dev: "ens18", VLAN: 100, MAC: "bc:24:11:00:00:02", Addr: "10.20.0.5/24", Gateway: "10.20.0.1", DNS: []string{"1.1.1.1"}}
	if err := Run(e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c, err := config.Load(a.RunningPath())
	if err != nil {
		t.Fatalf("not applied: %v\n%s", err, out)
	}
	if i := c.Interfaces[0]; i.Dev != "ens19" || i.VLAN != 100 || i.Device() != "ens19.100" || i.Addresses[0] != "10.20.0.5/24" {
		t.Errorf("interface: %+v", i)
	}
	for _, want := range []string{"[100]", "NIC ens19 VLAN 100"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
}

func TestWizardInstallerBond(t *testing.T) {
	// The installer's bond shares its MAC with ens19; the wizard still
	// offers bond0 and keeps the bond.
	e, out, a := env(t, strings.Repeat("\n", 6)+"y\n", "password-123", "password-123")
	e.Detected = Detected{Dev: "bond0", VLAN: 20, MAC: "bc:24:11:00:00:02", Addr: "10.20.0.5/24", Gateway: "10.20.0.1", DNS: []string{"1.1.1.1"},
		Bonds: []config.Bond{{Name: "bond0", Members: []string{"ens18", "ens19"}}}}
	if err := Run(e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c, err := config.Load(a.RunningPath())
	if err != nil {
		t.Fatalf("not applied: %v\n%s", err, out)
	}
	if i := c.Interfaces[0]; i.Device() != "bond0.20" || len(c.Bonds) != 1 {
		t.Errorf("interface %+v bonds %+v", i, c.Bonds)
	}
	if !strings.Contains(out.String(), "bond bond0 (802.3ad): ens18 + ens19") {
		t.Errorf("summary lacks the bond\n%s", out)
	}
}
