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

func TestWizardDefaults(t *testing.T) {
	// Accept every default, confirm, then a short password, a mismatch and
	// finally a good one.
	e, out, a := env(t, strings.Repeat("\n", 9)+"y\n", "short", "password-123", "password-124", "password-123", "password-123")
	if err := Run(e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c, err := config.Load(a.RunningPath())
	if err != nil {
		t.Fatalf("not applied: %v\n%s", err, out)
	}
	if c.Interfaces[0].Dev != "ens18" || c.Interfaces[0].Addresses[0] != "10.255.0.2/30" || c.Interfaces[1].Dev != "ens19" {
		t.Errorf("interfaces: %+v", c.Interfaces)
	}
	routes := map[string]string{}
	for _, r := range c.Routes {
		routes[r.To] = r.Via
	}
	if routes["0.0.0.0/0"] != "10.255.0.1" || routes["10.10.0.0/16"] != "10.255.1.2" || routes["192.168.0.0/16"] != "10.255.1.2" {
		t.Errorf("routes: %v", routes)
	}
	if obj := c.Object("admin"); obj == nil || obj.Addresses[0] != "10.10.0.0/16" {
		t.Errorf("management: %+v", obj)
	}
	if c.System.DNS[0] != "10.255.0.1" || c.WireGuard.Enabled || c.IDS.Enabled || !c.Blocklist.Active() {
		t.Errorf("defaults wrong: dns=%v wg=%v ids=%v", c.System.DNS, c.WireGuard.Enabled, c.IDS.Enabled)
	}
	pass, _ := os.ReadFile(filepath.Join(a.StateDir(), "admin.pass"))
	if strings.TrimSpace(string(pass)) != "hash:password-123" {
		t.Errorf("admin.pass = %q", pass)
	}
	for _, want := range []string{"terlalu pendek", "tidak sama", "https://10.255.1.1:8443   (downstream)", "Buka panel dari jaringan 10.10.0.0/16"} {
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
		"10.255.0.0/30", "192.168.100.2/24", // network address rejected
		"10.0.0.1", "192.168.100.1", // gateway outside subnet, then ok
		"-", // no downstream
		"",  // mgmt has no default without clients: must answer
		"bogus", "192.168.100.0/24",
		"1.1.1.1, 9.9.9.9",
		"n", // redo
		"", "", "", "-", "192.168.100.0/24", "", "y",
	}, "\n") + "\n"
	e, out, a := env(t, input, "password-123", "password-123")
	if err := Run(e); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{`NIC "eth9" tidak ditemukan`, "itu alamat jaringan", "gateway harus di subnet 192.168.100.0/24",
		"isi minimal satu jaringan", `"bogus" bukan CIDR`, "-- Ringkasan --"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q", want)
		}
	}
	c, err := config.Load(a.RunningPath())
	if err != nil {
		t.Fatal(err)
	}
	// Second round kept the previous round's values as new defaults? No:
	// defaults are the built-in ones, so upstream is 10.255.0.2/30 again.
	if len(c.Interfaces) != 1 || c.Interfaces[0].Addresses[0] != "10.255.0.2/30" || c.System.DNS[0] != "10.255.0.1" {
		t.Errorf("second round result: %+v dns=%v", c.Interfaces, c.System.DNS)
	}
	if c.Object("clients") != nil || c.RuleIndex("cliout") >= 0 {
		t.Error("no downstream: no clients object or cliout rule expected")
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
	_, err := Build(Answers{UpDev: "ens18", UpAddr: "10.255.0.2/30", Gateway: "10.255.0.1",
		DownDev: "ens19", DownAddr: "10.255.1.1/30", DownGW: "10.255.9.9", ClientNets: []string{"10.10.0.0/16"},
		MgmtAllow: []string{"10.10.0.0/24"}, DNS: []string{"10.255.0.1"}})
	if err == nil || !strings.Contains(err.Error(), "gateway is not inside any interface subnet") {
		t.Errorf("unreachable client gateway must fail: %v", err)
	}
}
