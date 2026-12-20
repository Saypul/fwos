package apply

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/wireguard"
)

func setup(t *testing.T) (*Applier, *[]string) {
	t.Helper()
	root := t.TempDir()
	var calls []string
	a := &Applier{Root: root, Self: "/usr/local/bin/fwctl", Run: func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}}
	os.MkdirAll(a.StateDir(), 0o755)
	return a, &calls
}

func example(t *testing.T) *config.Config {
	c, err := config.Load("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func read(t *testing.T, a *Applier, rel string) string {
	b, err := os.ReadFile(filepath.Join(a.Root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplyConfirm(t *testing.T) {
	a, calls := setup(t)
	if err := a.Apply(example(t), 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Pending(); !ok {
		t.Fatal("apply with confirm should be pending")
	}
	if !strings.Contains(strings.Join(*calls, "\n"), "systemd-run --unit=fwos-rollback --on-active=120") {
		t.Errorf("rollback not scheduled: %v", *calls)
	}
	if !strings.Contains(read(t, a, "etc/fwos/nftables.nft"), "table inet fwos") {
		t.Error("ruleset not installed")
	}
	if err := a.Confirm(); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Pending(); ok {
		t.Error("still pending after confirm")
	}
}

func TestRollbackRestoresConfirmedState(t *testing.T) {
	a, _ := setup(t)
	c := example(t)
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	good := read(t, a, "etc/fwos/nftables.nft")

	// Two unconfirmed applies; rollback must return to the first, confirmed one.
	c.Rules = c.Rules[:1]
	if err := a.Apply(c, time.Minute); err != nil {
		t.Fatal(err)
	}
	c.Interfaces[1].VLAN = 100
	if err := a.Apply(c, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a.Root, "etc/systemd/network/10-fwos-ens19.100.netdev")); err != nil {
		t.Fatal("vlan netdev should exist before rollback")
	}

	if err := a.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := read(t, a, "etc/fwos/nftables.nft"); got != good {
		t.Error("ruleset not restored to confirmed state")
	}
	if _, err := os.Stat(filepath.Join(a.Root, "etc/systemd/network/10-fwos-ens19.100.netdev")); !os.IsNotExist(err) {
		t.Error("networkd file from rolled-back apply was left behind")
	}
	restored, err := config.Load(a.RunningPath())
	if err != nil || len(restored.Rules) != len(example(t).Rules) {
		t.Errorf("running.yaml not restored: %v", err)
	}
}

func TestFailedCheckChangesNothing(t *testing.T) {
	a, _ := setup(t)
	a.Run = func(name string, args ...string) error {
		if name == "nft" && args[0] == "-c" {
			return os.ErrInvalid
		}
		return nil
	}
	if err := a.Apply(example(t), time.Minute); err == nil {
		t.Fatal("expected error")
	}
	if _, err := os.Stat(filepath.Join(a.Root, "etc/fwos/nftables.nft")); !os.IsNotExist(err) {
		t.Error("ruleset installed despite failed check")
	}
}

func TestRollbackOfFirstApplyRemovesEverything(t *testing.T) {
	a, _ := setup(t)
	if err := a.Apply(example(t), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := a.Rollback(); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"etc/fwos/nftables.nft", "etc/fwos/running.yaml", "etc/systemd/network/10-fwos-ens18.network"} {
		if _, err := os.Stat(filepath.Join(a.Root, rel)); !os.IsNotExist(err) {
			t.Errorf("%s should be gone after rolling back the first apply", rel)
		}
	}
}

func TestBootCheckRevertsUnconfirmed(t *testing.T) {
	a, calls := setup(t)
	c := example(t)
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	good := read(t, a, "etc/fwos/nftables.nft")
	c.Rules = nil
	if err := a.Apply(c, time.Minute); err != nil {
		t.Fatal(err)
	}
	*calls = nil
	reverted, err := a.BootCheck()
	if err != nil || !reverted {
		t.Fatalf("BootCheck = %v, %v", reverted, err)
	}
	if read(t, a, "etc/fwos/nftables.nft") != good {
		t.Error("unconfirmed ruleset survived reboot")
	}
	if len(*calls) != 0 {
		t.Errorf("BootCheck must not run commands this early: %v", *calls)
	}
	if reverted, _ := a.BootCheck(); reverted {
		t.Error("second BootCheck should be a no-op")
	}
}

func wgCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.Contains(c, "wg-quick@wg0") || strings.HasPrefix(c, "ip route") {
			out = append(out, c)
		}
	}
	return out
}

func TestWireGuardActivation(t *testing.T) {
	a, calls := setup(t)
	c := example(t)
	_, pub1, _ := wireguard.GenerateKey()
	c.WireGuard.Peers = []config.WGPeer{{Name: "hp", PublicKey: pub1, Address: "10.99.0.2/32"}}

	step := func(name string, want ...string) {
		t.Helper()
		*calls = nil
		if err := a.Apply(c, 0); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := wgCalls(*calls); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}

	step("first apply starts the tunnel", "systemctl enable wg-quick@wg0", "systemctl restart wg-quick@wg0")
	conf := read(t, a, "etc/wireguard/wg0.conf")
	key, _ := os.ReadFile(filepath.Join(a.Root, "etc/fwos/wireguard/private.key"))
	if !strings.Contains(conf, "PrivateKey = "+strings.TrimSpace(string(key))) {
		t.Error("server key not rendered into wg0.conf")
	}
	if fi, _ := os.Stat(filepath.Join(a.Root, "etc/wireguard/wg0.conf")); fi.Mode().Perm() != 0o600 {
		t.Errorf("wg0.conf mode %v, must be 0600", fi.Mode().Perm())
	}

	_, pub2, _ := wireguard.GenerateKey()
	c.WireGuard.Peers = append(c.WireGuard.Peers, config.WGPeer{Name: "cabang", PublicKey: pub2, Address: "10.99.0.3/32", Networks: []string{"192.168.50.0/24"}})
	step("new peer is synced live, its network routed",
		"systemctl enable wg-quick@wg0", "systemctl reload-or-restart wg-quick@wg0", "ip route replace 192.168.50.0/24 dev wg0")

	c.WireGuard.Peers[0].Keepalive = 25
	step("peer tweak is a live sync", "systemctl enable wg-quick@wg0", "systemctl reload-or-restart wg-quick@wg0")

	c.WireGuard.Peers = c.WireGuard.Peers[:1]
	step("removed network needs a restart to drop its route", "systemctl enable wg-quick@wg0", "systemctl restart wg-quick@wg0")

	c.WireGuard.ListenPort = 51821
	step("interface change needs a restart", "systemctl enable wg-quick@wg0", "systemctl restart wg-quick@wg0")

	// Unconfirmed disable, then rollback: the tunnel config comes back.
	c.WireGuard.Enabled = false
	c.Rules = slices.DeleteFunc(c.Rules, func(r config.Rule) bool { return r.From == "vpn" })
	*calls = nil
	if err := a.Apply(c, time.Minute); err != nil {
		t.Fatal(err)
	}
	// wg-quick down fails without the (removed) config: the device goes
	// with ip link del.
	if got := wgCalls(*calls); strings.Join(got, "|") != "systemctl disable --now wg-quick@wg0|systemctl reset-failed wg-quick@wg0" || !slices.Contains(*calls, "ip link del wg0") {
		t.Errorf("disable: %q", *calls)
	}
	if _, err := os.Stat(filepath.Join(a.Root, "etc/wireguard/wg0.conf")); !os.IsNotExist(err) {
		t.Error("wg0.conf left behind after disabling")
	}
	snap := filepath.Join(a.Root, "etc/fwos/rollback/files/etc/wireguard/wg0.conf")
	if fi, err := os.Stat(snap); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("snapshot of wg0.conf must exist with mode 0600: %v %v", fi, err)
	}
	*calls = nil
	if err := a.Rollback(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, a, "etc/wireguard/wg0.conf"), "ListenPort = 51821") {
		t.Error("rollback did not restore wg0.conf")
	}
	if got := wgCalls(*calls); !slices.Contains(got, "systemctl restart wg-quick@wg0") {
		t.Errorf("rollback must restart the tunnel: %q", got)
	}
}

func TestIDSActivation(t *testing.T) {
	a, calls := setup(t)
	c := example(t)
	c.IDS.Enabled = true
	ids := func() []string {
		var out []string
		for _, call := range *calls {
			if strings.Contains(call, "fwos-suricata") {
				out = append(out, call)
			}
		}
		return out
	}
	step := func(name string, want ...string) {
		t.Helper()
		*calls = nil
		if err := a.Apply(c, 0); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := ids(); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	step("enable starts the engine", "systemctl enable fwos-suricata", "systemctl restart fwos-suricata")
	if !strings.Contains(read(t, a, "etc/fwos/suricata.env"), "SURICATA_ARGS=-q 0") || !strings.Contains(read(t, a, "etc/fwos/suricata-drop.conf"), "emerging-malware") {
		t.Error("suricata files not installed")
	}
	c.IDS.Drop = append(c.IDS.Drop, "2019401")
	step("drop list change is a rule rebuild, not a restart", "systemctl enable fwos-suricata")
	c.IDS.Threads = 2
	step("runmode change restarts", "systemctl enable fwos-suricata", "systemctl restart fwos-suricata")
	c.Rules = c.Rules[:1]
	step("unrelated change leaves Suricata alone", "systemctl enable fwos-suricata")
	c.IDS.Enabled = false
	step("disable stops it", "systemctl disable --now fwos-suricata")
	if _, err := os.Stat(filepath.Join(a.Root, "etc/fwos/suricata.yaml")); !os.IsNotExist(err) {
		t.Error("suricata override left behind")
	}
}

func TestHistory(t *testing.T) {
	a := &Applier{Root: t.TempDir(), Self: "fwctl", Run: func(string, ...string) error { return nil }}
	os.MkdirAll(a.StateDir(), 0o700)
	c, err := config.Load("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ApplyNote(c, 0, "panel 10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	c.System.Hostname = "fw2"
	if err := a.ApplyNote(c, time.Minute, "fwctl"); err != nil {
		t.Fatal(err)
	}
	vs := a.Versions()
	if len(vs) != 2 || vs[0].Status != "pending" || vs[0].Note != "fwctl" || vs[1].Status != "applied" {
		t.Fatalf("versions %+v", vs)
	}
	if err := a.Rollback(); err != nil {
		t.Fatal(err)
	}
	if vs := a.Versions(); vs[0].Status != "rolled-back" {
		t.Errorf("after rollback %+v", vs[0])
	}
	// Re-applying the same config does not add a version.
	a.ApplyNote(c, time.Minute, "")
	a.Confirm()
	vs = a.Versions()
	if len(vs) != 2 || vs[0].Status != "confirmed" {
		t.Errorf("after confirm %+v", vs)
	}
	b, err := a.VersionData(vs[0].ID)
	if err != nil || !strings.Contains(string(b), "fw2") {
		t.Errorf("version data: %v", err)
	}
	if _, err := a.VersionData("../../etc/passwd"); err == nil {
		t.Error("path traversal accepted")
	}
}

func TestIPsecSecretsStayPrivate(t *testing.T) {
	a := &Applier{Root: t.TempDir(), Self: "fwctl", Run: func(string, ...string) error { return nil }}
	os.MkdirAll(a.StateDir(), 0o700)
	c, _ := config.Load("../../examples/config.yaml")
	c.IPsec.Tunnels = []config.IPsecTunnel{{Name: "cabang", Remote: "203.0.113.5", LocalSubnets: []string{"10.10.0.0/16"}, RemoteSubnets: []string{"192.168.50.0/24"}}}
	c.ApplyDefaults()
	if err := a.SetIPsecPSK("cabang", "pendek"); err == nil {
		t.Error("short PSK accepted")
	}
	if err := a.SetIPsecPSK("cabang", "kunci-rahasia-cabang-1"); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{IPsecPSKFile, ipsecSecrets} {
		st, err := os.Stat(a.p(rel))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", rel, err, st)
		}
	}
	b, _ := os.ReadFile(a.p(ipsecSecrets))
	if !strings.Contains(string(b), `secret = "kunci-rahasia-cabang-1"`) || !strings.Contains(string(b), "id = 203.0.113.5") {
		t.Errorf("secrets:\n%s", b)
	}
	if b, _ := os.ReadFile(a.CandidatePath()); strings.Contains(string(b), "kunci-rahasia") {
		t.Error("PSK in config.yaml")
	}
}

// On a machine with too little RAM an apply refuses to start Suricata
// before anything is changed.
func TestApplyRefusesIDSOnLowMemory(t *testing.T) {
	a := &Applier{Root: t.TempDir(), MemMB: func() int { return 967 }, Run: func(string, ...string) error { t.Fatal("system touched"); return nil }}
	c, err := config.Load("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c.IDS.Enabled, c.IDS.Zones = true, []string{c.Interfaces[0].Zone}
	if err := a.Apply(c, 0); err == nil || !strings.Contains(err.Error(), "RAM VM 967 MB") {
		t.Fatalf("err = %v", err)
	}
}

// Interfaces from .netdev files (VLANs, IPsec XFRM) are deleted when they
// are no longer configured: networkd only creates them. A rollback brings
// them back through networkd and deletes the ones it does not restore.
func TestRemovedNetdevsAreDeleted(t *testing.T) {
	a, calls := setup(t)
	c := example(t)
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "tamu", Dev: c.Interfaces[0].Dev, VLAN: 99, Zone: "tamu", Addresses: []string{"10.99.9.1/24"}})
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	vlan := c.Interfaces[len(c.Interfaces)-1].Device()
	if slices.Contains(*calls, "ip link del "+vlan) {
		t.Fatal("VLAN deleted while configured")
	}
	c.Interfaces = c.Interfaces[:len(c.Interfaces)-1]
	*calls = nil
	if err := a.Apply(c, time.Minute); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(*calls, "ip link del "+vlan) {
		t.Errorf("removed VLAN %s not deleted: %q", vlan, *calls)
	}
	if _, ok := a.netdevLinks()[vlan]; ok {
		t.Error("netdev file of the removed VLAN kept")
	}
	*calls = nil
	if err := a.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.netdevLinks()[vlan]; slices.Contains(*calls, "ip link del "+vlan) || !ok {
		t.Errorf("rollback must restore the VLAN, not delete it: %q", *calls)
	}
}

// networkd neither updates an existing bond nor releases a NIC taken out
// of one: apply recreates a changed bond and frees removed members before
// networkctl reload.
func TestBondChangesAreApplied(t *testing.T) {
	a, calls := setup(t)
	c := example(t)
	c.Bonds = []config.Bond{{Name: "bond0", Members: []string{"ens20", "ens21"}}}
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(*calls, func(s string) bool { return strings.HasPrefix(s, "ip link") }) {
		t.Fatalf("new bond: no ip link calls expected: %q", *calls)
	}
	c.Bonds[0].Mode = "active-backup"
	c.Bonds[0].Members = []string{"ens20"}
	*calls = nil
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	del := slices.Index(*calls, "ip link del bond0")
	free := slices.Index(*calls, "ip link set dev ens21 nomaster")
	reload := slices.Index(*calls, "networkctl reload")
	if del < 0 || free < 0 || reload < del || reload < free {
		t.Errorf("want bond0 deleted and ens21 released before reload: %q", *calls)
	}
	if slices.Contains(*calls, "ip link set dev ens20 nomaster") {
		t.Error("ens20 stays in bond0")
	}
	*calls = nil
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(*calls, func(s string) bool { return strings.HasPrefix(s, "ip link") }) {
		t.Errorf("unchanged bond touched: %q", *calls)
	}
}

// A route moved to another gateway or removed in the config is gone from
// the kernel too: networkd keeps a route its reconfigured .network file no
// longer lists (seen on Debian 13: the installer's default route stayed
// next to the new one and won).
func TestRemovedRoutesAreDeleted(t *testing.T) {
	a, calls := setup(t)
	c := example(t)
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(*calls, func(s string) bool { return strings.HasPrefix(s, "ip route del") }) {
		t.Fatalf("first apply: no ip route del expected: %q", *calls)
	}
	old := c.Routes[0]
	c.Routes = c.Routes[1:]
	*calls = nil
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	reload := slices.Index(*calls, "networkctl reload")
	del := slices.IndexFunc(*calls, func(s string) bool {
		return strings.HasPrefix(s, "ip route del "+old.To+" via "+old.Via+" dev ")
	})
	if del < 0 || del < reload {
		t.Errorf("want %s via %s deleted after the reload: %q", old.To, old.Via, *calls)
	}
	*calls = nil
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(*calls, func(s string) bool { return strings.HasPrefix(s, "ip route del") }) {
		t.Errorf("unchanged routes touched: %q", *calls)
	}
}

// Right after an apply nothing is outdated; a ruleset written by another
// version (here: edited) is reported until the running config is applied
// again.
func TestOutdatedAfterUpdate(t *testing.T) {
	a, _ := setup(t)
	c := example(t)
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	if out, err := a.Outdated(); err != nil || len(out) != 0 {
		t.Fatalf("fresh apply outdated: %v %v", out, err)
	}
	nft := filepath.Join(a.Root, "etc/fwos/nftables.nft")
	b, _ := os.ReadFile(nft)
	os.WriteFile(nft, append(b, "# old version\n"...), 0o644)
	if out, _ := a.Outdated(); !slices.Equal(out, []string{"etc/fwos/nftables.nft"}) {
		t.Errorf("outdated = %v", out)
	}
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	if out, _ := a.Outdated(); len(out) != 0 {
		t.Errorf("after re-apply: %v", out)
	}
}
