package iso

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// mockConfmodule stands in for cdebconf: db_get returns the next answer
// for that question from $T/answers ("question value" lines), an answer
// of BACK makes db_go return 30, and every db_set/db_subst is logged.
const mockConfmodule = `
db_capb() { :; }
db_settitle() { echo "title $1" >> "$T/log"; }
db_fset() { :; }
db_subst() { echo "subst $1 $2 $3" >> "$T/log"; }
db_set() { echo "set $1 $2" >> "$T/log"; }
db_input() { LASTQ=$2; echo "input $2" >> "$T/log"; }
next() {
	n=$(cat "$T/cnt.$(echo "$1" | tr / _)" 2>/dev/null || echo 0)
	awk -v q="$1" -v n="$n" '$1 == q {if (i++ == n) {sub(/^[^ ]* /, ""); print; exit}}' "$T/answers"
}
take() { n=$(cat "$T/cnt.$(echo "$1" | tr / _)" 2>/dev/null || echo 0); echo $((n + 1)) > "$T/cnt.$(echo "$1" | tr / _)"; }
db_go() {
	[ "$(next "$LASTQ")" = BACK ] || return 0
	take "$LASTQ"
	echo "back $LASTQ" >> "$T/log"
	return 30
}
db_get() {
	RET=$(next "$1")
	take "$1"
	[ "$1" = fwos/error ] || [ -n "$RET" ] || { echo "no answer for $1" >&2; exit 9; }
}
db_input_error() { :; }
`

// mockIP fakes the links in $FWOS_SYS; BRIDGE_FAIL=1 plays a kernel
// without the bridge driver.
const mockIP = `#!/bin/sh
echo "ip $*" >> "$T/log"
[ "$1" = link ] || exit 0
case "$2 $4 $5" in
"add type bond") mkdir -p "$FWOS_SYS/$3/bonding" ;;
"add type bridge") [ -z "$BRIDGE_FAIL" ] || exit 1; mkdir -p "$FWOS_SYS/$3/bridge" ;;
esac
[ "$2 $3" = "add link" ] && mkdir -p "$FWOS_SYS/$5"
[ "$2" = del ] && rm -rf "${FWOS_SYS:?}/$3"
exit 0
`

type run struct {
	t                   *testing.T
	dir, sys, fwos, log string
}

func newRun(t *testing.T, cmdline string, answers ...string) *run {
	r := &run{t: t, dir: t.TempDir()}
	r.sys, r.fwos, r.log = filepath.Join(r.dir, "sys"), filepath.Join(r.dir, "fwos"), filepath.Join(r.dir, "log")
	bin := filepath.Join(r.dir, "bin")
	for _, d := range []string{bin, r.fwos} {
		os.MkdirAll(d, 0o755)
	}
	for i, n := range []string{"ens18", "ens19", "ens20"} {
		os.MkdirAll(filepath.Join(r.sys, n, "device"), 0o755)
		os.WriteFile(filepath.Join(r.sys, n, "address"), []byte("bc:24:11:00:00:0"+string(rune('1'+i))+"\n"), 0o644)
		os.WriteFile(filepath.Join(r.sys, n, "carrier"), []byte("1\n"), 0o644)
		os.WriteFile(filepath.Join(r.sys, n, "speed"), []byte("1000\n"), 0o644)
	}
	os.MkdirAll(filepath.Join(r.sys, "lo"), 0o755)
	tpl, _ := os.ReadFile("fwos.templates")
	os.WriteFile(filepath.Join(r.fwos, "fwos.templates"), tpl, 0o644)
	os.WriteFile(filepath.Join(r.dir, "confmodule"), []byte(mockConfmodule), 0o644)
	os.WriteFile(filepath.Join(r.dir, "cmdline"), []byte(cmdline+"\n"), 0o644)
	os.WriteFile(filepath.Join(r.dir, "answers"), []byte(strings.Join(answers, "\n")+"\n"), 0o644)
	os.WriteFile(filepath.Join(bin, "ip"), []byte(mockIP), 0o755)
	for _, c := range []string{"debconf-loadtemplate", "modprobe", "insmod", "logger"} {
		os.WriteFile(filepath.Join(bin, c), []byte("#!/bin/sh\necho \""+c+" $*\" >> \"$T/log\"\n"), 0o755)
	}
	return r
}

func (r *run) exec(env ...string) (log, netconf string) {
	r.t.Helper()
	abs, _ := filepath.Abs("netconf.sh")
	// The installer's sh is BusyBox ash; dash is the closest that still
	// takes ip from PATH (BusyBox's own sh would run its built-in ip).
	// BusyBox's awk, sed and grep stand in for the installer's.
	sh := []string{"sh", abs}
	if d, err := exec.LookPath("dash"); err == nil {
		sh = []string{d, abs}
	}
	if bb, err := exec.LookPath("busybox"); err == nil {
		for _, applet := range []string{"awk", "sed", "grep", "tr"} {
			os.Symlink(bb, filepath.Join(r.dir, "bin", applet))
		}
	}
	// In an empty network namespace when possible: nothing here may touch
	// the host's links even if a real ip slipped in.
	if os.Geteuid() == 0 {
		if u, err := exec.LookPath("unshare"); err == nil {
			sh = append([]string{u, "--net"}, sh...)
		}
	}
	cmd := exec.Command(sh[0], sh[1:]...)
	cmd.Env = append([]string{"PATH=" + filepath.Join(r.dir, "bin") + ":/usr/bin:/bin", "T=" + r.dir,
		"FWOS_DIR=" + r.fwos, "FWOS_SYS=" + r.sys, "FWOS_CONFMODULE=" + filepath.Join(r.dir, "confmodule"),
		"FWOS_CMDLINE=" + filepath.Join(r.dir, "cmdline"), "FWOS_MODULES=" + filepath.Join(r.dir, "modules"),
		"FWOS_LINK_WAIT=0", "FWOS_KEEPUP_MAX=1", "FWOS_TARGET=" + filepath.Join(r.dir, "target"),
		"FWOS_STATUS=" + filepath.Join(r.dir, "status")}, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("netconf.sh: %v\n%s", err, out)
	}
	time.Sleep(1500 * time.Millisecond) // the keep-up loop runs once in the background
	l, _ := os.ReadFile(r.log)
	n, _ := os.ReadFile(filepath.Join(r.fwos, "netconf"))
	return string(l), string(n)
}

func has(t *testing.T, log string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(log, w+"\n") {
			t.Errorf("missing %q in:\n%s", w, log)
		}
	}
}

// "Install Bentara OS": no menu, choose the NIC and DHCP.
func TestNetconfPlainInstall(t *testing.T) {
	r := newRun(t, "auto=true priority=high",
		"fwos/mgmt-iface ens19 - bc:24:11:00:00:02",
		"fwos/ip-method dhcp")
	log, netconf := r.exec()
	if strings.Contains(log, "input fwos/netconf\n") {
		t.Error("menu shown without the Network Configuration entry")
	}
	has(t, log,
		"subst fwos/mgmt-iface CHOICES ens18 - bc:24:11:00:00:01, ens19 - bc:24:11:00:00:02, ens20 - bc:24:11:00:00:03",
		"set netcfg/disable_autoconfig false", "set netcfg/choose_interface ens19", "set netcfg/use_vlan false")
	if netconf != "" {
		t.Errorf("netconf = %q", netconf)
	}
}

// "Network Configuration": a LACP bond with VLAN 20, a bridge whose driver
// fails (stood in for by ens20) with VLAN 30, a refused removal, and
// Back from the interface list reopening the menu.
func TestNetconfMenu(t *testing.T) {
	r := newRun(t, "auto=true fwos/netconf=true",
		"fwos/netconf bond",
		"fwos/netconf-members ens18, ens19",
		"fwos/netconf vlan",
		"fwos/netconf-parent bond0",
		"fwos/netconf-vlan-id abc",
		"fwos/netconf-vlan-id 20",
		"fwos/netconf bridge",
		"fwos/netconf-members ens20",
		"fwos/netconf vlan",
		"fwos/netconf-parent br0",
		"fwos/netconf-vlan-id 30",
		"fwos/netconf remove",
		"fwos/netconf-delete bond0",
		"fwos/netconf done",
		"fwos/mgmt-iface BACK",
		"fwos/netconf done",
		"fwos/mgmt-iface br0.30 - VLAN 30 on br0",
		"fwos/ip-method manual")
	log, netconf := r.exec("BRIDGE_FAIL=1")
	has(t, log,
		"subst fwos/netconf-members CHOICES ens18, ens19, ens20",
		"ip link add bond0 type bond",
		"ip link set ens18 down",
		"ip link set bond0 up",
		"subst fwos/error MSG \"abc\" is not a VLAN ID: enter a number from 1 to 4094.",
		"ip link add link bond0 name bond0.20 type vlan id 20",
		// ens18/19 are in bond0: only ens20 and the bond can be bridged.
		"subst fwos/netconf-members CHOICES ens20",
		"insmod "+r.fwos+"/modules/bridge.ko",
		"ip link add link ens20 name ens20.30 type vlan id 30",
		"subst fwos/error MSG bond0 is used by bond0.20: remove that first.",
		"back fwos/mgmt-iface",
		"subst fwos/netconf CURRENT bond0 (LACP bond of ens18+ens19); br0 (bridge of ens20); bond0.20 (VLAN 20 on bond0); br0.30 (VLAN 30 on br0)",
		"subst fwos/mgmt-iface CHOICES bond0.20 - VLAN 20 on bond0, br0.30 - VLAN 30 on br0, br0 - bridge of ens20, bond0 - LACP bond of ens18+ens19",
		"set netcfg/disable_autoconfig true",
		"set netcfg/choose_interface ens20.30",
		"title debian-installer/fwos-netconf/title",
		// netcfg takes links down: the keep-up loop raises them again,
		// the stand-in ens20 for br0 and its VLAN included.
		"ip link set ens18 up", "ip link set bond0 up", "ip link set bond0.20 up", "ip link set ens20.30 up")
	for f, want := range map[string]string{"mode": "802.3ad", "slaves": "+ens19", "lacp_rate": "fast"} {
		if b, _ := os.ReadFile(filepath.Join(r.sys, "bond0", "bonding", f)); strings.TrimSpace(string(b)) != want {
			t.Errorf("bond0 %s = %q, want %q", f, b, want)
		}
	}
	if want := "BOND=bond0 802.3ad ens18,ens19\nBRIDGE=br0 ens20\nMGMT=br0.30\n"; netconf != want {
		t.Errorf("netconf = %q, want %q", netconf, want)
	}
}

// Removing works when nothing depends on the item, and frees its members.
func TestNetconfRemove(t *testing.T) {
	r := newRun(t, "fwos/netconf=true",
		"fwos/netconf bond",
		"fwos/netconf-members ens18, ens19",
		"fwos/netconf remove",
		"fwos/netconf-delete bond0",
		"fwos/netconf done",
		"fwos/mgmt-iface ens18 - bc:24:11:00:00:01",
		"fwos/ip-method manual")
	log, netconf := r.exec()
	has(t, log, "ip link del bond0", "subst fwos/netconf CURRENT none - the network cards are used as they are",
		"subst fwos/mgmt-iface CHOICES ens18 - bc:24:11:00:00:01, ens19 - bc:24:11:00:00:02, ens20 - bc:24:11:00:00:03",
		"set netcfg/choose_interface ens18")
	if netconf != "" {
		t.Errorf("netconf = %q", netconf)
	}
}

// Virtual NICs report no link speed: LACP would never come up, so the
// bond becomes active-backup and the user is told.
func TestNetconfVirtualNICs(t *testing.T) {
	r := newRun(t, "fwos/netconf=true",
		"fwos/netconf bond",
		"fwos/netconf-members ens18, ens19",
		"fwos/netconf done",
		"fwos/mgmt-iface bond0 - active-backup bond of ens18+ens19",
		"fwos/ip-method dhcp")
	for _, n := range []string{"ens18", "ens19"} {
		os.WriteFile(filepath.Join(r.sys, n, "speed"), []byte("-1\n"), 0o644)
	}
	log, netconf := r.exec()
	has(t, log, "subst fwos/note MSG These network cards do not report their link speed (virtual NICs, e.g. VirtIO), which LACP needs: bond0 is created as an active-backup bond instead. On physical NICs LACP is used.",
		"subst fwos/netconf CURRENT bond0 (active-backup bond of ens18+ens19)",
		"set netcfg/choose_interface bond0", "set netcfg/disable_autoconfig false")
	if b, _ := os.ReadFile(filepath.Join(r.sys, "bond0", "bonding", "mode")); strings.TrimSpace(string(b)) != "active-backup" {
		t.Errorf("bond0 mode = %q", b)
	}
	if _, err := os.Stat(filepath.Join(r.sys, "bond0", "bonding", "lacp_rate")); err == nil {
		t.Error("LACP options set on an active-backup bond")
	}
	if netconf != "BOND=bond0 active-backup ens18,ens19\n" {
		t.Errorf("netconf = %q", netconf)
	}
}

// Run again from the main menu after netcfg configured the network: the
// old addresses are dropped and netcfg runs for the new choice. On a first
// run netcfg is left to the main menu.
func TestNetconfRunAgain(t *testing.T) {
	for _, tc := range []struct {
		status string
		again  bool
	}{{"install ok installed", true}, {"install ok unpacked", false}} {
		r := newRun(t, "fwos/netconf=true",
			"fwos/netconf done",
			"fwos/mgmt-iface ens19 - bc:24:11:00:00:02",
			"fwos/ip-method manual")
		os.WriteFile(filepath.Join(r.dir, "status"), []byte("Package: ethdetect\nStatus: install ok installed\n\n"+
			"Package: netcfg\nStatus: "+tc.status+"\nInstaller-Menu-Item: 1800\n\n"), 0o644)
		os.WriteFile(filepath.Join(r.dir, "bin", "netcfg"), []byte("#!/bin/sh\necho netcfg >> \"$T/log\"\n"), 0o755)
		log, _ := r.exec()
		has(t, log, "logger -t fwos-netconf management ens19 (ens19), manual")
		if again := strings.Contains(log, "\nnetcfg\n"); again != tc.again {
			t.Errorf("%s: netcfg run = %v:\n%s", tc.status, again, log)
		}
		if tc.again {
			has(t, log, "ip addr flush dev ens18", "ip addr flush dev ens20", "logger -t fwos-netconf netcfg run again: exit 0")
			if strings.Contains(log, "flush dev lo\n") {
				t.Error("flushed lo")
			}
		}
	}
}

// register.sh adds the menu step as a complete entry: a package the
// installer appends afterwards must not run into it.
func TestRegisterEntry(t *testing.T) {
	dir := t.TempDir()
	status := filepath.Join(dir, "status")
	os.WriteFile(status, []byte("Package: netcfg\nStatus: install ok installed\n"), 0o644)
	script := os.Getenv("FWOS_REGISTER")
	if script == "" {
		script, _ = filepath.Abs("register.sh")
	}
	cmd := exec.Command("sh", script)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "FWOS_STATUS=" + status, "FWOS_INFO=" + dir}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("register.sh: %v\n%s", err, out)
	}
	f, _ := os.OpenFile(status, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("Package: apt-mirror-setup\nStatus: install ok installed\n")
	f.Close()
	b, _ := os.ReadFile(status)
	entries := strings.Split(strings.TrimSpace(string(b)), "\n\n")
	if len(entries) != 3 || !strings.HasPrefix(entries[1], "Package: fwos-netconf\n") ||
		!strings.HasSuffix(entries[1], "\nInstaller-Menu-Item: 1750") {
		t.Errorf("status:\n%s", b)
	}
	if l, err := os.Readlink(filepath.Join(dir, "fwos-netconf.postinst")); err != nil || l != "/fwos/netconf.sh" {
		t.Errorf("postinst link = %q, %v", l, err)
	}
}
