// Package apply installs rendered files onto the system with a
// commit-confirm safety net: unless confirmed in time, a systemd timer
// restores the last confirmed state.
package apply

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"fwos/internal/config"
	"fwos/internal/ovpn"
	"fwos/internal/render"
	"fwos/internal/wireguard"
)

const (
	rollbackUnit = "fwos-rollback"
	wgConf       = "etc/wireguard/wg0.conf"
	wgUnit       = "wg-quick@wg0"
	idsConf      = "etc/fwos/suricata.yaml"
	idsEnv       = "etc/fwos/suricata.env"
	idsDrop      = "etc/fwos/suricata-drop.conf"
	idsUnit      = "fwos-suricata"
	dnsConf      = "etc/fwos/dnsmasq.conf"
	dnsUnit      = "fwos-dns"
	ntpConf      = "etc/chrony/conf.d/fwos.conf"
	ntpUnit      = "chrony"
	qosScript    = "etc/fwos/qos.sh"
	qosUnit      = "fwos-qos"
	haConf       = "etc/fwos/keepalived.conf"
	haUnit       = "fwos-ha"
	ctdConf      = "etc/fwos/conntrackd.conf"
	ctdUnit      = "fwos-conntrackd"
	ipsecConf    = "etc/swanctl/conf.d/fwos.conf"
	ipsecSecrets = "etc/swanctl/conf.d/fwos-secrets.conf"
	ipsecUnit    = "strongswan"
	ovpnConf     = "etc/fwos/openvpn/server.conf"
	ovpnUnit     = "fwos-openvpn"
	aptConf      = "etc/apt/apt.conf.d/52fwos-auto-upgrades"
	snmpConf     = "etc/fwos/snmpd.conf"
	appsRules    = "etc/fwos/suricata-apps.rules"
	frrConf      = "etc/frr/frr.conf"
	frrDaemons   = "etc/frr/daemons"
	frrUnit      = "frr"
	networkdDrop = "etc/systemd/networkd.conf.d/90-fwos.conf"
	// BGPPasswordFile holds the TCP-MD5 passwords by neighbor (JSON).
	BGPPasswordFile = "etc/fwos/bgp-secret.json"
	snmpUnit        = "fwos-snmpd"
	// SNMPSecretFile holds the community and v3 passwords (JSON).
	SNMPSecretFile = "etc/fwos/snmp-secret.json"
	// IPsecPSKFile holds the pre-shared keys by tunnel name (JSON).
	IPsecPSKFile = "etc/fwos/ipsec-psk.json"
)

type Applier struct {
	// Root prefixes every system path; "/" in production, a temp dir in tests.
	Root string
	// Self is the fwctl binary the rollback timer will invoke.
	Self string
	// Run executes a system command. Overridden in tests.
	Run func(name string, args ...string) error
	// MemMB reports the RAM in MB; nil reads /proc/meminfo (tests set it).
	MemMB func() int

	mu sync.Mutex
	// oldLinks are the interfaces fwos's .netdev files created before the
	// files were replaced, with the file's text; activate deletes those no
	// longer configured or changed (networkd never removes or updates an
	// existing netdev itself). oldMembers maps each bond/bridge member to
	// its master then, so members taken out are released. oldRoutes are
	// the routes fwos's .network files configured then: networkd keeps a
	// route its reconfigured file no longer lists, so activate deletes it.
	oldLinks   map[string]string
	oldMembers map[string]string
	oldRoutes  map[string][]string
}

func New(self string) *Applier {
	return &Applier{Root: "/", Self: self, Run: run}
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

func (a *Applier) p(rel string) string { return filepath.Join(a.Root, rel) }

func (a *Applier) StateDir() string      { return a.p("etc/fwos") }
func (a *Applier) CandidatePath() string { return a.p("etc/fwos/config.yaml") }
func (a *Applier) RunningPath() string   { return a.p("etc/fwos/running.yaml") }
func (a *Applier) snapshotDir() string   { return a.p("etc/fwos/rollback") }
func (a *Applier) pendingPath() string   { return a.p("etc/fwos/rollback/pending") }

// installed lists the system files fwos owns, relative to Root.
func (a *Applier) installed() ([]string, error) {
	files := []string{"etc/fwos/nftables.nft", "etc/sysctl.d/90-fwos.conf", "etc/fwos/running.yaml", wgConf, idsConf, idsEnv, idsDrop, dnsConf, ntpConf, qosScript, haConf, ctdConf, ipsecConf, ipsecSecrets, ovpnConf, aptConf, snmpConf, frrConf, frrDaemons, networkdDrop, appsRules}
	nd, err := filepath.Glob(a.p("etc/systemd/network/" + render.NetworkdPrefix + "*"))
	if err != nil {
		return nil, err
	}
	for _, f := range nd {
		rel, _ := filepath.Rel(a.Root, f)
		files = append(files, rel)
	}
	return files, nil
}

func target(name string) string {
	switch {
	case name == render.NftFile:
		return "etc/fwos/nftables.nft"
	case name == render.SysctlFile:
		return "etc/sysctl.d/90-fwos.conf"
	case name == render.WGFile:
		return wgConf
	case name == render.IDSConf:
		return idsConf
	case name == render.IDSEnv:
		return idsEnv
	case name == render.IDSDrop:
		return idsDrop
	case name == render.DNSConf:
		return dnsConf
	case name == render.NTPConf:
		return ntpConf
	case name == render.QoSScript:
		return qosScript
	case name == render.KeepalivedConf:
		return haConf
	case name == render.SwanctlConf:
		return ipsecConf
	case name == render.OVPNConf:
		return ovpnConf
	case name == render.AptConf:
		return aptConf
	case name == render.SNMPConf:
		return snmpConf
	case name == render.AppsRules:
		return appsRules
	case name == render.FRRConf:
		return frrConf
	case name == render.FRRDaemons:
		return frrDaemons
	case name == render.NetworkdConf:
		return networkdDrop
	case name == render.ConntrackdConf:
		return ctdConf
	case name == ipsecSecretsName:
		return ipsecSecrets
	case strings.HasPrefix(name, "networkd/"):
		return "etc/systemd/network/" + strings.TrimPrefix(name, "networkd/")
	}
	return ""
}

// Pending reports whether an apply is waiting for confirmation and when it
// will be rolled back.
func (a *Applier) Pending() (time.Time, bool) {
	b, err := os.ReadFile(a.pendingPath())
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t, err == nil
}

// Apply validates, renders and activates the config. With confirm > 0 a
// rollback is scheduled that Confirm must cancel.
func (a *Applier) Apply(c *config.Config, confirm time.Duration) error {
	return a.ApplyNote(c, confirm, "")
}

// ApplyNote is Apply recording who or what applied it in the history.
func (a *Applier) ApplyNote(c *config.Config, confirm time.Duration, note string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	var sec *wireguard.Secrets
	if c.WireGuard.Enabled {
		var err error
		if sec, err = a.WGStore().Load(c); err != nil {
			return fmt.Errorf("wireguard keys: %w", err)
		}
	}
	files, err := render.All(c, sec)
	if err != nil {
		return err
	}
	if c.IDS.Enabled {
		if mb := a.memMB(); mb > 0 && mb < IDSMinMemMB {
			return fmt.Errorf("IDS tidak diaktifkan: RAM VM %d MB, Suricata dengan ET Open butuh ±650 MB (puncak ±900 MB) sehingga sistem bisa kehabisan memori. Naikkan RAM ke minimal 2 GB, atau matikan IDS", mb)
		}
	}

	tmp, err := os.CreateTemp("", "fwos-*.nft")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	tmp.WriteString(files[render.NftFile])
	tmp.Close()
	if err := a.Run("nft", "-c", "-f", tmp.Name()); err != nil {
		return fmt.Errorf("ruleset check failed, nothing changed: %w", err)
	}

	// Snapshot only the last confirmed state: re-applying while a rollback
	// is pending must still roll back to what worked.
	if _, pending := a.Pending(); !pending {
		if err := a.snapshot(); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
	}

	prevWG, _ := os.ReadFile(a.p(wgConf))
	prevIDS := a.idsState()
	prevDNS, _ := os.ReadFile(a.p(dnsConf))
	prevNTP, _ := os.ReadFile(a.p(ntpConf))
	prevQoS, _ := os.ReadFile(a.p(qosScript))
	prevHA, _ := os.ReadFile(a.p(haConf))
	prevSNMP, _ := os.ReadFile(a.p(snmpConf))
	prevFRR := a.frrState()
	prevDrop, _ := os.ReadFile(a.p(networkdDrop))
	prevCtd, _ := os.ReadFile(a.p(ctdConf))
	prevIPsec, _ := os.ReadFile(a.p(ipsecConf))
	prevIPsec = append(prevIPsec, a.readIPsecSecrets()...)
	prevOVPN, _ := os.ReadFile(a.p(ovpnConf))
	ovpnChanged := false
	if c.OpenVPN.Enabled {
		pki := ovpn.PKI{Dir: a.p("etc/fwos/openvpn")}
		if err := pki.Ensure(c.System.Hostname); err != nil {
			return fmt.Errorf("openvpn PKI: %w", err)
		}
		var active []string
		for _, cl := range c.OpenVPN.Clients {
			if !cl.Disabled {
				active = append(active, cl.Name)
			}
		}
		if ovpnChanged, err = pki.Sync(active); err != nil {
			return fmt.Errorf("openvpn clients: %w", err)
		}
	}
	if conf := render.SNMPd(c, a.snmpSecretForApply(c)); conf != "" {
		files[render.SNMPConf] = conf
	}
	frr, err := render.FRR(c, a.BGPPasswords())
	if err != nil {
		return err
	}
	if frr != "" {
		files[render.FRRConf] = frr
	}
	files[ipsecSecretsName] = render.SwanctlSecrets(c, a.IPsecPSK())
	if render.Swanctl(c) == "" {
		delete(files, ipsecSecretsName)
	}
	if err := a.install(files); err != nil {
		a.restoreAndActivate()
		return fmt.Errorf("install failed, previous state restored: %w", err)
	}
	if err := c.Save(a.RunningPath()); err != nil {
		return err
	}
	if err := a.activate(string(prevWG), prevIDS, string(prevDNS), string(prevNTP), string(prevQoS), string(prevHA), string(prevCtd), string(prevIPsec), string(prevSNMP), prevFRR, string(prevDrop)); err != nil {
		a.restoreAndActivate()
		return fmt.Errorf("activation failed, previous state restored: %w", err)
	}
	// Revoked clients must drop their sessions: restart on PKI changes.
	if ovpnChanged {
		prevOVPN = nil
	}
	if err := a.activateService(ovpnConf, ovpnUnit, string(prevOVPN), "/usr/sbin/openvpn", "openvpn"); err != nil {
		a.restoreAndActivate()
		return fmt.Errorf("activation failed, previous state restored: %w", err)
	}

	status := "pending"
	if confirm <= 0 {
		status = "applied"
	}
	if err := a.recordVersion(c, note, status); err != nil {
		return fmt.Errorf("history: %w", err)
	}
	if confirm <= 0 {
		return a.clearPending()
	}
	a.Run("systemctl", "stop", rollbackUnit+".timer")
	if err := a.Run("systemd-run", "--unit="+rollbackUnit, "--on-active="+fmt.Sprint(int(confirm.Seconds())),
		"--timer-property=AccuracySec=1s", a.Self, "rollback"); err != nil {
		a.restoreAndActivate()
		return fmt.Errorf("could not schedule rollback, previous state restored: %w", err)
	}
	deadline := time.Now().Add(confirm).Format(time.RFC3339)
	return writeFile(a.pendingPath(), []byte(deadline+"\n"))
}

func (a *Applier) Confirm() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, pending := a.Pending(); !pending {
		return errors.New("nothing to confirm")
	}
	if err := a.Run("systemctl", "stop", rollbackUnit+".timer"); err != nil {
		return err
	}
	a.markLatest("confirmed")
	return a.clearPending()
}

func (a *Applier) Rollback() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, pending := a.Pending(); !pending {
		return errors.New("no pending apply to roll back")
	}
	a.Run("systemctl", "stop", rollbackUnit+".timer")
	if err := a.restoreAndActivate(); err != nil {
		return err
	}
	a.markLatest("rolled-back")
	return a.clearPending()
}

func (a *Applier) clearPending() error {
	return os.RemoveAll(a.snapshotDir())
}

func (a *Applier) snapshot() error {
	dir := a.snapshotDir()
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	files, err := a.installed()
	if err != nil {
		return err
	}
	for _, rel := range files {
		b, err := os.ReadFile(a.p(rel))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(dir, "files", rel), b); err != nil {
			return err
		}
	}
	return nil
}

// Outdated lists the installed files that differ from what this version
// renders for the running configuration: after an update, the rules of the
// new version are only in place once the running config is applied again.
func (a *Applier) Outdated() ([]string, error) {
	c, err := config.Load(a.RunningPath())
	if err != nil {
		return nil, err
	}
	var sec *wireguard.Secrets
	if c.WireGuard.Enabled {
		if sec, err = a.WGStore().Load(c); err != nil {
			return nil, err
		}
	}
	files, err := render.All(c, sec)
	if err != nil {
		return nil, err
	}
	var out []string
	for name, body := range files {
		t := target(name)
		if t == "" {
			continue
		}
		if b, err := os.ReadFile(a.p(t)); err != nil || string(b) != body {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (a *Applier) install(files render.Files) error {
	if err := a.removeOwned(); err != nil {
		return err
	}
	for name, body := range files {
		t := target(name)
		if t == "" {
			return fmt.Errorf("no target for %s", name)
		}
		if err := writeFile(a.p(t), []byte(body)); err != nil {
			return err
		}
	}
	return nil
}

func (a *Applier) removeOwned() error {
	a.oldLinks, a.oldMembers, a.oldRoutes = a.netdevLinks(), a.linkMembers(), a.networkRoutes()
	files, err := a.installed()
	if err != nil {
		return err
	}
	for _, rel := range files {
		if strings.HasPrefix(rel, "etc/systemd/network/") || rel == wgConf || strings.HasPrefix(rel, "etc/fwos/suricata") || rel == dnsConf || rel == ntpConf || rel == haConf || rel == ctdConf || rel == ipsecConf || rel == ipsecSecrets || rel == ovpnConf || rel == snmpConf || rel == frrConf || rel == frrDaemons || rel == networkdDrop {
			if err := os.Remove(a.p(rel)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// restoreFiles replaces every fwos-owned file with the snapshot. Files that
// did not exist at snapshot time are removed.
func (a *Applier) restoreFiles() error {
	a.oldLinks, a.oldMembers, a.oldRoutes = a.netdevLinks(), a.linkMembers(), a.networkRoutes()
	owned, err := a.installed()
	if err != nil {
		return err
	}
	for _, rel := range owned {
		if err := os.Remove(a.p(rel)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	base := filepath.Join(a.snapshotDir(), "files")
	if _, err := os.Stat(base); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, path)
		return writeFile(a.p(rel), b)
	})
}

// restoreAndActivate puts the snapshot back and reloads everything,
// attempting activation even if restoring a file failed.
func (a *Applier) restoreAndActivate() error {
	err := a.restoreFiles()
	if aerr := a.activate("", "", "", "\x00", "\x00", "", "", "\x00", "", "", "\x00"); err == nil {
		err = aerr
	}
	if aerr := a.activateService(ovpnConf, ovpnUnit, "", "/usr/sbin/openvpn", "openvpn"); err == nil {
		err = aerr
	}
	return err
}

// BootCheck runs early at boot, before the ruleset is loaded. The rollback
// timer does not survive a reboot, so an apply that was still unconfirmed
// is reverted on disk here and boot then activates the confirmed state.
func (a *Applier) BootCheck() (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, pending := a.Pending(); !pending {
		return false, nil
	}
	if err := a.restoreFiles(); err != nil {
		return true, err
	}
	a.markLatest("rolled-back")
	return true, a.clearPending()
}

// WGStore is where the WireGuard secrets live.
func (a *Applier) WGStore() wireguard.Store { return wireguard.Store{Dir: a.p("etc/fwos/wireguard")} }

// activate loads everything that was installed. prevWG / prevIDS describe
// the state before this change ("" forces a restart).
func (a *Applier) activate(prevWG, prevIDS, prevDNS, prevNTP, prevQoS, prevHA, prevCtd, prevIPsec, prevSNMP, prevFRR, prevDrop string) error {
	nft := a.p("etc/fwos/nftables.nft")
	if _, err := os.Stat(nft); err == nil {
		if err := a.Run("nft", "-f", nft); err != nil {
			return err
		}
	} else {
		// No previous ruleset existed: removing ours returns to an open box,
		// the same state as before the first apply.
		a.Run("nft", "delete", "table", "inet", "fwos")
	}
	if _, err := os.Stat(a.p("etc/sysctl.d/90-fwos.conf")); err == nil {
		if err := a.Run("sysctl", "-q", "-p", a.p("etc/sysctl.d/90-fwos.conf")); err != nil {
			return err
		}
	}
	// A changed bond or bridge (mode, STP) is recreated by networkd, and a
	// NIC taken out of one is released, before networkd reconfigures.
	cur, members := a.netdevLinks(), a.linkMembers()
	for _, l := range sortedKeys(a.oldLinks) {
		if body, ok := cur[l]; ok && body != a.oldLinks[l] {
			a.Run("ip", "link", "del", l)
		}
	}
	for _, m := range sortedKeys(a.oldMembers) {
		if members[m] != a.oldMembers[m] {
			a.Run("ip", "link", "set", "dev", m, "nomaster")
		}
	}
	if err := a.Run("networkctl", "reload"); err != nil {
		return err
	}
	for _, l := range sortedKeys(a.oldLinks) {
		if _, ok := cur[l]; !ok {
			a.Run("ip", "link", "del", l)
		}
	}
	routes := a.networkRoutes()
	for _, r := range slices.Sorted(maps.Keys(a.oldRoutes)) {
		if _, ok := routes[r]; !ok {
			a.Run("ip", append([]string{"route", "del"}, a.oldRoutes[r]...)...)
		}
	}
	a.oldLinks, a.oldMembers, a.oldRoutes = nil, nil, nil
	if err := a.activateWG(prevWG); err != nil {
		return err
	}
	if err := a.activateDNS(prevDNS); err != nil {
		return err
	}
	if err := a.activateNTP(prevNTP); err != nil {
		return err
	}
	if err := a.activateQoS(prevQoS); err != nil {
		return err
	}
	if err := a.activateService(ctdConf, ctdUnit, prevCtd, "/usr/sbin/conntrackd", "conntrackd"); err != nil {
		return err
	}
	if err := a.activateService(haConf, haUnit, prevHA, "/usr/sbin/keepalived", "keepalived"); err != nil {
		return err
	}
	if err := a.activateIPsec(prevIPsec); err != nil {
		return err
	}
	if err := a.activateService(snmpConf, snmpUnit, prevSNMP, "/usr/sbin/snmpd", "snmpd"); err != nil {
		return err
	}
	if err := a.activateRouting(prevFRR, prevDrop); err != nil {
		return err
	}
	return a.activateIDS(prevIDS)
}

// need checks that a program fwos drives is installed. Packages added in
// later releases may be missing on systems installed before them.
func (a *Applier) need(bin, pkg string) error {
	if a.Root != "/" {
		return nil // tests
	}
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("%s belum terpasang: jalankan 'apt install %s' (atau 'fwctl update', yang memasang paket yang kurang)", filepath.Base(bin), pkg)
	}
	return nil
}

// activateDNS runs dnsmasq (DHCP and DNS) when it has a config. prev ""
// with a config present (rollback, boot) forces a restart.
func (a *Applier) activateDNS(prev string) error {
	cur, err := os.ReadFile(a.p(dnsConf))
	if errors.Is(err, os.ErrNotExist) {
		if prev != "" {
			a.Run("systemctl", "disable", "--now", dnsUnit)
		}
		return nil
	}
	if err := a.need("/usr/sbin/dnsmasq", "dnsmasq-base"); err != nil {
		return err
	}
	if err := a.Run("systemctl", "enable", dnsUnit); err != nil {
		return err
	}
	if string(cur) != prev {
		return a.Run("systemctl", "restart", dnsUnit)
	}
	// The ruleset was reloaded, emptying the application sets; clear
	// dnsmasq's cache so every next lookup goes upstream and refills them
	// (dnsmasq 2.91 also refills from its cache, older ones do not).
	if strings.Contains(string(cur), "nftset=") {
		a.Run("systemctl", "kill", "-s", "HUP", dnsUnit)
	}
	return nil
}

// activateNTP restarts chrony when its fwos drop-in changed (or went).
func (a *Applier) activateNTP(prev string) error {
	cur, err := os.ReadFile(a.p(ntpConf))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if string(cur) == prev {
		return nil
	}
	if len(cur) == 0 {
		// Drop-in removed: chrony goes on as a plain client, if installed.
		a.Run("systemctl", "try-restart", ntpUnit)
		return nil
	}
	if err := a.need("/usr/sbin/chronyd", "chrony"); err != nil {
		return err
	}
	if err := a.Run("systemctl", "enable", ntpUnit); err != nil {
		return err
	}
	return a.Run("systemctl", "restart", ntpUnit)
}

// idsState is what decides whether Suricata must restart: its override
// and runmode arguments. drop.conf only affects the rule build, which the
// ids manager handles with a live reload.
func (a *Applier) idsState() string {
	y, _ := os.ReadFile(a.p(idsConf))
	e, _ := os.ReadFile(a.p(idsEnv))
	if len(y) == 0 && len(e) == 0 {
		return ""
	}
	return string(y) + "\x00" + string(e)
}

func (a *Applier) activateIDS(prev string) error {
	cur := a.idsState()
	switch {
	case cur == "" && prev != "":
		a.Run("systemctl", "disable", "--now", idsUnit)
		return nil
	case cur == "":
		return nil
	}
	if err := a.Run("systemctl", "enable", idsUnit); err != nil {
		return err
	}
	if cur != prev {
		// Traffic keeps flowing meanwhile: the ips queue is fail-open.
		return a.Run("systemctl", "restart", idsUnit)
	}
	return nil
}

// activateWG applies wg0.conf. Peer changes go through `wg syncconf`
// (the unit's reload), which keeps existing tunnels up; a changed
// [Interface] section or a removed routed network needs a restart,
// because wg-quick only sets addresses and routes at start-up.
func (a *Applier) activateWG(prev string) error {
	cur, err := os.ReadFile(a.p(wgConf))
	if errors.Is(err, os.ErrNotExist) {
		if prev != "" {
			// wg-quick down needs the config that is already gone: the
			// unit's stop fails, so the device is removed here.
			a.Run("systemctl", "disable", "--now", wgUnit)
			a.Run("ip", "link", "del", config.WGDevice)
			a.Run("systemctl", "reset-failed", wgUnit)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if err := a.Run("systemctl", "enable", wgUnit); err != nil {
		return err
	}
	oldIface, oldNets := wireguard.ConfNetworks(prev)
	newIface, newNets := wireguard.ConfNetworks(string(cur))
	removed := false
	for _, n := range oldNets {
		removed = removed || !slices.Contains(newNets, n)
	}
	if prev == "" || oldIface != newIface || removed {
		return a.Run("systemctl", "restart", wgUnit)
	}
	if err := a.Run("systemctl", "reload-or-restart", wgUnit); err != nil {
		return err
	}
	for _, n := range newNets {
		if !slices.Contains(oldNets, n) {
			if err := a.Run("ip", "route", "replace", n, "dev", config.WGDevice); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	// WireGuard configs, IPsec and SNMP secrets carry keys, also in rollback snapshots.
	mode := os.FileMode(0o644)
	if strings.Contains(path, "wireguard") || strings.Contains(path, "swanctl") || strings.Contains(path, "psk") || strings.Contains(path, "snmp") || strings.Contains(path, "frr.conf") || strings.Contains(path, "bgp-secret") {
		mode = 0o600
	}
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func yamlOf(c *config.Config) ([]byte, error) {
	tmp, err := os.CreateTemp("", "fwos-version-*.yaml")
	if err != nil {
		return nil, err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	if err := c.Save(tmp.Name()); err != nil {
		return nil, err
	}
	return os.ReadFile(tmp.Name())
}

// activateQoS runs the tc script when it changed (it briefly resets the
// queues of every interface) and keeps fwos-qos.service, which runs it at
// boot, enabled only while some link is shaped.
func (a *Applier) activateQoS(prev string) error {
	cur, err := os.ReadFile(a.p(qosScript))
	if err != nil {
		return nil
	}
	if string(cur) == prev {
		return nil
	}
	if err := a.Run("sh", a.p(qosScript)); err != nil {
		return fmt.Errorf("QoS (tc): %w", err)
	}
	if strings.Contains(string(cur), " cake ") {
		return a.Run("systemctl", "enable", qosUnit)
	}
	a.Run("systemctl", "disable", qosUnit)
	return nil
}

// activateService runs unit while its config file exists: restarted when
// the file changed, otherwise reloaded (keepalived re-adds the virtual
// addresses a networkd reload may have removed), stopped when it went.
func (a *Applier) activateService(conf, unit, prev, bin, pkg string) error {
	cur, err := os.ReadFile(a.p(conf))
	if errors.Is(err, os.ErrNotExist) {
		if prev != "" {
			a.Run("systemctl", "disable", "--now", unit)
		}
		return nil
	}
	if err := a.need(bin, pkg); err != nil {
		return err
	}
	if err := a.Run("systemctl", "enable", unit); err != nil {
		return err
	}
	if string(cur) != prev {
		return a.Run("systemctl", "restart", unit)
	}
	return a.Run("systemctl", "reload-or-restart", unit)
}

// ipsecSecretsName is the render-file key of the swanctl secrets, which
// apply adds from the stored pre-shared keys (they are not in config.yaml).
const ipsecSecretsName = "ipsec/secrets.conf"

// IPsecPSK returns the stored pre-shared keys by tunnel name.
func (a *Applier) IPsecPSK() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(a.p(IPsecPSKFile)); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

// SetIPsecPSK stores (or with "" removes) a tunnel's pre-shared key.
func (a *Applier) SetIPsecPSK(name, key string) error {
	if key != "" && (len(key) < 16 || strings.ContainsAny(key, "\"\\\n")) {
		return errors.New("pre-shared key minimal 16 karakter, tanpa tanda kutip atau garis miring terbalik")
	}
	m := a.IPsecPSK()
	if key == "" {
		delete(m, name)
	} else {
		m[name] = key
	}
	b, _ := json.Marshal(m)
	return writeFile(a.p(IPsecPSKFile), b)
}

func (a *Applier) readIPsecSecrets() []byte {
	b, _ := os.ReadFile(a.p(ipsecSecrets))
	return b
}

// activateIPsec (re)loads the tunnels into strongSwan when they changed;
// swanctl --load-all also unloads tunnels that are gone.
func (a *Applier) activateIPsec(prev string) error {
	cur, err := os.ReadFile(a.p(ipsecConf))
	cur = append(cur, a.readIPsecSecrets()...)
	if errors.Is(err, os.ErrNotExist) || len(cur) == 0 {
		if prev != "" && prev != "\x00" {
			a.Run("swanctl", "--load-all", "--noprompt")
		}
		return nil
	}
	if string(cur) == prev {
		return nil
	}
	if err := a.need("/usr/sbin/swanctl", "strongswan-swanctl charon-systemd"); err != nil {
		return err
	}
	if err := a.Run("systemctl", "enable", "--now", ipsecUnit); err != nil {
		return err
	}
	return a.Run("swanctl", "--load-all", "--noprompt")
}

// SNMPSecret returns the stored SNMP community and passwords.
func (a *Applier) SNMPSecret() render.SNMPSecret {
	var s render.SNMPSecret
	if b, err := os.ReadFile(a.p(SNMPSecretFile)); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

// SetSNMPSecret stores the SNMP community and passwords.
func (a *Applier) SetSNMPSecret(s render.SNMPSecret) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(a.p(SNMPSecretFile), b)
}

// snmpSecretForApply also creates the internal trap user's password.
func (a *Applier) snmpSecretForApply(c *config.Config) render.SNMPSecret {
	s := a.SNMPSecret()
	if c.SNMP.TrapHost != "" && s.Internal == "" {
		b := make([]byte, 18)
		rand.Read(b)
		s.Internal = base64.RawURLEncoding.EncodeToString(b)
		a.SetSNMPSecret(s)
	}
	return s
}

// RefreshSecrets rewrites the files carrying secrets kept outside
// config.yaml (IPsec keys, SNMP community and passwords) for the running
// configuration and reloads what changed: a new key alone does not make
// the candidate differ from the running config, so Apply would not run.
func (a *Applier) RefreshSecrets() error {
	c, err := config.Load(a.RunningPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	prevIPsec, _ := os.ReadFile(a.p(ipsecConf))
	prevIPsec = append(prevIPsec, a.readIPsecSecrets()...)
	prevSNMP, _ := os.ReadFile(a.p(snmpConf))
	prevFRR := a.frrState()
	if render.Swanctl(c) != "" {
		if err := writeFile(a.p(ipsecSecrets), []byte(render.SwanctlSecrets(c, a.IPsecPSK()))); err != nil {
			return err
		}
	}
	if conf := render.SNMPd(c, a.snmpSecretForApply(c)); conf != "" {
		if err := writeFile(a.p(snmpConf), []byte(conf)); err != nil {
			return err
		}
	} else {
		os.Remove(a.p(snmpConf))
	}
	if conf, err := render.FRR(c, a.BGPPasswords()); err == nil && conf != "" {
		if err := writeFile(a.p(frrConf), []byte(conf)); err != nil {
			return err
		}
	}
	if err := a.activateIPsec(string(prevIPsec)); err != nil {
		return err
	}
	if err := a.activateService(snmpConf, snmpUnit, string(prevSNMP), "/usr/sbin/snmpd", "snmpd"); err != nil {
		return err
	}
	drop, _ := os.ReadFile(a.p(networkdDrop))
	return a.activateRouting(prevFRR, string(drop))
}

func (a *Applier) frrState() string {
	conf, _ := os.ReadFile(a.p(frrConf))
	d, _ := os.ReadFile(a.p(frrDaemons))
	return string(conf) + string(d)
}

// activateRouting restarts networkd when its foreign-route setting
// changed, and runs FRR while it has a configuration ("\x00" prev =
// unknown, after a rollback).
func (a *Applier) activateRouting(prevFRR, prevDrop string) error {
	drop, _ := os.ReadFile(a.p(networkdDrop))
	if string(drop) != prevDrop {
		if err := a.Run("systemctl", "restart", "systemd-networkd"); err != nil {
			return err
		}
	}
	if _, err := os.Stat(a.p(frrConf)); errors.Is(err, os.ErrNotExist) {
		if prevFRR != "" {
			a.Run("systemctl", "disable", "--now", frrUnit)
		}
		return nil
	}
	if err := a.need("/usr/lib/frr/zebra", "frr"); err != nil {
		return err
	}
	if err := a.Run("systemctl", "enable", frrUnit); err != nil {
		return err
	}
	if a.frrState() != prevFRR {
		return a.Run("systemctl", "restart", frrUnit)
	}
	return a.Run("systemctl", "start", frrUnit)
}

// BGPPasswords returns the stored TCP-MD5 passwords by neighbor address.
func (a *Applier) BGPPasswords() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(a.p(BGPPasswordFile)); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

// SetBGPPassword stores (or with "" removes) a neighbor's password.
func (a *Applier) SetBGPPassword(addr, pw string) error {
	m := a.BGPPasswords()
	if pw == "" {
		delete(m, addr)
	} else {
		m[addr] = pw
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(a.p(BGPPasswordFile), b)
}

// IDSMinMemMB is the least RAM an apply turns Suricata on with.
const IDSMinMemMB = 1500

// memMB is the machine's RAM: MemMB when set (tests), else /proc/meminfo
// on the real system and unknown (0) under a test root.
func (a *Applier) memMB() int {
	if a.MemMB != nil {
		return a.MemMB()
	}
	if a.Root != "/" {
		return 0
	}
	return MemTotalMB()
}

// MemTotalMB reads the machine's RAM (0 when unknown); replaced in tests.
var MemTotalMB = func() int {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.Atoi(f[1])
			return kb / 1024
		}
	}
	return 0
}

// netdevLinks maps the interface names fwos's .netdev files define to the
// file's text.
func (a *Applier) netdevLinks() map[string]string {
	files, _ := filepath.Glob(a.p("etc/systemd/network/" + render.NetworkdPrefix + "*.netdev"))
	names := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "Name="); ok && v != "" {
				names[v] = string(b)
			}
		}
	}
	return names
}

// linkMembers maps each device fwos's .network files put into a bond or
// bridge to that master.
func (a *Applier) linkMembers() map[string]string {
	files, _ := filepath.Glob(a.p("etc/systemd/network/" + render.NetworkdPrefix + "*.network"))
	members := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var dev, master string
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, "Name="); ok {
				dev = v
			} else if v, ok := strings.CutPrefix(line, "Bond="); ok {
				master = v
			} else if v, ok := strings.CutPrefix(line, "Bridge="); ok {
				master = v
			}
		}
		if dev != "" && master != "" {
			members[dev] = master
		}
	}
	return members
}

// networkRoutes lists the routes fwos's .network files configure, each as
// the arguments of "ip route del" keyed by themselves.
func (a *Applier) networkRoutes() map[string][]string {
	files, _ := filepath.Glob(a.p("etc/systemd/network/" + render.NetworkdPrefix + "*.network"))
	routes := map[string][]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var dev string
		var route map[string]string
		add := func() {
			if route == nil || route["Destination"] == "" {
				return
			}
			args := []string{route["Destination"]}
			if v := route["Gateway"]; v != "" {
				args = append(args, "via", v)
			}
			if dev != "" {
				args = append(args, "dev", dev)
			}
			if v := route["Table"]; v != "" {
				args = append(args, "table", v)
			}
			if v := route["Metric"]; v != "" {
				args = append(args, "metric", v)
			}
			routes[strings.Join(args, " ")] = args
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") {
				add()
				route = nil
				if line == "[Route]" {
					route = map[string]string{}
				}
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			if k == "Name" && dev == "" {
				dev = v
			} else if route != nil {
				route[k] = v
			}
		}
		add()
	}
	return routes
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
