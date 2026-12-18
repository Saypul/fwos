package update

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// Packages are the Debian packages features of newer releases need. A
// system installed from an older ISO gets them on its next start of
// fwos-web (EnsurePackages), since the old updater does not know them.
var Packages = []string{"dnsmasq-base", "chrony", "keepalived", "conntrackd", "strongswan-swanctl", "charon-systemd", "openvpn", "unattended-upgrades", "snmpd", "frr"}

// Missing returns the packages of list that dpkg does not have installed.
func Missing(list []string) []string {
	var out []string
	for _, p := range list {
		b, err := exec.Command("dpkg-query", "-W", "-f=${db:Status-Status}", p).Output()
		if err != nil || strings.TrimSpace(string(b)) != "installed" {
			out = append(out, p)
		}
	}
	return out
}

// EnsurePackages installs whatever of Packages is missing. It needs the
// Debian mirror (or the offline repository the ISO set up).
func EnsurePackages(ctx context.Context) ([]string, error) {
	miss := Missing(Packages)
	if len(miss) == 0 {
		return nil, nil
	}
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	upd := exec.CommandContext(ctx, "apt-get", "update", "-qq")
	upd.Env = env
	upd.Run() // a stale index may still have the packages
	args := append([]string{"install", "-y", "-qq", "--no-install-recommends"}, miss...)
	cmd := exec.CommandContext(ctx, "apt-get", args...)
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		return miss, fmt.Errorf("apt-get install %s: %v: %s", strings.Join(miss, " "), err, lastLines(string(out), 3))
	}
	// fwos runs keepalived, conntrackd and snmpd under its own units.
	for _, u := range []string{"keepalived.service", "conntrackd.service", "snmpd.service"} {
		exec.Command("systemctl", "disable", "--now", u).Run()
		exec.Command("systemctl", "mask", u).Run()
	}
	// FRR starts with Debian's sample config on install; fwos enables it
	// when routing: is configured.
	if slices.Contains(miss, "frr") {
		exec.Command("systemctl", "disable", "--now", "frr.service").Run()
	}
	return miss, nil
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " | ")
}
