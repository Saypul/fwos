package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fwos/internal/apply"
	"fwos/internal/config"
	"fwos/internal/render"
)

func TestInitFromInstallerNetwork(t *testing.T) {
	a := &apply.Applier{Root: t.TempDir()}
	os.MkdirAll(a.StateDir(), 0o700)
	if err := initCmd(a, ""); err == nil {
		t.Error("init without installer-net must fail")
	}
	os.WriteFile(filepath.Join(a.StateDir(), "installer-net"),
		[]byte("DEV=ens18\nMAC=bc:24:11:00:00:01\nADDR=192.168.1.50/24\nGATEWAY=192.168.1.1\nDNS=127.0.0.53\n"), 0o644)
	if err := initCmd(a, ""); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(a.CandidatePath())
	if err != nil {
		t.Fatal(err)
	}
	if c.Interfaces[0].Dev != "ens18" || c.Interfaces[0].Addresses[0] != "192.168.1.50/24" || c.Routes[0].Via != "192.168.1.1" {
		t.Errorf("config: %+v %+v", c.Interfaces, c.Routes)
	}
	if c.System.DNS[0] != "192.168.1.1" || c.Object("admin").Addresses[0] != "192.168.1.0/24" {
		t.Errorf("dns %v admin %+v", c.System.DNS, c.Object("admin"))
	}
	if err := initCmd(a, "10.0.0.0/8"); err == nil {
		t.Error("init must not overwrite an existing config")
	}
	os.Remove(a.CandidatePath())
	if err := initCmd(a, "10.0.0.0/8, 172.16.0.0/12"); err != nil {
		t.Fatal(err)
	}
	c, _ = config.Load(a.CandidatePath())
	if got := c.Object("admin").Addresses; len(got) != 2 || got[1] != "172.16.0.0/12" {
		t.Errorf("allow = %v", got)
	}
}

// Installed over a VLAN: the installer's ens18.100 becomes NIC ens18 with
// VLAN 100, and networkd gets the VLAN netdev.
func TestInitFromInstallerVLAN(t *testing.T) {
	a := &apply.Applier{Root: t.TempDir()}
	os.MkdirAll(a.StateDir(), 0o700)
	os.WriteFile(filepath.Join(a.StateDir(), "installer-net"),
		[]byte("DEV=ens18.100\nMAC=bc:24:11:00:00:01\nADDR=10.20.0.5/24\nGATEWAY=10.20.0.1\nDNS=10.20.0.1\n"), 0o644)
	if err := initCmd(a, ""); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(a.CandidatePath())
	if err != nil {
		t.Fatal(err)
	}
	if i := c.Interfaces[0]; i.Dev != "ens18" || i.VLAN != 100 || i.Addresses[0] != "10.20.0.5/24" {
		t.Fatalf("interface: %+v", i)
	}
	files, err := render.Networkd(c)
	if err != nil {
		t.Fatal(err)
	}
	var netdev, parent bool
	for name, body := range files {
		netdev = netdev || strings.HasSuffix(name, ".netdev") && strings.Contains(body, "Kind=vlan") && strings.Contains(body, "Id=100")
		parent = parent || strings.Contains(body, "VLAN=ens18.100")
	}
	if !netdev || !parent {
		t.Errorf("networkd files: %v", files)
	}
}
