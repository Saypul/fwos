package hasync

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
)

func TestPackUnpack(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "wireguard"), 0o700)
	os.WriteFile(filepath.Join(dir, "wireguard", "server.key"), []byte("KEY"), 0o600)
	os.WriteFile(filepath.Join(dir, "admin.pass"), []byte("hash"), 0o600)
	msg, err := Pack(dir, "fw1", []byte("system: {}\n"), "rahasia-ha-0123456")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(msg), "KEY") {
		t.Fatal("not encrypted")
	}
	p, err := Unpack(msg, "rahasia-ha-0123456", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if p.From != "fw1" || string(p.Files["wireguard/server.key"]) != "KEY" || p.Files["admin.pass"] != nil {
		t.Errorf("payload %+v", p)
	}
	if _, err := Unpack(msg, "rahasia-lain-0123456", time.Now()); err == nil {
		t.Error("wrong secret accepted")
	}
	if _, err := Unpack(msg, "rahasia-ha-0123456", time.Now().Add(10*time.Minute)); err == nil || !strings.Contains(err.Error(), "kedaluwarsa") {
		t.Errorf("replay window: %v", err)
	}
	if err := SaveSecret(dir, "pendek"); err == nil {
		t.Error("short secret accepted")
	}
}

func TestMergeKeepsNodeSettings(t *testing.T) {
	local := &config.Config{System: config.System{Hostname: "fw2"}, Management: config.Management{Allow: []string{"10.0.0.0/8"}},
		Interfaces: []config.Interface{{Name: "lan", Addresses: []string{"10.10.1.3/24"}}, {Name: "sync", Addresses: []string{"10.255.9.2/30"}}},
		HA:         config.HA{Enabled: true, Role: "secondary", Peer: "10.255.9.1"}}
	incoming := &config.Config{System: config.System{Hostname: "fw1", DNS: []string{"1.1.1.1"}}, Management: config.Management{Allow: []string{"0.0.0.0/0"}},
		Interfaces: []config.Interface{{Name: "lan", Addresses: []string{"10.10.1.2/24"}}, {Name: "sync", Addresses: []string{"10.255.9.1/30"}}, {Name: "dmz", Addresses: []string{"10.30.0.2/24"}}},
		Rules:      []config.Rule{{ID: "r1", Chain: "forward", Action: "accept"}},
		HA:         config.HA{Enabled: true, Role: "primary", Peer: "10.255.9.2"}}
	m := Merge(local, incoming)
	if m.System.Hostname != "fw2" || m.System.DNS[0] != "1.1.1.1" || m.HA.Role != "secondary" || m.Management.Allow[0] != "10.0.0.0/8" {
		t.Errorf("node settings not kept: %+v", m)
	}
	if m.Interfaces[0].Addresses[0] != "10.10.1.3/24" || m.Interfaces[2].Addresses[0] != "10.30.0.2/24" || len(m.Rules) != 1 {
		t.Errorf("interfaces/rules: %+v", m.Interfaces)
	}
	if incoming.Interfaces[0].Addresses[0] != "10.10.1.2/24" {
		t.Error("merge changed the incoming config")
	}
}
