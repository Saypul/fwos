package wireguard_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
	. "fwos/internal/wireguard"
)

func example(t *testing.T) *config.Config {
	t.Helper()
	c, err := config.Load("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// wgTool finds a real `wg` binary: on PATH or via FWOS_WG.
func wgTool(t *testing.T) string {
	if p := os.Getenv("FWOS_WG"); p != "" {
		return p
	}
	p, err := exec.LookPath("wg")
	if err != nil {
		t.Skip("wg not available (set FWOS_WG)")
	}
	return p
}

func TestKeysMatchWgTool(t *testing.T) {
	wg := wgTool(t)
	for i := 0; i < 5; i++ {
		priv, pub, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(wg, "pubkey")
		cmd.Stdin = strings.NewReader(priv)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(out)) != pub {
			t.Fatalf("public key mismatch for %s: wg=%s go=%s", priv, out, pub)
		}
	}
	// And the other way round: a key made by wg genkey.
	out, _ := exec.Command(wg, "genkey").Output()
	priv := strings.TrimSpace(string(out))
	cmd := exec.Command(wg, "pubkey")
	cmd.Stdin = strings.NewReader(priv)
	want, _ := cmd.Output()
	if got, _ := PublicKey(priv); got != strings.TrimSpace(string(want)) {
		t.Errorf("PublicKey(wg genkey) = %s, want %s", got, want)
	}
}

func TestStore(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	k1, err := s.ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := s.ServerKey()
	if k1 != k2 {
		t.Error("server key must be stable once created")
	}
	if fi, _ := os.Stat(filepath.Join(s.Dir, "private.key")); fi.Mode().Perm() != 0o600 {
		t.Errorf("private key mode %v", fi.Mode().Perm())
	}
	psk, _ := s.NewPSK("hp-budi")
	c := example(t)
	c.WireGuard.Peers = []config.WGPeer{{Name: "hp-budi"}, {Name: "laptop"}}
	sec, err := s.Load(c)
	if err != nil || sec.PSK["hp-budi"] != psk || sec.PSK["laptop"] != "" || sec.PrivateKey != k1 {
		t.Errorf("load: %+v %v", sec, err)
	}
}

func peer(t *testing.T, name, addr string, nets ...string) config.WGPeer {
	_, pub, _ := GenerateKey()
	return config.WGPeer{Name: name, PublicKey: pub, Address: addr, Networks: nets, Keepalive: 25}
}

func TestConfigs(t *testing.T) {
	c := example(t)
	c.WireGuard.Peers = []config.WGPeer{peer(t, "hp", "10.99.0.2/32"), peer(t, "cabang", "10.99.0.3/32", "192.168.50.0/24")}
	off := peer(t, "off", "10.99.0.4/32")
	off.Disabled = true
	c.WireGuard.Peers = append(c.WireGuard.Peers, off)
	sec := &Secrets{PrivateKey: "SERVERKEY", PSK: map[string]string{"hp": "PSK1"}}

	conf := ServerConf(c, sec)
	for _, want := range []string{"Address = 10.99.0.1/24\nListenPort = 51820\nPrivateKey = SERVERKEY",
		"# hp\nPublicKey = ", "PresharedKey = PSK1\nAllowedIPs = 10.99.0.2/32\nPersistentKeepalive = 25",
		"AllowedIPs = 10.99.0.3/32, 192.168.50.0/24"} {
		if !strings.Contains(conf, want) {
			t.Errorf("server conf missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "# off") || strings.Count(conf, "PresharedKey") != 1 {
		t.Errorf("disabled peer rendered or stray PSK:\n%s", conf)
	}
	iface, nets := ConfNetworks(conf)
	if strings.Join(nets, ",") != "192.168.50.0/24" || !strings.Contains(iface, "ListenPort = 51820") {
		t.Errorf("ConfNetworks = %q %v", iface, nets)
	}

	client := ClientConf(c, "SRVPUB", c.WireGuard.Peers[0], "CLIENTPRIV", "PSK1", false)
	for _, want := range []string{"PrivateKey = CLIENTPRIV\nAddress = 10.99.0.2/32\nDNS = 10.255.0.1",
		"PublicKey = SRVPUB\nPresharedKey = PSK1\nEndpoint = vpn.example.com:51820",
		"AllowedIPs = 10.99.0.0/24, 10.10.0.0/16, 192.168.0.0/16"} {
		if !strings.Contains(client, want) {
			t.Errorf("client conf missing %q:\n%s", want, client)
		}
	}
	if full := ClientConf(c, "S", c.WireGuard.Peers[0], "P", "", true); !strings.Contains(full, "AllowedIPs = 0.0.0.0/0, ::/0") || strings.Contains(full, "PresharedKey") {
		t.Errorf("full tunnel conf wrong:\n%s", full)
	}

	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	next, err := c.WireGuard.NextPeerAddress(false)
	if err != nil || next.String() != "10.99.0.5/32" {
		t.Errorf("next address = %v %v", next, err)
	}
}

func TestValidation(t *testing.T) {
	c := example(t)
	c.WireGuard.Zone = "core"
	c.WireGuard.ListenZones = []string{"nope"}
	c.WireGuard.Endpoint = "no-port"
	c.WireGuard.Peers = []config.WGPeer{
		{Name: "a", PublicKey: "short", Address: "10.99.0.2/32"},
		{Name: "b", PublicKey: peer(t, "x", "").PublicKey, Address: "172.16.0.2/32"},
		{Name: "c", PublicKey: peer(t, "x", "").PublicKey, Address: "10.99.0.1/32"},
		{Name: "d", PublicKey: peer(t, "x", "").PublicKey, Address: "10.99.0.9/32", Networks: []string{"0.0.0.0/0"}},
	}
	err := c.Validate()
	for _, want := range []string{"already used by interface", `unknown zone "nope"`, "endpoint must be host:port",
		"public_key must be", "outside the tunnel subnet", "already in use", "default routes are not allowed"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
}

func TestParseDump(t *testing.T) {
	now := time.Now().Unix()
	dump := "PRIVKEY\tPUBKEY\t51820\toff\n" +
		"PEER1\tPSK\t203.0.113.5:41820\t10.99.0.2/32\t" + itoa(now-30) + "\t1234\t5678\t25\n" +
		"PEER2\t(none)\t(none)\t10.99.0.3/32\t0\t0\t0\toff\n"
	st := ParseDump(dump)
	if !st["PEER1"].Online() || st["PEER1"].Endpoint != "203.0.113.5:41820" || st["PEER1"].Rx != 1234 || st["PEER1"].Tx != 5678 {
		t.Errorf("peer1: %+v", st["PEER1"])
	}
	if st["PEER2"].Online() || st["PEER2"].Endpoint != "" {
		t.Errorf("peer2: %+v", st["PEER2"])
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// TestTunnelLab brings up the rendered server config and a generated client
// config in two network namespaces and pings through the tunnel, with the
// rendered nftables ruleset loaded on the server side.
func TestTunnelLab(t *testing.T) {
	wg := wgTool(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	ns := func(name string, args ...string) ([]byte, error) {
		return exec.Command("ip", append([]string{"netns", "exec", name}, args...)...).CombinedOutput()
	}
	must := func(out []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	for _, n := range []string{"wglabsrv", "wglabcli"} {
		exec.Command("ip", "netns", "del", n).Run()
		must(exec.Command("ip", "netns", "add", n).CombinedOutput())
		defer exec.Command("ip", "netns", "del", n).Run()
	}
	// Underlay: the client reaches the server's "core" interface (ens18).
	must(exec.Command("ip", "link", "add", "wglA", "netns", "wglabsrv", "type", "veth", "peer", "name", "wglB", "netns", "wglabcli").CombinedOutput())
	must(ns("wglabsrv", "ip", "link", "set", "wglA", "name", "ens18"))
	must(ns("wglabsrv", "ip", "addr", "add", "10.255.0.2/30", "dev", "ens18"))
	must(ns("wglabsrv", "ip", "link", "set", "ens18", "up"))
	must(ns("wglabsrv", "ip", "link", "set", "lo", "up"))
	must(ns("wglabcli", "ip", "addr", "add", "10.255.0.1/30", "dev", "wglB"))
	must(ns("wglabcli", "ip", "link", "set", "wglB", "up"))

	c := example(t)
	c.Interfaces = c.Interfaces[:1] // only "core" exists in the lab
	c.Routes, c.Rules = nil, nil
	c.Blocklist = config.Blocklist{UpdateHours: 6, Auto: config.AutoBan{Threshold: 20, BanMinutes: 60}}
	c.WireGuard.Endpoint = "10.255.0.2:51820"
	clientPriv, clientPub, _ := GenerateKey()
	c.WireGuard.Peers = []config.WGPeer{{Name: "hp", PublicKey: clientPub, Address: "10.99.0.2/32"}}
	store := Store{Dir: t.TempDir()}
	psk, _ := store.NewPSK("hp")
	sec, err := store.Load(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}

	// Server: firewall + wg0 from the rendered wg-quick config.
	ruleset, err := render.Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", "wglabsrv", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(strings.Replace(ruleset, render.BlocklistDir, t.TempDir(), 1))
	must(cmd.CombinedOutput())
	up := func(nsName, conf string) {
		t.Helper()
		var addr []string
		var stripped strings.Builder
		for _, l := range strings.Split(conf, "\n") {
			k, v, _ := strings.Cut(l, "=")
			switch strings.TrimSpace(k) {
			case "Address":
				for _, a := range strings.Split(v, ",") {
					addr = append(addr, strings.TrimSpace(a))
				}
				continue
			case "DNS", "MTU":
				continue
			}
			stripped.WriteString(l + "\n")
		}
		f := filepath.Join(t.TempDir(), "wg.conf")
		os.WriteFile(f, []byte(stripped.String()), 0o600)
		must(ns(nsName, "ip", "link", "add", "wg0", "type", "wireguard"))
		must(ns(nsName, wg, "setconf", "wg0", f))
		for _, a := range addr {
			must(ns(nsName, "ip", "addr", "add", a, "dev", "wg0"))
		}
		must(ns(nsName, "ip", "link", "set", "wg0", "up"))
	}
	up("wglabsrv", ServerConf(c, sec))
	serverPub, _ := PublicKey(sec.PrivateKey)
	client := ClientConf(c, serverPub, c.WireGuard.Peers[0], clientPriv, psk, false)
	up("wglabcli", client)
	must(ns("wglabcli", "ip", "route", "add", "10.99.0.0/24", "dev", "wg0"))

	if out, err := ns("wglabcli", "ping", "-c", "2", "-W", "2", "10.99.0.1"); err != nil {
		t.Fatalf("ping through tunnel failed: %s", out)
	}
	out, _ := ns("wglabsrv", wg, "show", "wg0", "dump")
	if st := ParseDump(string(out))[clientPub]; !st.Online() || st.Rx == 0 {
		t.Errorf("server does not see the client handshake: %+v\n%s", st, out)
	}
	// allow_management opens the web UI port on wg0, and the ruleset's
	// fwos:wg rule counted the encrypted UDP packets on ens18.
	rs, _ := ns("wglabsrv", "nft", "list", "chain", "inet", "fwos", "input")
	if !strings.Contains(string(rs), `iifname "wg0" tcp dport { 22, 8443 }`) || strings.Contains(string(rs), `udp dport 51820 counter packets 0 `) {
		t.Errorf("wg input rules missing or never hit:\n%s", rs)
	}
}
