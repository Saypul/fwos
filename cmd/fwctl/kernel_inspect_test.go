package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
)

// testPKI writes a CA and a server certificate for names into dir.
func testPKI(t *testing.T, dir string, names ...string) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Upstream CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDer, _ := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDer)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	st := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, st, ca, &key.PublicKey, caKey)
	kder, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(filepath.Join(dir, "upstream-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer}), 0o644)
	os.WriteFile(filepath.Join(dir, "server.pem"), append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})...), 0o600)
}

// TestKernelTLSInspection: lan 10.10.1.5 -- [fw + proxy] -- net 45.0.0.1 (HTTPS for situs.test and bank.test).
func TestKernelTLSInspection(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3")
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	ns := func(n string, args ...string) string {
		t.Helper()
		return run(append([]string{"ip", "netns", "exec", n}, args...)...)
	}
	for _, n := range []string{"fwi-lan", "fwi-fw", "fwi-net"} {
		exec.Command("ip", "netns", "del", n).Run()
		if exec.Command("ip", "netns", "add", n).Run() != nil {
			t.Skip("needs ip netns")
		}
		defer exec.Command("ip", "netns", "del", n).Run()
		ns(n, "ip", "link", "set", "lo", "up")
	}
	for _, l := range [][3]string{{"fwid", "ens19", "fwi-lan"}, {"fwiu", "ens18", "fwi-net"}} {
		run("ip", "link", "add", l[0], "type", "veth", "peer", "name", l[0]+"p")
		run("ip", "link", "set", l[0], "netns", "fwi-fw")
		run("ip", "link", "set", l[0]+"p", "netns", l[2])
		ns("fwi-fw", "ip", "link", "set", l[0], "name", l[1])
		ns(l[2], "ip", "link", "set", l[0]+"p", "name", "eth0")
		ns("fwi-fw", "ip", "link", "set", l[1], "up")
		ns(l[2], "ip", "link", "set", "eth0", "up")
	}
	for _, c := range [][]string{
		{"fwi-fw", "ip", "addr", "add", "10.10.1.1/24", "dev", "ens19"}, {"fwi-fw", "ip", "addr", "add", "45.0.0.2/24", "dev", "ens18"},
		{"fwi-fw", "ip", "route", "add", "default", "via", "45.0.0.1"}, {"fwi-fw", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
		{"fwi-lan", "ip", "addr", "add", "10.10.1.5/24", "dev", "eth0"}, {"fwi-lan", "ip", "route", "add", "default", "via", "10.10.1.1"},
		{"fwi-net", "ip", "addr", "add", "45.0.0.1/24", "dev", "eth0"}, {"fwi-net", "ip", "route", "add", "10.10.1.0/24", "via", "45.0.0.2"},
	} {
		ns(c[0], c[1:]...)
	}
	dir := t.TempDir()
	testPKI(t, dir, "situs.test", "bank.test")
	c := &config.Config{
		System:     config.System{Hostname: "k"},
		Management: config.Management{Allow: []string{"10.10.1.0/24"}},
		Interfaces: []config.Interface{{Name: "wan", Dev: "ens18", Zone: "wan", Addresses: []string{"45.0.0.2/24"}},
			{Name: "lan", Dev: "ens19", Zone: "lan", Addresses: []string{"10.10.1.1/24"}}},
		Routes:  []config.Route{{To: "0.0.0.0/0", Via: "45.0.0.1"}},
		Rules:   []config.Rule{{ID: "out", Chain: "forward", From: "lan", To: "wan", Action: "accept"}},
		Inspect: config.Inspect{Zones: []string{"lan"}, Bypass: []string{"bank.test"}, BlockURLs: []string{"situs.test/rahasia"}, BlockQUIC: true},
	}
	c.ApplyDefaults()
	cfgPath := filepath.Join(dir, "c.yaml")
	c.Save(cfgPath)
	nft, err := render.Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	nft = strings.Replace(nft, render.BlocklistDir+"/*.nft", filepath.Join(dir, "bl")+"/*.nft", 1)
	os.WriteFile(filepath.Join(dir, "r.nft"), []byte(nft), 0o600)
	ns("fwi-fw", "nft", "-f", filepath.Join(dir, "r.nft"))

	start := func(cmd *exec.Cmd) {
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	start(exec.Command("ip", "netns", "exec", "fwi-net", "python3", "-I", "-c", fmt.Sprintf(`
import http.server, ssl
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(("REAL " + self.headers["Host"] + self.path).encode())
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("45.0.0.1", 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(%q)
s.socket = ctx.wrap_socket(s.socket, server_side=True); s.serve_forever()`, filepath.Join(dir, "server.pem"))))
	bin := filepath.Join(dir, "fwctl")
	run("go", "build", "-o", bin, ".")
	proxy := exec.Command("ip", "netns", "exec", "fwi-fw", bin, "inspect-proxy", "-c", cfgPath)
	proxy.Env = append(os.Environ(), "SSL_CERT_FILE="+filepath.Join(dir, "upstream-ca.pem"), "FWOS_INSPECT_CA_DIR="+filepath.Join(dir, "ica"))
	start(proxy)
	time.Sleep(time.Second)

	get := func(host, path, trust string) string {
		out, _ := exec.Command("ip", "netns", "exec", "fwi-lan", "python3", "-I", "-c", fmt.Sprintf(`
import socket, ssl
ctx = ssl.create_default_context(cafile=%q)
try:
    s = ctx.wrap_socket(socket.create_connection(("45.0.0.1", 443), timeout=5), server_hostname=%q)
    issuer = dict(x[0] for x in s.getpeercert()["issuer"])["commonName"]
    s.sendall(b"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        b = s.recv(4096)
        if not b: break
        data += b
    status = data.split(b"\r\n")[0].decode()
    print(issuer, "|", status, "|", data.split(b"\r\n\r\n", 1)[-1].decode()[:60])
except Exception as e: print("ERR", type(e).__name__, e)`, trust, host, path, host)).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	ica := filepath.Join(dir, "ica", "ca.crt")
	if got := get("situs.test", "/", ica); !strings.HasPrefix(got, "k TLS Inspection CA | HTTP/1.1 200") || !strings.Contains(got, "REAL situs.test/") {
		t.Errorf("inspected request: %q", got)
	}
	if got := get("situs.test", "/rahasia/x", ica); !strings.Contains(got, "403") || !strings.Contains(got, "BLOCKED") {
		t.Errorf("blocked URL: %q", got)
	}
	if got := get("bank.test", "/", filepath.Join(dir, "upstream-ca.pem")); !strings.HasPrefix(got, "Test Upstream CA | HTTP/1.0 200") {
		t.Errorf("bypass must keep the real certificate: %q", got)
	}
	if got := get("lain.test", "/", ica); !strings.Contains(got, "502") {
		t.Errorf("forged SNI must fail the upstream check: %q", got)
	}
	// QUIC is refused so browsers use TCP (and get inspected).
	out, _ := exec.Command("ip", "netns", "exec", "fwi-lan", "python3", "-I", "-c", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.connect(("45.0.0.1", 443)); s.send(b"q")
try: s.recv(10); print("open")
except ConnectionRefusedError: print("refused")
except OSError: print("timeout")`).CombinedOutput()
	if strings.TrimSpace(string(out)) != "refused" {
		t.Errorf("QUIC: %s", out)
	}
}
