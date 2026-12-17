package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validCfg = `system: {hostname: bentara, dns: [1.1.1.1]}
management: {allow: [10.0.0.0/24], ssh: true, web_port: 8443}
interfaces:
  - {name: lan, dev: ens18, zone: lan, addresses: [10.0.0.1/24]}
`

func write(t *testing.T, dir, rel, body string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTrip(t *testing.T) {
	src := t.TempDir()
	write(t, src, "config.yaml", validCfg)
	write(t, src, "running.yaml", strings.Replace(validCfg, "bentara", "lama", 1))
	write(t, src, "admin.pass", "hash")
	write(t, src, "users.json", `[{"name":"admin"}]`)
	write(t, src, "wireguard/server.key", "KEY")
	write(t, src, "notify-secrets.json", `{"smtp_password":"x"}`)
	write(t, src, "blocklist/cache/feed.txt", "big cache") // skipped
	write(t, src, "rollback/files/x", "snapshot")          // skipped

	data, m, err := Create(src, "0.23.0", "bentara")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range m.Files {
		if strings.HasPrefix(f, "blocklist/cache") || strings.HasPrefix(f, "rollback") {
			t.Errorf("cache archived: %s", f)
		}
	}
	enc, err := Encrypt(data, "rahasia-panjang")
	if err != nil {
		t.Fatal(err)
	}
	if !Encrypted(enc) || strings.Contains(string(enc), "KEY") {
		t.Fatal("not encrypted")
	}
	if _, _, err := Contents(enc, "salah"); err == nil || !strings.Contains(err.Error(), "password salah") {
		t.Errorf("wrong password: %v", err)
	}
	if _, _, err := Contents(enc, ""); err == nil {
		t.Error("encrypted backup opened without password")
	}

	dst := t.TempDir()
	write(t, dst, "admin.pass", "keep-me")
	m2, done, err := Restore(dst, enc, "rahasia-panjang", false)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Version != "0.23.0" || m2.Host != "bentara" {
		t.Errorf("manifest %+v", m2)
	}
	b, _ := os.ReadFile(filepath.Join(dst, "config.yaml"))
	if !strings.Contains(string(b), "lama") {
		t.Error("the running config must become the candidate")
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "admin.pass")); string(b) != "keep-me" {
		t.Error("admin password replaced without asking")
	}
	if _, err := os.Stat(filepath.Join(dst, "users.json")); err == nil {
		t.Error("accounts replaced without asking")
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "wireguard/server.key")); string(b) != "KEY" {
		t.Error("keys not restored")
	}
	if _, err := os.Stat(filepath.Join(dst, "running.yaml")); err == nil {
		t.Error("running.yaml must not be overwritten")
	}
	if len(done) == 0 {
		t.Error("nothing reported restored")
	}
	if _, _, err := Restore(dst, data, "", true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "admin.pass")); string(b) != "hash" {
		t.Error("admin password not restored on request")
	}
}

func TestRestoreRejectsBadInput(t *testing.T) {
	dst := t.TempDir()
	if _, _, err := Restore(dst, []byte("bukan arsip"), "", false); err == nil {
		t.Error("garbage accepted")
	}
	src := t.TempDir()
	write(t, src, "config.yaml", "system: {hostname: 'bad name!'}\n")
	data, _, _ := Create(src, "x", "h")
	if _, _, err := Restore(dst, data, "", false); err == nil || !strings.Contains(err.Error(), "tidak valid") {
		t.Errorf("invalid config accepted: %v", err)
	}
	if entries, _ := os.ReadDir(dst); len(entries) != 0 {
		t.Error("files written although the config was invalid")
	}
}
