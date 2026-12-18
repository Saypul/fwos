package captive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSessionsAndVouchers(t *testing.T) {
	dir := t.TempDir()
	var txs []string
	m := New(filepath.Join(dir, "s"), filepath.Join(dir, "bl"))
	m.Nft = func(s string) error { txs = append(txs, s); return nil }
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return now }
	if _, err := m.Login("10.20.0.5", "aa:bb", "click", time.Hour); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(txs[0], "add element inet fwos captive_ok_v4 { 10.20.0.5 timeout 3600s }") {
		t.Errorf("tx: %s", txs[0])
	}
	b, _ := os.ReadFile(filepath.Join(dir, "bl", "captive.nft"))
	if !strings.Contains(string(b), "10.20.0.5 timeout 3601s") {
		t.Errorf("include: %s", b)
	}
	now = now.Add(2 * time.Hour)
	m.Refresh()
	if len(m.Sessions()) != 0 {
		t.Error("expired session kept")
	}
	vs, _ := m.NewVouchers(3, 60, "rapat")
	if len(vs) != 3 || len(vs[0].Code) != 9 {
		t.Fatalf("vouchers %+v", vs)
	}
	code := strings.ToLower(strings.ReplaceAll(vs[1].Code, "-", ""))
	if d, err := m.UseVoucher(code, "10.20.0.6"); err != nil || d != time.Hour {
		t.Errorf("use: %v %v", d, err)
	}
	if _, err := m.UseVoucher(vs[1].Code, "10.20.0.7"); err == nil {
		t.Error("voucher used twice")
	}
	if _, err := m.UseVoucher("ZZZZ-ZZZZ", "x"); err == nil {
		t.Error("unknown voucher accepted")
	}
	m.SetPassword("tamu2026")
	if !m.CheckPassword("tamu2026") || m.CheckPassword("salah") {
		t.Error("password check")
	}
}
