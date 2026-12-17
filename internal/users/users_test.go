package users

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTOTPVectors(t *testing.T) {
	// RFC 6238 appendix B, SHA1 secret "12345678901234567890" (8-digit
	// codes; the 6-digit code is the last six digits).
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for _, tc := range []struct {
		t    int64
		want string
	}{{59, "287082"}, {1111111109, "081804"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		if got := Code(secret, tc.t/30); got != tc.want {
			t.Errorf("t=%d: %s, want %s", tc.t, got, tc.want)
		}
	}
	now := time.Unix(1234567890, 0)
	if st, ok := CheckTOTP(secret, "005924", now, 0); !ok || st != 1234567890/30 {
		t.Error("current code rejected")
	}
	if _, ok := CheckTOTP(secret, "005924", now, 1234567890/30); ok {
		t.Error("replayed code accepted")
	}
	if _, ok := CheckTOTP(secret, Code(secret, Step(now)+1), now, 0); !ok {
		t.Error("one step of drift rejected")
	}
	if _, ok := CheckTOTP(secret, Code(secret, Step(now)+3), now, 0); ok {
		t.Error("far future code accepted")
	}
	if !strings.HasPrefix(URI(secret, "budi", "Bentara OS"), "otpauth://totp/Bentara%20OS:budi?secret=") {
		t.Error(URI(secret, "budi", "Bentara OS"))
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	h, _ := Hash("password-lama-123")
	os.WriteFile(filepath.Join(dir, "admin.pass"), []byte(h+"\n"), 0o600)
	s := New(dir)
	// Migration from admin.pass.
	if u, ok := s.Verify("admin", "password-lama-123"); !ok || u.Role != Admin {
		t.Fatalf("legacy admin: %+v %v", u, ok)
	}
	if err := s.Add("budi", Operator, "pendek"); err == nil {
		t.Error("short password accepted")
	}
	if err := s.Add("Budi!", Operator, "password-budi-1"); err == nil {
		t.Error("bad name accepted")
	}
	if err := s.Add("budi", Operator, "password-budi-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Add("budi", Viewer, "password-budi-1"); err == nil {
		t.Error("duplicate accepted")
	}
	if _, ok := s.Verify("budi", "salah-password"); ok {
		t.Error("wrong password accepted")
	}
	if _, ok := s.Verify("tidakada", "password-budi-1"); ok {
		t.Error("unknown user accepted")
	}
	// The last admin can be neither demoted nor deleted.
	if err := s.Update("admin", func(u *User) error { u.Role = Viewer; return nil }); err == nil {
		t.Error("last admin demoted")
	}
	if err := s.Delete("admin"); err == nil {
		t.Error("last admin deleted")
	}
	s.Update("budi", func(u *User) error { u.Role = Admin; return nil })
	if err := s.Delete("admin"); err != nil {
		t.Errorf("second admin: %v", err)
	}
	// Recovery codes are single use.
	codes, hashes := NewRecovery(8)
	s.Update("budi", func(u *User) error { u.Recovery = hashes; return nil })
	u, _ := s.Get("budi")
	if !UseRecovery(&u, strings.ToUpper(codes[3])) || UseRecovery(&u, codes[3]) || len(u.Recovery) != 7 {
		t.Error("recovery code handling")
	}
	// fwctl passwd on a fresh system creates admin.
	s2 := New(t.TempDir())
	if err := s2.SetPassword("admin", "password-baru-123"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Verify("admin", "password-baru-123"); !ok {
		t.Error("fresh admin password")
	}
	if b, _ := os.ReadFile(filepath.Join(s2.Dir, "admin.pass")); !strings.HasPrefix(string(b), "pbkdf2-sha256$") {
		t.Error("admin.pass not kept in step")
	}
}

func TestTokens(t *testing.T) {
	s := New(t.TempDir())
	secret, err := s.CreateToken("ansible", Operator, []string{"10.0.0.0/8"}, 0)
	if err != nil || !strings.HasPrefix(secret, TokenPrefix) || len(secret) != 68 {
		t.Fatalf("%q %v", secret, err)
	}
	if b, _ := os.ReadFile(filepath.Join(s.Dir, "api-tokens.json")); strings.Contains(string(b), secret) {
		t.Fatal("token stored in clear")
	}
	if tk, err := s.CheckToken(secret, "10.1.2.3"); err != nil || tk.Role != Operator || tk.LastIP != "10.1.2.3" {
		t.Errorf("valid token: %+v %v", tk, err)
	}
	if _, err := s.CheckToken(secret, "192.0.2.1"); err == nil {
		t.Error("token used from outside its networks")
	}
	if _, err := s.CheckToken(secret+"0", "10.1.2.3"); err == nil {
		t.Error("altered token accepted")
	}
	if _, err := s.CreateToken("ansible", Viewer, nil, 0); err == nil {
		t.Error("duplicate token name")
	}
	old, _ := s.CreateToken("lama", Viewer, nil, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if _, err := s.CheckToken(old, "10.1.2.3"); err == nil || !strings.Contains(err.Error(), "kedaluwarsa") {
		t.Errorf("expired token: %v", err)
	}
	s.DeleteToken("ansible")
	if _, err := s.CheckToken(secret, "10.1.2.3"); err == nil {
		t.Error("deleted token still valid")
	}
}
