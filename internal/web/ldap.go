package web

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"fwos/internal/config"
	"fwos/internal/ldapauth"
)

func (s *Server) ldapSecretPath() string { return filepath.Join(s.a.StateDir(), "ldap-bind") }

func (s *Server) ldapBindPassword() string {
	b, _ := os.ReadFile(s.ldapSecretPath())
	return strings.TrimRight(string(b), "\n")
}

// ldapLogin is the directory sign-in used for accounts that are not local.
func (s *Server) ldapLogin(name, pw string) (string, error) {
	c, err := s.running()
	if err != nil || !c.Management.LDAP.Enabled {
		return "", errors.New("nama pengguna atau password salah")
	}
	res, err := ldapAuthenticate(c.Management.LDAP, s.ldapBindPassword(), name, pw)
	if err != nil {
		if errors.Is(err, ldapauth.ErrNoUser) {
			return "", errors.New("nama pengguna atau password salah")
		}
		return "", err
	}
	return res.Role, nil
}

// ldapAuthenticate is replaced in tests.
var ldapAuthenticate = ldapauth.Authenticate

func (s *Server) ldapSettings(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	if pw := f("bind_password"); pw != "" {
		if err := os.WriteFile(s.ldapSecretPath(), []byte(pw), 0o600); err != nil {
			redirect(w, r, "/users", "err", err.Error())
			return
		}
	}
	if f("test") != "" {
		c, err := s.load()
		if err == nil {
			l := c.Management.LDAP
			l.Enabled, l.URL, l.BindDN, l.BaseDN, l.StartTLS, l.SkipVerify = true, strings.TrimSpace(f("url")), strings.TrimSpace(f("bind_dn")),
				strings.TrimSpace(f("base_dn")), checked(r, "starttls"), checked(r, "skip_verify")
			err = ldapTest(l, s.ldapBindPassword())
		}
		if err != nil {
			redirect(w, r, "/users", "err", "Uji LDAP gagal: "+err.Error())
			return
		}
		redirect(w, r, "/users", "msg", "Koneksi dan akun layanan LDAP berhasil.")
		return
	}
	s.mutate(w, r, "/users", func(c *config.Config) error {
		l := &c.Management.LDAP
		l.Enabled, l.URL, l.StartTLS, l.SkipVerify = checked(r, "enabled"), strings.TrimSpace(f("url")), checked(r, "starttls"), checked(r, "skip_verify")
		l.BindDN, l.BaseDN, l.UserFilter = strings.TrimSpace(f("bind_dn")), strings.TrimSpace(f("base_dn")), strings.TrimSpace(f("user_filter"))
		l.AdminGroup, l.OperatorGroup, l.ViewerGroup = strings.TrimSpace(f("admin_group")), strings.TrimSpace(f("operator_group")), strings.TrimSpace(f("viewer_group"))
		c.ApplyDefaults()
		return nil
	})
}

var ldapTest = ldapauth.Test
