package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fwos/internal/config"
	"fwos/internal/radius"
)

func (s *Server) radiusSecretPath() string { return filepath.Join(s.a.StateDir(), "radius-secret") }

func (s *Server) radiusConfig(c *config.Config) radius.Config {
	b, _ := os.ReadFile(s.radiusSecretPath())
	nas := c.RADIUS.NASID
	if nas == "" {
		nas = c.System.Hostname
	}
	return radius.Config{Servers: c.RADIUS.Servers, Secret: strings.TrimRight(string(b), "\n"), NASID: nas, Legacy: c.RADIUS.Legacy}
}

// radiusAuthenticate is replaced in tests.
var radiusAuthenticate = radius.Authenticate

var errBadLogin = errors.New("nama pengguna atau password salah")

// directoryLogin signs in accounts that are not local: LDAP first, then
// RADIUS (also when LDAP does not know the user or cannot be reached).
func (s *Server) directoryLogin(name, pw string) (string, error) {
	c, err := s.running()
	if err != nil {
		return "", errBadLogin
	}
	var ldapErr error = errBadLogin
	if c.Management.LDAP.Enabled {
		role, err := s.ldapLogin(name, pw)
		if err == nil {
			return role, nil
		}
		ldapErr = err
	}
	if !c.RADIUS.Panel {
		return "", ldapErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rep, err := radiusAuthenticate(ctx, s.radiusConfig(c), radius.Request{User: name, Password: pw})
	switch {
	case errors.Is(err, radius.ErrRejected):
		return "", errBadLogin
	case err != nil:
		return "", err
	}
	role := rep.Role(c.RADIUS.DefaultRole)
	if role == "" {
		return "", errors.New("akun RADIUS ini tidak punya role panel (Filter-Id/Class admin, operator atau viewer)")
	}
	return role, nil
}

func (s *Server) radiusSettings(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	if sec := f("secret"); sec != "" {
		if len(sec) < 8 {
			redirect(w, r, "/users", "err", "Shared secret RADIUS minimal 8 karakter.")
			return
		}
		if err := os.WriteFile(s.radiusSecretPath(), []byte(sec), 0o600); err != nil {
			redirect(w, r, "/users", "err", err.Error())
			return
		}
	}
	if f("test") != "" {
		c, err := s.load()
		if err != nil {
			redirect(w, r, "/users", "err", err.Error())
			return
		}
		c.RADIUS.Servers, c.RADIUS.Legacy = fields(f("servers")), checked(r, "legacy")
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		rep, err := radiusAuthenticate(ctx, s.radiusConfig(c), radius.Request{User: strings.TrimSpace(f("test_user")), Password: f("test_password"), CallingStation: clientIP(r)})
		switch {
		case errors.Is(err, radius.ErrRejected):
			redirect(w, r, "/users", "err", "Server RADIUS menjawab dan menolak akun uji (koneksi dan secret benar).")
		case err != nil:
			redirect(w, r, "/users", "err", "Uji RADIUS gagal: "+err.Error())
		default:
			role := rep.Role(c.RADIUS.DefaultRole)
			if role == "" {
				role = "tanpa role (ditolak untuk panel)"
			}
			redirect(w, r, "/users", "msg", "Akun uji diterima oleh "+rep.Server+"; role: "+role+".")
		}
		return
	}
	s.mutate(w, r, "/users", func(c *config.Config) error {
		rd := &c.RADIUS
		rd.Servers, rd.NASID = fields(f("servers")), strings.TrimSpace(f("nas_id"))
		rd.Panel, rd.Legacy, rd.DefaultRole = checked(r, "panel"), checked(r, "legacy"), f("default_role")
		return nil
	})
}
