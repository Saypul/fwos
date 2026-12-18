package web

import (
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"fwos/internal/config"
	"fwos/internal/users"
)

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	sess := sessionOf(r)
	u, local := s.auth.users.Get(sess.user)
	if !local {
		u.Name, u.Role = sess.user, sess.role
	}
	data := map[string]any{"Account": u, "Recovery": len(u.Recovery), "MustSetup": sess.setup2FA, "Directory": !local}
	if sess.pendingTOTP != "" {
		uri := users.URI(sess.pendingTOTP, u.Name, Brand+" "+c.System.Hostname)
		qr, _ := qrSVG(uri)
		data["Pending"], data["QR"], data["URI"] = sess.pendingTOTP, qr, uri
	}
	if codes := r.URL.Query()["code"]; len(codes) > 0 {
		data["NewCodes"] = codes
	}
	s.render(w, r, "account", c, data)
}

func (s *Server) accountPassword(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	f := r.PostFormValue
	u, ok := s.auth.users.Verify(sess.user, f("current"))
	switch {
	case !ok:
		redirect(w, r, "/account", "err", "Password sekarang salah.")
		return
	case f("new") != f("again"):
		redirect(w, r, "/account", "err", "Password baru tidak sama.")
		return
	}
	if err := s.auth.users.SetPassword(u.Name, f("new")); err != nil {
		redirect(w, r, "/account", "err", err.Error())
		return
	}
	s.auth.dropSessions(u.Name, sess)
	s.emit("login", "info", "", "Password diganti: "+u.Name, "Oleh "+who(r)+".")
	redirect(w, r, "/account", "msg", "Password diganti. Sesi lain akun ini sudah dikeluarkan.")
}

// account2FA enrols (start, confirm) or removes (disable) the second
// factor of the signed-in account, and renews recovery codes.
func (s *Server) account2FA(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	f := r.PostFormValue
	switch r.PathValue("op") {
	case "start":
		sess.pendingTOTP = users.NewSecret()
		http.Redirect(w, r, "/account#2fa", http.StatusSeeOther)
	case "confirm":
		if sess.pendingTOTP == "" {
			redirect(w, r, "/account", "err", "Mulai pengaturan 2FA dulu.")
			return
		}
		codes, hashes := users.NewRecovery(8)
		err := s.auth.users.Update(sess.user, func(u *users.User) error {
			st, ok := users.CheckTOTP(sess.pendingTOTP, f("code"), timeNow(), 0)
			if !ok {
				return fmt.Errorf("kode dari aplikasi tidak cocok; pastikan jam HP benar lalu coba lagi")
			}
			u.TOTP, u.TOTPLast, u.Recovery = sess.pendingTOTP, st, hashes
			return nil
		})
		if err != nil {
			redirect(w, r, "/account", "err", err.Error())
			return
		}
		sess.pendingTOTP, sess.setup2FA = "", false
		s.emit("login", "info", "", "2FA diaktifkan: "+sess.user, "Oleh "+who(r)+".")
		showCodes(w, r, codes, "2FA aktif. Simpan kode pemulihan di bawah di tempat aman: masing-masing hanya bisa dipakai sekali.")
	case "recovery":
		if _, ok := s.auth.users.Verify(sess.user, f("password")); !ok {
			redirect(w, r, "/account", "err", "Password salah.")
			return
		}
		codes, hashes := users.NewRecovery(8)
		if err := s.auth.users.Update(sess.user, func(u *users.User) error {
			if !u.Has2FA() {
				return fmt.Errorf("2FA belum aktif")
			}
			u.Recovery = hashes
			return nil
		}); err != nil {
			redirect(w, r, "/account", "err", err.Error())
			return
		}
		showCodes(w, r, codes, "Kode pemulihan baru dibuat; kode lama tidak berlaku lagi.")
	case "disable":
		if s.require2FA() {
			redirect(w, r, "/account", "err", "2FA diwajibkan untuk semua akun dan tidak bisa dimatikan.")
			return
		}
		if _, ok := s.auth.users.Verify(sess.user, f("password")); !ok {
			redirect(w, r, "/account", "err", "Password salah.")
			return
		}
		s.auth.users.Update(sess.user, func(u *users.User) error { u.TOTP, u.Recovery, u.TOTPLast = "", nil, 0; return nil })
		s.emit("login", "warning", "", "2FA dimatikan: "+sess.user, "Oleh "+who(r)+".")
		redirect(w, r, "/account", "msg", "2FA dimatikan.")
	default:
		http.NotFound(w, r)
	}
}

func showCodes(w http.ResponseWriter, r *http.Request, codes []string, msg string) {
	q := "msg=" + template.URLQueryEscaper(msg)
	for _, c := range codes {
		q += "&code=" + c
	}
	http.Redirect(w, r, "/account?"+q+"#2fa", http.StatusSeeOther)
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.load()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.renderUsers(w, r, c, "")
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, c *config.Config, newToken string) {
	s.render(w, r, "users", c, map[string]any{"Users": s.auth.users.List(), "Roles": users.Roles, "Me": sessionOf(r).user,
		"Tokens": users.Tokens(s.auth.users), "NewToken": newToken, "Now": timeNow()})
}

// tokenAdd creates an API token and shows its secret once, in the
// response itself (never in a URL).
func (s *Server) tokenAdd(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	days, err := formInt(r, "days", 0)
	if err != nil {
		redirect(w, r, "/users", "err", err.Error())
		return
	}
	name := strings.ToLower(strings.TrimSpace(f("name")))
	secret, err := s.auth.users.CreateToken(name, f("role"), fields(f("allow")), time.Duration(days)*24*time.Hour)
	if err != nil {
		redirect(w, r, "/users", "err", err.Error())
		return
	}
	s.emit("login", "warning", "", "Token API dibuat: "+name+" ("+f("role")+")", "Oleh "+who(r)+".")
	c, _ := s.load()
	s.renderUsers(w, r, c, secret)
}

func (s *Server) tokenDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.auth.users.DeleteToken(name); err != nil {
		redirect(w, r, "/users", "err", err.Error())
		return
	}
	s.emit("login", "warning", "", "Token API dicabut: "+name, "Oleh "+who(r)+".")
	redirect(w, r, "/users", "msg", "Token "+name+" dicabut.")
}

func (s *Server) userAdd(w http.ResponseWriter, r *http.Request) {
	f := r.PostFormValue
	name := strings.ToLower(strings.TrimSpace(f("name")))
	if err := s.auth.users.Add(name, f("role"), f("password")); err != nil {
		redirect(w, r, "/users", "err", err.Error())
		return
	}
	s.emit("login", "info", "", "Akun dibuat: "+name+" ("+f("role")+")", "Oleh "+who(r)+".")
	redirect(w, r, "/users", "msg", "Akun "+name+" dibuat. Minta pengguna mengganti passwordnya di Akun saya.")
}

func (s *Server) userOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	me := sessionOf(r)
	var err error
	msg := ""
	switch op {
	case "role":
		role := r.PostFormValue("role")
		if !slices.Contains(users.Roles, role) {
			err = fmt.Errorf("role tidak dikenal")
			break
		}
		err = s.auth.users.Update(name, func(u *users.User) error { u.Role = role; return nil })
		if err == nil && name == me.user {
			me.role = role
		}
		msg = "Role " + name + " menjadi " + role + "."
	case "password":
		err = s.auth.users.SetPassword(name, r.PostFormValue("password"))
		msg = "Password " + name + " direset."
	case "reset-2fa":
		err = s.auth.users.Update(name, func(u *users.User) error { u.TOTP, u.Recovery, u.TOTPLast = "", nil, 0; return nil })
		msg = "2FA " + name + " direset; pengguna mendaftarkannya lagi setelah login."
	case "delete":
		if name == me.user {
			err = fmt.Errorf("tidak bisa menghapus akun sendiri")
			break
		}
		err = s.auth.users.Delete(name)
		msg = "Akun " + name + " dihapus."
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		redirect(w, r, "/users", "err", err.Error())
		return
	}
	// Changed accounts sign in again (a demoted admin keeps no admin session).
	if name != me.user || op != "role" {
		s.auth.dropSessions(name, me)
	}
	s.emit("login", "warning", "", msg, "Oleh "+who(r)+".")
	redirect(w, r, "/users", "msg", msg)
}
