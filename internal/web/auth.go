package web

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"fwos/internal/users"
)

const (
	sessionTTL    = 8 * time.Hour
	cookieName    = "fwos_session"
	mfaCookie     = "fwos_mfa"
	mfaTTL        = 5 * time.Minute
	maxFailures   = 5
	lockoutWindow = 5 * time.Minute
)

// HashPassword returns "pbkdf2-sha256$<iter>$<salt>$<hash>".
func HashPassword(pw string) (string, error) { return users.Hash(pw) }

type session struct {
	csrf    string
	expires time.Time
	user    string
	role    string
	// setup2FA forces the account page until a second factor is set up
	// (management.require_2fa).
	setup2FA bool
	// pendingTOTP is a secret shown for enrolment, not yet confirmed.
	pendingTOTP string
}

// pending is a login waiting for its second factor.
type pending struct {
	user    string
	expires time.Time
	ip      string
	tries   int
}

type auth struct {
	users *users.Store
	// directory signs in accounts that are not local (LDAP); nil = off.
	directory func(name, pw string) (role string, err error)

	mu       sync.Mutex
	sessions map[string]*session
	pending  map[string]*pending
	failures map[string][]time.Time // per client IP and per "user:" name
}

func newAuth(u *users.Store) *auth {
	return &auth{users: u, sessions: map[string]*session{}, pending: map[string]*pending{}, failures: map[string][]time.Time{}}
}

func token() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

var (
	errLocked = errors.New("terlalu banyak percobaan gagal, coba lagi beberapa menit lagi")
	errNoUser = errors.New("belum ada akun admin, jalankan 'fwctl passwd' di konsol")
)

// recent prunes and counts failures under key; a.mu must be held.
func (a *auth) recent(key string) int {
	keep := a.failures[key][:0]
	for _, t := range a.failures[key] {
		if time.Since(t) < lockoutWindow {
			keep = append(keep, t)
		}
	}
	a.failures[key] = keep
	return len(keep)
}

func (a *auth) fail(keys ...string) {
	a.mu.Lock()
	for _, k := range keys {
		a.failures[k] = append(a.failures[k], time.Now())
	}
	a.mu.Unlock()
	time.Sleep(time.Second)
}

func (a *auth) locked(keys ...string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, k := range keys {
		if a.recent(k) >= maxFailures {
			return true
		}
	}
	return false
}

// login checks name and password. It returns a session token, or with a
// second factor enrolled a pending token for verify2FA.
func (a *auth) login(r *http.Request, name, pw string, require2FA bool) (tok string, needs2FA bool, err error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = "admin"
	}
	ip := clientIP(r)
	if a.locked(ip, "user:"+name) {
		return "", false, errLocked
	}
	if _, local := a.users.Get(name); !local && a.directory != nil {
		role, err := a.directory(name, pw)
		if err != nil {
			a.fail(ip, "user:"+name)
			return "", false, fmt.Errorf("login direktori: %w", err)
		}
		return a.start(users.User{Name: name, Role: role}, ip, false), false, nil
	}
	if len(a.users.List()) == 0 {
		return "", false, errNoUser
	}
	u, ok := a.users.Verify(name, pw)
	if !ok {
		a.fail(ip, "user:"+name)
		return "", false, errors.New("nama pengguna atau password salah")
	}
	if u.Has2FA() {
		t := token()
		a.mu.Lock()
		a.pending[t] = &pending{user: u.Name, expires: time.Now().Add(mfaTTL), ip: ip}
		a.mu.Unlock()
		return t, true, nil
	}
	return a.start(u, ip, require2FA), false, nil
}

// verify2FA completes a pending login with a TOTP or recovery code.
func (a *auth) verify2FA(r *http.Request, pendingTok, code string, require2FA bool) (string, bool, error) {
	ip := clientIP(r)
	a.mu.Lock()
	p := a.pending[pendingTok]
	if p != nil && (time.Now().After(p.expires) || p.ip != ip) {
		delete(a.pending, pendingTok)
		p = nil
	}
	a.mu.Unlock()
	if p == nil {
		return "", false, errors.New("sesi login kedaluwarsa, masuk lagi")
	}
	if a.locked(ip, "user:"+p.user) {
		return "", false, errLocked
	}
	usedRecovery := false
	err := a.users.Update(p.user, func(u *users.User) error {
		if st, ok := users.CheckTOTP(u.TOTP, code, time.Now(), u.TOTPLast); ok {
			u.TOTPLast = st
			return nil
		}
		if users.UseRecovery(u, code) {
			usedRecovery = true
			return nil
		}
		return errors.New("kode salah")
	})
	if err != nil {
		a.fail(ip, "user:"+p.user)
		a.mu.Lock()
		p.tries++
		if p.tries >= 3 {
			delete(a.pending, pendingTok)
		}
		a.mu.Unlock()
		return "", false, errors.New("kode verifikasi salah")
	}
	a.mu.Lock()
	delete(a.pending, pendingTok)
	a.mu.Unlock()
	u, _ := a.users.Get(p.user)
	return a.start(u, ip, require2FA), usedRecovery, nil
}

// start opens a session for u.
func (a *auth) start(u users.User, ip string, require2FA bool) string {
	a.users.Update(u.Name, func(x *users.User) error { x.LastLogin, x.LastIP = time.Now(), ip; return nil })
	t := token()
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.failures, ip)
	delete(a.failures, "user:"+u.Name)
	for k, s := range a.sessions {
		if time.Now().After(s.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[t] = &session{csrf: token(), expires: time.Now().Add(sessionTTL), user: u.Name, role: u.Role,
		setup2FA: require2FA && !u.Has2FA()}
	return t
}

func (a *auth) session(r *http.Request) *session {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[c.Value]
	if s == nil || time.Now().After(s.expires) {
		delete(a.sessions, c.Value)
		return nil
	}
	return s
}

func (a *auth) logout(r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
}

// dropSessions ends every session of a user (deleted, demoted, password
// or second factor reset), except keep.
func (a *auth) dropSessions(user string, keep *session) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, s := range a.sessions {
		if s.user == user && s != keep {
			delete(a.sessions, k)
		}
	}
}

// adminOnly are the areas only admins may open: accounts, backups (they
// hold every secret), updates and the notification secrets.
var adminOnly = []string{"/users", "/backup", "/system", "/notify", "/fleet"}

// allowed reports whether role may make the request.
func allowed(role, method, path string) bool {
	if path == "/logout" || path == "/account" || strings.HasPrefix(path, "/account/") {
		return true
	}
	for _, p := range adminOnly {
		if path == p || strings.HasPrefix(path, p+"/") {
			return role == users.Admin
		}
	}
	if method == http.MethodGet || method == http.MethodHead {
		return true
	}
	return role == users.Admin || role == users.Operator
}

func (a *auth) sessionByToken(t string) *session {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[t]
}
