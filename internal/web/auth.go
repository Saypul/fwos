package web

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pbkdf2Iter    = 600_000
	sessionTTL    = 8 * time.Hour
	cookieName    = "fwos_session"
	maxFailures   = 5
	lockoutWindow = 5 * time.Minute
)

// HashPassword returns "pbkdf2-sha256$<iter>$<salt>$<hash>".
func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%x$%x", pbkdf2Iter, salt, key), nil
}

func checkPassword(stored, pw string) bool {
	parts := strings.Split(strings.TrimSpace(stored), "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	salt, err1 := hex.DecodeString(parts[2])
	want, err2 := hex.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

type session struct {
	csrf    string
	expires time.Time
}

type auth struct {
	passFile string

	mu       sync.Mutex
	sessions map[string]*session
	failures map[string][]time.Time
}

func newAuth(passFile string) *auth {
	return &auth{passFile: passFile, sessions: map[string]*session{}, failures: map[string][]time.Time{}}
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

var errLocked = errors.New("terlalu banyak percobaan gagal, coba lagi beberapa menit lagi")

// login verifies the password and returns a new session token.
func (a *auth) login(r *http.Request, pw string) (string, error) {
	ip := clientIP(r)
	a.mu.Lock()
	recent := a.failures[ip][:0]
	for _, t := range a.failures[ip] {
		if time.Since(t) < lockoutWindow {
			recent = append(recent, t)
		}
	}
	a.failures[ip] = recent
	locked := len(recent) >= maxFailures
	a.mu.Unlock()
	if locked {
		return "", errLocked
	}

	stored, err := os.ReadFile(a.passFile)
	if err != nil {
		return "", errors.New("password admin belum diset, jalankan 'fwctl passwd' di konsol")
	}
	if !checkPassword(string(stored), pw) {
		a.mu.Lock()
		a.failures[ip] = append(a.failures[ip], time.Now())
		a.mu.Unlock()
		time.Sleep(time.Second)
		return "", errors.New("password salah")
	}

	t := token()
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.failures, ip)
	for k, s := range a.sessions {
		if time.Now().After(s.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[t] = &session{csrf: token(), expires: time.Now().Add(sessionTTL)}
	return t, nil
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
