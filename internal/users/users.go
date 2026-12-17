// Package users keeps the panel accounts: password hashes, roles and TOTP
// second factors. Before accounts existed there was one password in
// admin.pass; that becomes the account "admin".
package users

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Roles, most powerful first.
const (
	Admin    = "admin"    // everything
	Operator = "operator" // change and apply the configuration
	Viewer   = "viewer"   // read only
)

var Roles = []string{Admin, Operator, Viewer}

type User struct {
	Name      string    `json:"name"`
	Hash      string    `json:"hash"`
	Role      string    `json:"role"`
	TOTP      string    `json:"totp,omitempty"`      // base32 secret; empty = no second factor
	TOTPLast  int64     `json:"totp_last,omitempty"` // last accepted time step (no replay)
	Recovery  []string  `json:"recovery,omitempty"`  // sha256 of unused recovery codes
	Created   time.Time `json:"created"`
	LastLogin time.Time `json:"last_login,omitzero"`
	LastIP    string    `json:"last_ip,omitempty"`
}

func (u User) Has2FA() bool { return u.TOTP != "" }

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

const MinPassword = 10

type Store struct {
	Dir string // /etc/fwos: users.json, legacy admin.pass
	mu  sync.Mutex
}

func New(dir string) *Store { return &Store{Dir: dir} }

func (s *Store) path() string   { return filepath.Join(s.Dir, "users.json") }
func (s *Store) legacy() string { return filepath.Join(s.Dir, "admin.pass") }

// List returns the accounts, migrating admin.pass on first use.
func (s *Store) List() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Store) load() []User {
	var us []User
	if b, err := os.ReadFile(s.path()); err == nil {
		if json.Unmarshal(b, &us) == nil {
			return us
		}
	}
	if b, err := os.ReadFile(s.legacy()); err == nil && strings.TrimSpace(string(b)) != "" {
		us = []User{{Name: "admin", Hash: strings.TrimSpace(string(b)), Role: Admin, Created: time.Now()}}
		s.save(us)
	}
	return us
}

func (s *Store) save(us []User) error {
	b, _ := json.MarshalIndent(us, "", "  ")
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path()); err != nil {
		return err
	}
	// Keep admin.pass in step for tools and backups of older versions.
	for _, u := range us {
		if u.Name == "admin" {
			os.WriteFile(s.legacy(), []byte(u.Hash+"\n"), 0o600)
		}
	}
	return nil
}

// Get returns one account.
func (s *Store) Get(name string) (User, bool) {
	for _, u := range s.List() {
		if u.Name == name {
			return u, true
		}
	}
	return User{}, false
}

// Update changes an existing account under the lock.
func (s *Store) Update(name string, fn func(*User) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	us := s.load()
	i := slices.IndexFunc(us, func(u User) bool { return u.Name == name })
	if i < 0 {
		return fmt.Errorf("pengguna %s tidak ada", name)
	}
	if err := fn(&us[i]); err != nil {
		return err
	}
	if err := checkAdmins(us); err != nil {
		return err
	}
	return s.save(us)
}

func checkAdmins(us []User) error {
	if !slices.ContainsFunc(us, func(u User) bool { return u.Role == Admin }) {
		return errors.New("harus tetap ada minimal satu admin")
	}
	return nil
}

// Add creates an account.
func (s *Store) Add(name, role, password string) error {
	if !nameRe.MatchString(name) {
		return errors.New("nama pengguna: huruf kecil, angka, titik, - atau _, diawali huruf")
	}
	if !slices.Contains(Roles, role) {
		return fmt.Errorf("role harus salah satu dari %v", Roles)
	}
	h, err := Hash(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	us := s.load()
	if slices.ContainsFunc(us, func(u User) bool { return u.Name == name }) {
		return fmt.Errorf("pengguna %s sudah ada", name)
	}
	us = append(us, User{Name: name, Hash: h, Role: role, Created: time.Now()})
	return s.save(us)
}

// Delete removes an account; the last admin cannot go.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	us := s.load()
	i := slices.IndexFunc(us, func(u User) bool { return u.Name == name })
	if i < 0 {
		return fmt.Errorf("pengguna %s tidak ada", name)
	}
	us = slices.Delete(us, i, i+1)
	if err := checkAdmins(us); err != nil {
		return err
	}
	return s.save(us)
}

// SetPassword sets a password, creating "admin" if there are no accounts
// yet (first boot, fwctl passwd).
func (s *Store) SetPassword(name, password string) error {
	h, err := Hash(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	us := s.load()
	i := slices.IndexFunc(us, func(u User) bool { return u.Name == name })
	if i < 0 {
		if len(us) > 0 || name != "admin" {
			return fmt.Errorf("pengguna %s tidak ada", name)
		}
		us = append(us, User{Name: "admin", Role: Admin, Created: time.Now()})
		i = 0
	}
	us[i].Hash = h
	return s.save(us)
}

// Hash returns "pbkdf2-sha256$<iter>$<salt>$<hash>".
func Hash(pw string) (string, error) {
	if len(pw) < MinPassword {
		return "", fmt.Errorf("password minimal %d karakter", MinPassword)
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, pw, salt, 600_000, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%x$%x", 600_000, salt, key), nil
}

// Check verifies a password against a stored hash.
func Check(stored, pw string) bool {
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

// dummyHash makes a login for an unknown account cost as much as a real one.
var dummyHash, _ = Hash("not-a-real-password-0000")

// Verify checks name and password.
func (s *Store) Verify(name, pw string) (User, bool) {
	u, ok := s.Get(name)
	if !ok {
		Check(dummyHash, pw)
		return User{}, false
	}
	return u, Check(u.Hash, pw)
}
