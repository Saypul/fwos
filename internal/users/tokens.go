package users

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Token is an API credential. Only its hash is kept.
type Token struct {
	Name     string    `json:"name"`
	Hash     string    `json:"hash"`
	Role     string    `json:"role"`
	Allow    []string  `json:"allow,omitempty"` // source networks; empty = any
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires,omitzero"`
	LastUsed time.Time `json:"last_used,omitzero"`
	LastIP   string    `json:"last_ip,omitempty"`
}

// TokenPrefix marks Bentara OS API tokens (also helps secret scanners).
const TokenPrefix = "bnt_"

func (s *Store) tokensPath() string { return filepath.Join(s.Dir, "api-tokens.json") }

func (s *Store) loadTokens() []Token {
	var ts []Token
	if b, err := os.ReadFile(s.tokensPath()); err == nil {
		json.Unmarshal(b, &ts)
	}
	return ts
}

func (s *Store) saveTokens(ts []Token) error {
	b, _ := json.MarshalIndent(ts, "", "  ")
	os.MkdirAll(s.Dir, 0o700)
	tmp := s.tokensPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.tokensPath())
}

func Tokens(s *Store) []Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadTokens()
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// CreateToken makes a token and returns its secret (shown once).
func (s *Store) CreateToken(name, role string, allow []string, valid time.Duration) (string, error) {
	if !nameRe.MatchString(name) {
		return "", errors.New("nama token: huruf kecil, angka, titik, - atau _, diawali huruf")
	}
	if !slices.Contains(Roles, role) {
		return "", fmt.Errorf("role harus salah satu dari %v", Roles)
	}
	for _, a := range allow {
		if _, err := netip.ParsePrefix(a); err != nil {
			if _, err := netip.ParseAddr(a); err != nil {
				return "", fmt.Errorf("sumber %q bukan IP/CIDR", a)
			}
		}
	}
	b := make([]byte, 32)
	rand.Read(b)
	secret := TokenPrefix + hex.EncodeToString(b)
	t := Token{Name: name, Hash: hashToken(secret), Role: role, Allow: allow, Created: time.Now()}
	if valid > 0 {
		t.Expires = t.Created.Add(valid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := s.loadTokens()
	if slices.ContainsFunc(ts, func(x Token) bool { return x.Name == name }) {
		return "", fmt.Errorf("token %s sudah ada", name)
	}
	return secret, s.saveTokens(append(ts, t))
}

func (s *Store) DeleteToken(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := s.loadTokens()
	i := slices.IndexFunc(ts, func(x Token) bool { return x.Name == name })
	if i < 0 {
		return fmt.Errorf("token %s tidak ada", name)
	}
	return s.saveTokens(slices.Delete(ts, i, i+1))
}

// CheckToken returns the token for a secret presented from ip, if valid.
func (s *Store) CheckToken(secret, ip string) (Token, error) {
	if !strings.HasPrefix(secret, TokenPrefix) {
		return Token{}, errors.New("token tidak valid")
	}
	h := hashToken(secret)
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := s.loadTokens()
	for i, t := range ts {
		if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h)) != 1 {
			continue
		}
		if !t.Expires.IsZero() && time.Now().After(t.Expires) {
			return t, errors.New("token kedaluwarsa")
		}
		if len(t.Allow) > 0 {
			a, err := netip.ParseAddr(ip)
			ok := false
			for _, p := range t.Allow {
				if pp, err2 := netip.ParsePrefix(p); err2 == nil && err == nil && pp.Contains(a.Unmap()) {
					ok = true
				} else if pa, err2 := netip.ParseAddr(p); err2 == nil && err == nil && pa == a.Unmap() {
					ok = true
				}
			}
			if !ok {
				return t, errors.New("token tidak boleh dipakai dari alamat ini")
			}
		}
		// Recording every use would rewrite the file on each request.
		if time.Since(t.LastUsed) > time.Minute || t.LastIP != ip {
			ts[i].LastUsed, ts[i].LastIP = time.Now(), ip
			s.saveTokens(ts)
		}
		return ts[i], nil
	}
	return Token{}, errors.New("token tidak valid")
}
