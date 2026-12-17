package users

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random TOTP secret (160 bits, base32).
func NewSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// URI is the otpauth:// link authenticator apps read from the QR code.
func URI(secret, account, issuer string) string {
	label := url.PathEscape(issuer + ":" + account)
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30", label, secret, url.QueryEscape(issuer))
}

// Code is the RFC 6238 code for a time step.
func Code(secret string, step int64) string {
	key, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

func Step(t time.Time) int64 { return t.Unix() / 30 }

// CheckTOTP accepts the code of the current step or one step either side
// (clock drift), never a step at or before last (replay). It returns the
// accepted step.
func CheckTOTP(secret, code string, now time.Time, last int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	s := Step(now)
	for _, st := range []int64{s - 1, s, s + 1} {
		if st > last && hmac.Equal([]byte(Code(secret, st)), []byte(code)) {
			return st, true
		}
	}
	return 0, false
}

// NewRecovery returns n one-time codes and their stored hashes.
func NewRecovery(n int) (codes, hashes []string) {
	for range n {
		b := make([]byte, 5)
		rand.Read(b)
		c := strings.ToLower(b32.EncodeToString(b)) // 8 characters
		c = c[:4] + "-" + c[4:]
		codes = append(codes, c)
		hashes = append(hashes, hashRecovery(c))
	}
	return
}

func hashRecovery(c string) string {
	s := sha256.Sum256([]byte(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(c), " ", ""))))
	return hex.EncodeToString(s[:])
}

// UseRecovery consumes a recovery code of u.
func UseRecovery(u *User, code string) bool {
	h := hashRecovery(code)
	if i := slices.Index(u.Recovery, h); i >= 0 {
		u.Recovery = slices.Delete(u.Recovery, i, i+1)
		return true
	}
	return false
}
