// Package captive keeps the guest portal's state: signed-in devices (an
// nft set with timeouts, mirrored to an element file so a ruleset reload
// keeps them), vouchers and the shared password.
package captive

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"fwos/internal/render"
)

type Session struct {
	IP      string    `json:"ip"`
	MAC     string    `json:"mac,omitempty"`
	Method  string    `json:"method"` // click | password | voucher:<code>
	Start   time.Time `json:"start"`
	Expires time.Time `json:"expires"`
}

type Voucher struct {
	Code    string    `json:"code"`
	Minutes int       `json:"minutes"`
	Created time.Time `json:"created"`
	Used    time.Time `json:"used,omitzero"`
	UsedBy  string    `json:"used_by,omitempty"`
	Comment string    `json:"comment,omitempty"`
}

type state struct {
	Sessions []Session `json:"sessions"`
	Vouchers []Voucher `json:"vouchers"`
	Password string    `json:"password,omitempty"`
}

type Manager struct {
	Dir        string // state.json
	IncludeDir string // captive.nft for the ruleset include
	Nft        func(stdin string) error
	Now        func() time.Time
	mu         sync.Mutex
}

func New(dir, includeDir string) *Manager {
	return &Manager{Dir: dir, IncludeDir: includeDir, Now: time.Now, Nft: func(stdin string) error {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}}
}

func (m *Manager) load() *state {
	st := &state{}
	if b, err := os.ReadFile(filepath.Join(m.Dir, "state.json")); err == nil {
		json.Unmarshal(b, st)
	}
	return st
}

func (m *Manager) save(st *state) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	os.MkdirAll(m.Dir, 0o700)
	tmp := filepath.Join(m.Dir, "state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(m.Dir, "state.json"))
}

func setFor(a netip.Addr) string {
	if a.Is4() {
		return "captive_ok_v4"
	}
	return "captive_ok_v6"
}

// live drops expired sessions.
func (m *Manager) live(st *state) {
	now := m.Now()
	st.Sessions = slices.DeleteFunc(st.Sessions, func(s Session) bool { return !s.Expires.After(now) })
}

// writeInclude mirrors the sessions into the element file with their
// remaining time.
func (m *Manager) writeInclude(st *state) error {
	var b strings.Builder
	now := m.Now()
	for _, s := range st.Sessions {
		a, err := netip.ParseAddr(s.IP)
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "add element inet fwos %s { %s timeout %ds }\n", setFor(a), a, int(s.Expires.Sub(now).Seconds())+1)
	}
	os.MkdirAll(m.IncludeDir, 0o755)
	p := filepath.Join(m.IncludeDir, render.CaptiveFile)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Login signs a device in for d.
func (m *Manager) Login(ip, mac, method string, d time.Duration) (Session, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Session{}, err
	}
	a = a.Unmap()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	m.live(st)
	st.Sessions = slices.DeleteFunc(st.Sessions, func(s Session) bool { return s.IP == a.String() })
	s := Session{IP: a.String(), MAC: mac, Method: method, Start: m.Now(), Expires: m.Now().Add(d)}
	st.Sessions = append(st.Sessions, s)
	tx := fmt.Sprintf("delete element inet fwos %[1]s { %[2]s }\nadd element inet fwos %[1]s { %[2]s timeout %[3]ds }\n", setFor(a), a, int(d.Seconds()))
	if err := m.Nft("add element inet fwos " + setFor(a) + " { " + a.String() + " timeout 1s }\n" + tx); err != nil {
		return s, err
	}
	if err := m.save(st); err != nil {
		return s, err
	}
	return s, m.writeInclude(st)
}

// Logout ends a device's session.
func (m *Manager) Logout(ip string) error {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	st.Sessions = slices.DeleteFunc(st.Sessions, func(s Session) bool { return s.IP == a.String() })
	m.Nft(fmt.Sprintf("add element inet fwos %[1]s { %[2]s timeout 1s }\ndelete element inet fwos %[1]s { %[2]s }\n", setFor(a), a))
	if err := m.save(st); err != nil {
		return err
	}
	return m.writeInclude(st)
}

// Sessions lists live sessions, newest first.
func (m *Manager) Sessions() []Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	m.live(st)
	sort.Slice(st.Sessions, func(i, j int) bool { return st.Sessions[i].Start.After(st.Sessions[j].Start) })
	return st.Sessions
}

// Refresh prunes expired sessions and rewrites the element file (run
// periodically so a reload restores accurate remaining times).
func (m *Manager) Refresh() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	m.live(st)
	if err := m.save(st); err != nil {
		return err
	}
	return m.writeInclude(st)
}

const codeChars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no 0/O, 1/I

func newCode() string {
	b := make([]byte, 8)
	rand.Read(b)
	for i := range b {
		b[i] = codeChars[int(b[i])%len(codeChars)]
	}
	return string(b[:4]) + "-" + string(b[4:])
}

// NewVouchers creates n single-use codes worth minutes each.
func (m *Manager) NewVouchers(n, minutes int, comment string) ([]Voucher, error) {
	if n < 1 || n > 500 || minutes < 5 {
		return nil, errors.New("jumlah 1..500, durasi minimal 5 menit")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	var out []Voucher
	for range n {
		v := Voucher{Code: newCode(), Minutes: minutes, Created: m.Now(), Comment: comment}
		out = append(out, v)
		st.Vouchers = append(st.Vouchers, v)
	}
	return out, m.save(st)
}

func (m *Manager) Vouchers() []Voucher {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.load().Vouchers
}

func (m *Manager) DeleteVoucher(code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	st.Vouchers = slices.DeleteFunc(st.Vouchers, func(v Voucher) bool { return v.Code == code })
	return m.save(st)
}

// UseVoucher consumes a code and returns its duration.
func (m *Manager) UseVoucher(code, ip string) (time.Duration, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) == 8 {
		code = code[:4] + "-" + code[4:]
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	for i, v := range st.Vouchers {
		if subtle.ConstantTimeCompare([]byte(v.Code), []byte(code)) == 1 {
			if !v.Used.IsZero() {
				return 0, errors.New("voucher sudah dipakai")
			}
			st.Vouchers[i].Used, st.Vouchers[i].UsedBy = m.Now(), ip
			return time.Duration(v.Minutes) * time.Minute, m.save(st)
		}
	}
	return 0, errors.New("kode voucher tidak dikenal")
}

func (m *Manager) SetPassword(pw string) error {
	if pw != "" && len(pw) < 4 {
		return errors.New("password tamu minimal 4 karakter")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	st.Password = pw
	return m.save(st)
}

func (m *Manager) Password() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.load().Password
}

func (m *Manager) CheckPassword(pw string) bool {
	want := m.Password()
	return want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(pw)) == 1
}
