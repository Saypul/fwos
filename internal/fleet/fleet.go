// Package fleet watches other Bentara OS firewalls through their REST API
// (central management): status every minute, bulk actions. Firewalls
// usually present self-signed certificates, so the certificate seen on
// first contact is pinned by its SHA-256 fingerprint.
package fleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Device is one managed firewall.
type Device struct {
	Name        string    `json:"name"`
	URL         string    `json:"url"` // https://host:8443
	Token       string    `json:"token"`
	Fingerprint string    `json:"fingerprint"` // SHA-256 of the pinned certificate
	Added       time.Time `json:"added"`
}

// Status is what the last poll found.
type Status struct {
	Online    bool      `json:"online"`
	Since     time.Time `json:"since"` // of the current online/offline state
	Checked   time.Time `json:"checked"`
	Error     string    `json:"error,omitempty"`
	Hostname  string    `json:"hostname"`
	Version   string    `json:"version"`
	Update    string    `json:"update,omitempty"`
	Uptime    string    `json:"uptime"`
	Load      float64   `json:"load"`
	Memory    float64   `json:"memory"`
	IfUp      int       `json:"if_up"`
	IfTotal   int       `json:"if_total"`
	Dirty     bool      `json:"dirty"`
	Pending   bool      `json:"pending"`
	WANRoute  string    `json:"wan_route,omitempty"`
	WANDown   []string  `json:"wan_down,omitempty"`
	HAState   string    `json:"ha_state,omitempty"`
	LastEvent string    `json:"last_event,omitempty"`
}

var ErrFingerprint = errors.New("sertifikat perangkat berubah sejak dipin")

// Manager keeps the devices (in Path, 0600: it holds tokens) and their
// status.
type Manager struct {
	Path string
	// OnChange is told when a device goes offline or comes back.
	OnChange func(d Device, st Status)

	mu      sync.Mutex
	devices []Device
	status  map[string]Status
}

func New(path string) *Manager {
	m := &Manager{Path: path, status: map[string]Status{}}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &m.devices)
	}
	return m
}

func (m *Manager) save() error {
	b, err := json.MarshalIndent(m.devices, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.Path)
}

// Devices returns the devices with their status, in order.
func (m *Manager) Devices() ([]Device, map[string]Status) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := map[string]Status{}
	for k, v := range m.status {
		st[k] = v
	}
	return slices.Clone(m.devices), st
}

func (m *Manager) device(name string) (Device, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.devices, func(d Device) bool { return d.Name == name })
	if i < 0 {
		return Device{}, false
	}
	return m.devices[i], true
}

// NormalizeURL checks and cleans a device address.
func NormalizeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", errors.New("alamat harus https://host[:port]")
	}
	if u.Port() == "" {
		u.Host += ":8443"
	}
	return "https://" + u.Host, nil
}

// Add registers a device after reaching it: the certificate it presents
// is pinned and the token must work.
func (m *Manager) Add(ctx context.Context, d Device) (Status, error) {
	var err error
	if d.URL, err = NormalizeURL(d.URL); err != nil {
		return Status{}, err
	}
	if d.Name == "" || strings.ContainsAny(d.Name, " /\\\"'<>") || len(d.Name) > 40 {
		return Status{}, errors.New("nama perangkat: huruf, angka, - atau _ (maks 40)")
	}
	if _, dup := m.device(d.Name); dup {
		return Status{}, fmt.Errorf("perangkat %s sudah ada", d.Name)
	}
	fp, err := Fingerprint(ctx, d.URL)
	if err != nil {
		return Status{}, err
	}
	d.Fingerprint, d.Added = fp, time.Now()
	st := m.poll(ctx, d)
	if !st.Online {
		return st, fmt.Errorf("perangkat terjangkau tapi API menolak: %s", st.Error)
	}
	m.mu.Lock()
	m.devices = append(m.devices, d)
	m.status[d.Name] = st
	err = m.save()
	m.mu.Unlock()
	return st, err
}

// Remove forgets a device.
// Update replaces device orig with d: an empty token keeps the stored
// one, a new URL pins that host's certificate again. The device must
// answer the API with the new settings.
func (m *Manager) Update(ctx context.Context, orig string, d Device) (Device, Status, error) {
	old, ok := m.device(orig)
	if !ok {
		return d, Status{}, fmt.Errorf("perangkat %s tidak ada", orig)
	}
	var err error
	if d.URL, err = NormalizeURL(d.URL); err != nil {
		return d, Status{}, err
	}
	if d.Name == "" || strings.ContainsAny(d.Name, " /\\\"'<>") || len(d.Name) > 40 {
		return d, Status{}, errors.New("nama perangkat: huruf, angka, - atau _ (maks 40)")
	}
	if _, dup := m.device(d.Name); dup && d.Name != orig {
		return d, Status{}, fmt.Errorf("perangkat %s sudah ada", d.Name)
	}
	if d.Token == "" {
		d.Token = old.Token
	}
	d.Fingerprint, d.Added = old.Fingerprint, old.Added
	if d.URL != old.URL {
		if d.Fingerprint, err = Fingerprint(ctx, d.URL); err != nil {
			return d, Status{}, err
		}
	}
	st := m.poll(ctx, d)
	if !st.Online {
		return d, st, fmt.Errorf("perangkat menolak pengaturan baru: %s", st.Error)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.devices {
		if m.devices[i].Name == orig {
			m.devices[i] = d
		}
	}
	delete(m.status, orig)
	m.status[d.Name] = st
	return d, st, m.save()
}

func (m *Manager) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.devices = slices.DeleteFunc(m.devices, func(d Device) bool { return d.Name == name })
	delete(m.status, name)
	return m.save()
}

// Repin trusts the certificate a device presents now.
func (m *Manager) Repin(ctx context.Context, name string) (string, error) {
	d, ok := m.device(name)
	if !ok {
		return "", fmt.Errorf("perangkat %s tidak ada", name)
	}
	fp, err := Fingerprint(ctx, d.URL)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	for i := range m.devices {
		if m.devices[i].Name == name {
			m.devices[i].Fingerprint = fp
		}
	}
	err = m.save()
	m.mu.Unlock()
	return fp, err
}

// Fingerprint returns the SHA-256 of the certificate a server presents.
func Fingerprint(ctx context.Context, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return "", fmt.Errorf("tidak bisa terhubung ke %s: %w", u.Host, err)
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("perangkat tidak mengirim sertifikat")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}

// client accepts only the pinned certificate.
func client(d Device) *http.Client {
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return ErrFingerprint
			}
			sum := sha256.Sum256(raw[0])
			if hex.EncodeToString(sum[:]) != d.Fingerprint {
				return ErrFingerprint
			}
			return nil
		}},
		ResponseHeaderTimeout: 10 * time.Second,
	}}
}

// Call does one API request against a device and decodes the JSON reply
// into out (when not nil).
func Call(ctx context.Context, d Device, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.URL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client(d).Do(req)
	if err != nil {
		if errors.Is(err, ErrFingerprint) || strings.Contains(err.Error(), ErrFingerprint.Error()) {
			return ErrFingerprint
		}
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return fmt.Errorf("%d: %s", resp.StatusCode, e.Error)
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out != nil {
		if s, ok := out.(*[]byte); ok {
			*s = b
			return nil
		}
		return json.Unmarshal(b, out)
	}
	return nil
}

func (m *Manager) poll(ctx context.Context, d Device) Status {
	st := Status{Checked: time.Now()}
	var s struct {
		Hostname   string  `json:"hostname"`
		Version    string  `json:"version"`
		Uptime     string  `json:"uptime"`
		Load       float64 `json:"load_percent"`
		Mem        float64 `json:"memory_percent"`
		Dirty      bool    `json:"dirty"`
		Pending    bool    `json:"pending"`
		Update     string  `json:"update_available"`
		Interfaces []struct {
			Up bool `json:"up"`
		} `json:"interfaces"`
	}
	if err := Call(ctx, d, "GET", "/api/v1/status", nil, &s); err != nil {
		st.Error = err.Error()
		return st
	}
	st.Online, st.Hostname, st.Version, st.Uptime, st.Load, st.Memory, st.Dirty, st.Pending, st.Update =
		true, s.Hostname, s.Version, s.Uptime, s.Load, s.Mem, s.Dirty, s.Pending, s.Update
	for _, i := range s.Interfaces {
		st.IfTotal++
		if i.Up {
			st.IfUp++
		}
	}
	var w struct {
		Route    string `json:"route"`
		Gateways []struct {
			Name     string `json:"name"`
			Up       bool   `json:"up"`
			Checked  bool   `json:"checked"`
			Disabled bool   `json:"disabled"`
		} `json:"gateways"`
	}
	if Call(ctx, d, "GET", "/api/v1/wan", nil, &w) == nil {
		st.WANRoute = w.Route
		for _, g := range w.Gateways {
			if g.Checked && !g.Up && !g.Disabled {
				st.WANDown = append(st.WANDown, g.Name)
			}
		}
	}
	var h struct {
		Enabled bool `json:"enabled"`
		State   any  `json:"state"`
	}
	if Call(ctx, d, "GET", "/api/v1/ha", nil, &h) == nil && h.Enabled {
		switch v := h.State.(type) {
		case string:
			st.HAState = v
		case map[string]any:
			if s, ok := v["state"].(string); ok {
				st.HAState = s
			}
		}
	}
	var ev []struct {
		Title string `json:"title"`
	}
	if Call(ctx, d, "GET", "/api/v1/events?limit=1", nil, &ev) == nil && len(ev) > 0 {
		st.LastEvent = ev[0].Title
	}
	return st
}

// Round polls every device once (in parallel).
func (m *Manager) Round(ctx context.Context) {
	devs, _ := m.Devices()
	var wg sync.WaitGroup
	results := make([]Status, len(devs))
	for i, d := range devs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = m.poll(ctx, d)
		}()
	}
	wg.Wait()
	for i, d := range devs {
		st := results[i]
		m.mu.Lock()
		prev, seen := m.status[d.Name]
		st.Since = prev.Since
		if !seen || prev.Online != st.Online {
			st.Since = st.Checked
		}
		m.status[d.Name] = st
		m.mu.Unlock()
		if seen && prev.Online != st.Online && m.OnChange != nil {
			m.OnChange(d, st)
		}
	}
}

// Loop polls every interval until ctx ends.
func (m *Manager) Loop(ctx context.Context, interval time.Duration) {
	for {
		m.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// Result of a bulk action on one device.
type Result struct {
	Device string
	Err    error
	Note   string
}

// Each runs fn on every device in parallel.
func (m *Manager) Each(ctx context.Context, fn func(context.Context, Device) (string, error)) []Result {
	devs, _ := m.Devices()
	out := make([]Result, len(devs))
	var wg sync.WaitGroup
	for i, d := range devs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			note, err := fn(ctx, d)
			out[i] = Result{Device: d.Name, Err: err, Note: note}
		}()
	}
	wg.Wait()
	return out
}

// Device returns one device by name.
func (m *Manager) Device(name string) (Device, bool) { return m.device(name) }
