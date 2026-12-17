// Package geoip keeps the country sets of the firewall (geo_v4, geo_v6)
// filled with the address ranges of the configured countries, downloaded
// per country and cached so a failed download keeps the last good copy.
package geoip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"fwos/internal/config"
	"fwos/internal/render"
)

type CountryState struct {
	V4      int       `json:"v4"`
	V6      int       `json:"v6"`
	Updated time.Time `json:"updated"`
	Tried   time.Time `json:"tried"`
	Error   string    `json:"error,omitempty"`
}

type Status struct {
	Countries map[string]CountryState `json:"countries"`
	Loaded    time.Time               `json:"loaded"`
	Ranges    int                     `json:"ranges"`
}

type Manager struct {
	CacheDir   string // per-country range files and state.json
	IncludeDir string // where geo.nft goes (the ruleset's include directory)
	Client     *http.Client
	Nft        func(stdin []byte, args ...string) ([]byte, error)
	Now        func() time.Time

	mu      sync.Mutex
	state   Status
	loaded  string
	ranges  map[string][]netip.Prefix
	lastKey string
}

func New(cacheDir, includeDir string) *Manager {
	m := &Manager{CacheDir: cacheDir, IncludeDir: includeDir, Client: &http.Client{Timeout: 2 * time.Minute}, Nft: nft, Now: time.Now}
	if b, err := os.ReadFile(filepath.Join(cacheDir, "state.json")); err == nil {
		json.Unmarshal(b, &m.state)
	}
	if m.state.Countries == nil {
		m.state.Countries = map[string]CountryState{}
	}
	return m
}

func nft(stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("nft", args...)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(string(stdin))
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.state
	st.Countries = map[string]CountryState{}
	for k, v := range m.state.Countries {
		st.Countries[k] = v
	}
	return st
}

// Lookup returns which configured country an address belongs to.
func (m *Manager) Lookup(a netip.Addr) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	codes := make([]string, 0, len(m.ranges))
	for cc := range m.ranges {
		codes = append(codes, cc)
	}
	sort.Strings(codes)
	for _, cc := range codes {
		for _, p := range m.ranges[cc] {
			if p.Contains(a.Unmap()) {
				return cc, true
			}
		}
	}
	return "", false
}

func (m *Manager) cache(cc, fam string) string {
	return filepath.Join(m.CacheDir, strings.ToLower(cc)+"."+fam)
}

// Sync downloads the countries that are due and loads the sets when the
// selection or the data changed.
func (m *Manager) Sync(ctx context.Context, c *config.Config, force bool) error {
	g := c.GeoIP
	var errs []string
	countries := g.Countries
	if !g.Active() {
		countries = nil
	}
	for _, cc := range countries {
		m.mu.Lock()
		st := m.state.Countries[cc]
		m.mu.Unlock()
		_, missing := os.Stat(m.cache(cc, "v4"))
		if !force && missing == nil && m.Now().Sub(st.Tried) < time.Duration(g.UpdateHours)*time.Hour {
			continue
		}
		if err := m.download(ctx, g, cc); err != nil {
			errs = append(errs, cc+": "+err.Error())
		}
	}
	if err := m.load(countries); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *Manager) fetch(ctx context.Context, url string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, nil // e.g. no IPv6 allocations
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		p, err := netip.ParsePrefix(l)
		if err != nil {
			return nil, fmt.Errorf("bukan daftar CIDR (%q)", l)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func (m *Manager) download(ctx context.Context, g config.GeoIP, cc string) error {
	now := m.Now()
	lc := strings.ToLower(cc)
	v4, err := m.fetch(ctx, fmt.Sprintf(g.Source, lc))
	var v6 []netip.Prefix
	if err == nil {
		v6, err = m.fetch(ctx, fmt.Sprintf(g.Source6, lc))
	}
	if err == nil && len(v4)+len(v6) == 0 {
		err = errors.New("tidak ada data untuk negara ini")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.state.Countries[cc]
	st.Tried = now
	if err != nil {
		st.Error = err.Error()
		m.state.Countries[cc] = st
		return err
	}
	for fam, ps := range map[string][]netip.Prefix{"v4": v4, "v6": v6} {
		var b strings.Builder
		for _, p := range ps {
			b.WriteString(p.String() + "\n")
		}
		if err := writeAtomic(m.cache(cc, fam), []byte(b.String())); err != nil {
			return err
		}
	}
	st.V4, st.V6, st.Updated, st.Error = len(v4), len(v6), now, ""
	m.state.Countries[cc] = st
	return nil
}

func readRanges(path string) []netip.Prefix {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, l := range strings.Fields(string(b)) {
		if p, err := netip.ParsePrefix(l); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// load fills geo_v4/geo_v6 from the cache in one transaction and writes
// the element file the ruleset includes.
func (m *Manager) load(countries []string) error {
	ranges := map[string][]netip.Prefix{}
	var v4, v6 []string
	for _, cc := range countries {
		for _, fam := range []string{"v4", "v6"} {
			for _, p := range readRanges(m.cache(cc, fam)) {
				ranges[cc] = append(ranges[cc], p)
				if p.Addr().Is4() {
					v4 = append(v4, p.String())
				} else {
					v6 = append(v6, p.String())
				}
			}
		}
	}
	body := elements("geo_v4", v4) + elements("geo_v6", v6)
	m.mu.Lock()
	same := body == m.loaded
	m.mu.Unlock()
	if !same {
		tx := "flush set inet fwos geo_v4\nflush set inet fwos geo_v6\n" + body
		if _, err := m.Nft([]byte(tx), "-f", "-"); err != nil {
			return fmt.Errorf("memuat data negara ke firewall gagal (sudah Terapkan?): %w", err)
		}
		if err := writeAtomic(filepath.Join(m.IncludeDir, render.GeoFile), []byte(body)); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loaded, m.ranges = body, ranges
	if !same {
		m.state.Loaded = m.Now()
	}
	m.state.Ranges = len(v4) + len(v6)
	for cc := range m.state.Countries {
		if !slices.Contains(countries, cc) {
			delete(m.state.Countries, cc)
			os.Remove(m.cache(cc, "v4"))
			os.Remove(m.cache(cc, "v6"))
		}
	}
	b, _ := json.MarshalIndent(m.state, "", "  ")
	return writeAtomic(filepath.Join(m.CacheDir, "state.json"), b)
}

func elements(set string, entries []string) string {
	if len(entries) == 0 {
		return ""
	}
	return "add element inet fwos " + set + " { " + strings.Join(entries, ", ") + " }\n"
}

func writeAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
