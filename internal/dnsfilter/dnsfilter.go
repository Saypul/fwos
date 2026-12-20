// Package dnsfilter builds the DNS resolver's block list: downloaded lists
// (hosts files, plain domain lists, adblock "||domain^" rules) plus manual
// entries, minus the allow list, written as dnsmasq address=/local= lines.
// A blocked domain covers all its subdomains.
package dnsfilter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"fwos/internal/config"
)

// ListState is the last download of one list.
type ListState struct {
	Count   int       `json:"count"`
	Updated time.Time `json:"updated"` // last successful download
	Error   string    `json:"error,omitempty"`
	Tried   time.Time `json:"tried"`
}

type Status struct {
	Lists   map[string]ListState `json:"lists"`
	Total   int                  `json:"total"` // domains in the filter
	Built   time.Time            `json:"built"`
	Mode    string               `json:"mode"` // "blockpage" or "nxdomain"
	Enabled bool                 `json:"enabled"`
}

type Manager struct {
	Dir      string // holds lists/, state.json and filter.conf
	Client   *http.Client
	Reload   func() error // restarts dnsmasq after filter.conf changed
	Now      func() time.Time
	MaxBytes int64

	mu     sync.Mutex
	state  Status
	source map[string]string // domain -> list name or "manual"
	key    string
}

func New(dir string, reload func() error) *Manager {
	m := &Manager{Dir: dir, Client: &http.Client{Timeout: 2 * time.Minute}, Reload: reload, Now: time.Now, MaxBytes: 64 << 20}
	if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		json.Unmarshal(b, &m.state)
	}
	if m.state.Lists == nil {
		m.state.Lists = map[string]ListState{}
	}
	return m
}

func (m *Manager) FilterPath() string { return filepath.Join(m.Dir, "filter.conf") }
func (m *Manager) listPath(n string) string {
	return filepath.Join(m.Dir, "lists", n+".txt")
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.state
	st.Lists = map[string]ListState{}
	for k, v := range m.state.Lists {
		st.Lists[k] = v
	}
	return st
}

// Match reports whether name (or a parent of it) is filtered and by what.
func (m *Manager) Match(name string) (string, bool) {
	_, src, ok := m.Lookup(name)
	return src, ok
}

// Lookup is Match that also names the filtered domain that covers name:
// name itself or one of its parents.
func (m *Manager) Lookup(name string) (domain, src string, ok bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	m.mu.Lock()
	defer m.mu.Unlock()
	for d := name; d != ""; {
		if src, ok := m.source[d]; ok {
			return d, src, true
		}
		_, rest, ok := strings.Cut(d, ".")
		if !ok {
			break
		}
		d = rest
	}
	return "", "", false
}

// Sync brings the filter in line with the config: it downloads the lists
// that are due (or forced) and rebuilds filter.conf when anything changed.
func (m *Manager) Sync(ctx context.Context, c *config.Config, force bool) error {
	f := c.DNS.Filter
	var errs []string
	if f.Enabled {
		for _, l := range f.Lists {
			if l.Disabled {
				continue
			}
			m.mu.Lock()
			st := m.state.Lists[l.Name]
			m.mu.Unlock()
			_, statErr := os.Stat(m.listPath(l.Name))
			due := force || statErr != nil || m.Now().Sub(st.Tried) >= time.Duration(f.UpdateHours)*time.Hour
			if !due {
				continue
			}
			if err := m.download(ctx, l); err != nil {
				errs = append(errs, l.Name+": "+err.Error())
			}
		}
	}
	if err := m.build(c); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *Manager) download(ctx context.Context, l config.DNSList) error {
	now := m.Now()
	record := func(st ListState) {
		m.mu.Lock()
		old := m.state.Lists[l.Name]
		if st.Error != "" { // keep the last good copy's numbers
			st.Count, st.Updated = old.Count, old.Updated
		}
		m.state.Lists[l.Name] = st
		m.mu.Unlock()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", l.URL, nil)
	if err != nil {
		return err
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		record(ListState{Tried: now, Error: err.Error()})
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		err := fmt.Errorf("HTTP %d", resp.StatusCode)
		record(ListState{Tried: now, Error: err.Error()})
		return err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, m.MaxBytes))
	if err != nil {
		record(ListState{Tried: now, Error: err.Error()})
		return err
	}
	doms := Parse(body)
	if len(doms) == 0 {
		err := errors.New("tidak ada domain yang terbaca (bukan daftar domain?)")
		record(ListState{Tried: now, Error: err.Error()})
		return err
	}
	if err := writeAtomic(m.listPath(l.Name), []byte(strings.Join(doms, "\n")+"\n")); err != nil {
		return err
	}
	record(ListState{Count: len(doms), Updated: now, Tried: now})
	return nil
}

// Parse reads hosts files ("0.0.0.0 ads.example"), plain lists and
// adblock-style rules ("||ads.example^") and returns valid domain names.
func Parse(b []byte) []string {
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#!"); i >= 0 && !strings.HasPrefix(line, "||") {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || strings.HasPrefix(line, "@@") {
			continue
		}
		var d string
		switch {
		case strings.HasPrefix(line, "||"):
			d = strings.TrimPrefix(line, "||")
			end := strings.IndexAny(d, "^/$")
			if end < 0 || (end < len(d) && d[end] == '/') {
				continue // path rules cannot be done in DNS
			}
			if d[end:] != "^" { // options such as $third-party
				continue
			}
			d = d[:end]
		default:
			f := strings.Fields(line)
			d = f[0]
			if len(f) >= 2 {
				if _, err := netip.ParseAddr(f[0]); err != nil {
					continue
				}
				d = f[1]
			}
		}
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		if d == "localhost" || d == "localhost.localdomain" || d == "broadcasthost" || d == "local" || !strings.Contains(d, ".") {
			continue
		}
		if _, err := netip.ParseAddr(d); err == nil || !config.ValidDomain(d) || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

// build writes filter.conf from the cached lists and the config, and
// reloads dnsmasq when the result differs from what it runs.
func (m *Manager) build(c *config.Config) error {
	f := c.DNS.Filter
	src := map[string]string{}
	if f.Enabled {
		for _, l := range f.Lists {
			if l.Disabled {
				continue
			}
			b, err := os.ReadFile(m.listPath(l.Name))
			if err != nil {
				continue
			}
			for _, d := range strings.Split(string(b), "\n") {
				if d != "" {
					if _, ok := src[d]; !ok {
						src[d] = l.Name
					}
				}
			}
		}
		for _, d := range f.Block {
			src[strings.ToLower(d)] = "manual"
		}
		for _, d := range f.Allow {
			delete(src, strings.ToLower(d))
		}
	}
	mode, target := "nxdomain", ""
	if a, ok := c.DNSBlockAddr(); ok && f.BlockPage {
		mode, target = "blockpage", a.String()
	}
	doms := make([]string, 0, len(src))
	for d := range src {
		doms = append(doms, d)
	}
	sort.Strings(doms)
	var b bytes.Buffer
	b.WriteString("# generated by fwos-web from dns.filter - do not edit\n")
	for _, d := range doms {
		if target != "" {
			// local= keeps the other query types (HTTPS/SVCB records with
			// the site's real addresses as ipv4hint) from going upstream:
			// browsers connect to those hints and pass the block page by.
			fmt.Fprintf(&b, "address=/%s/%s\naddress=/%s/::\nlocal=/%s/\n", d, target, d, d)
		} else {
			fmt.Fprintf(&b, "local=/%s/\n", d)
		}
	}
	// An allowed subdomain of a blocked domain is resolved normally.
	for _, d := range f.Allow {
		if f.Enabled {
			fmt.Fprintf(&b, "server=/%s/#\n", strings.ToLower(d))
		}
	}
	old, _ := os.ReadFile(m.FilterPath())
	changed := !bytes.Equal(old, b.Bytes())
	if changed {
		if err := writeAtomic(m.FilterPath(), b.Bytes()); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.source = src
	m.state.Total, m.state.Mode, m.state.Enabled = len(doms), mode, f.Enabled
	if changed || m.state.Built.IsZero() {
		m.state.Built = m.Now()
	}
	// Forget lists that are no longer configured.
	for n := range m.state.Lists {
		if !slices.ContainsFunc(f.Lists, func(l config.DNSList) bool { return l.Name == n }) {
			delete(m.state.Lists, n)
			os.Remove(m.listPath(n))
		}
	}
	st, _ := json.MarshalIndent(m.state, "", "  ")
	m.mu.Unlock()
	writeAtomic(filepath.Join(m.Dir, "state.json"), st)
	if changed && f.Enabled && m.Reload != nil {
		return m.Reload()
	}
	return nil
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
