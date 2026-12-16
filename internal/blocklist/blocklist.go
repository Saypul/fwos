// Package blocklist maintains the runtime contents of the fwos blocklist
// sets: downloaded feeds, manual blocks and the kernel-managed auto-bans.
//
// Element files are only written to disk after nft has accepted them live,
// because the boot ruleset includes them and a bad file would stop the
// whole firewall from loading.
package blocklist

import (
	"bytes"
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
)

const (
	maxFeedBytes   = 32 << 20
	maxFeedEntries = 500_000
	fetchTimeout   = 60 * time.Second
)

// Exec runs nft with args, feeding stdin when non-nil.
type Exec func(stdin []byte, args ...string) ([]byte, error)

func nft(stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("nft", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

type FeedState struct {
	Count   int       `json:"count"`
	Updated time.Time `json:"updated,omitzero"`
	Checked time.Time `json:"checked,omitzero"`
	Error   string    `json:"error,omitempty"`
}

type ManualEntry struct {
	Addr    string    `json:"addr"`
	Comment string    `json:"comment,omitempty"`
	Added   time.Time `json:"added"`
	Expires time.Time `json:"expires,omitzero"` // zero = permanent
}

type state struct {
	Feeds      map[string]*FeedState `json:"feeds"`
	Manual     []ManualEntry         `json:"manual"`
	Domains    []DomainEntry         `json:"domains,omitempty"`
	LastUpdate time.Time             `json:"last_update,omitzero"`
}

type Manager struct {
	Dir   string
	Nft   Exec
	Fetch func(ctx context.Context, url string) (io.ReadCloser, error)
	Now   func() time.Time
	// Resolve looks up a blocked domain name.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)

	mu sync.Mutex
}

func New(dir string) *Manager {
	return &Manager{Dir: dir, Nft: nft, Fetch: httpFetch, Now: time.Now, Resolve: lookup}
}

func httpFetch(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "fwos-blocklist")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return resp.Body, nil
}

func (m *Manager) path(name string) string { return filepath.Join(m.Dir, name) }

func (m *Manager) load() *state {
	st := &state{Feeds: map[string]*FeedState{}}
	if b, err := os.ReadFile(m.path("state.json")); err == nil {
		json.Unmarshal(b, st)
	}
	if st.Feeds == nil {
		st.Feeds = map[string]*FeedState{}
	}
	return st
}

func (m *Manager) save(st *state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(m.path("state.json"), b)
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

// ParseFeed extracts prefixes from the common list formats: plain or
// commented text ("1.2.3.0/24 ; SBL123", "# comment") and JSON lines
// ({"cidr": "..."}). Unusable lines are skipped; prefixes shorter than /3
// are refused so a broken feed cannot block most of the internet.
func ParseFeed(data []byte) ([]netip.Prefix, int, error) {
	var out []netip.Prefix
	skipped := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//") {
			continue
		}
		var tok string
		if line[0] == '{' {
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) != nil {
				skipped++
				continue
			}
			for _, k := range []string{"cidr", "prefix", "ip"} {
				if v, ok := rec[k].(string); ok {
					tok = v
					break
				}
			}
			if tok == "" {
				continue // metadata records
			}
		} else {
			f := strings.FieldsFunc(line, func(r rune) bool {
				return r == ' ' || r == '\t' || r == ';' || r == '#' || r == ','
			})
			if len(f) == 0 {
				continue
			}
			tok = f[0]
		}
		p, err := config.ParsePrefix(tok)
		if err != nil || p.Bits() < 3 {
			skipped++
			continue
		}
		out = append(out, p)
		if len(out) > maxFeedEntries {
			return nil, skipped, fmt.Errorf("more than %d entries", maxFeedEntries)
		}
	}
	if len(out) == 0 {
		return nil, skipped, errors.New("no IP prefixes found (not a blocklist, or an error page?)")
	}
	return out, skipped, nil
}

// aggregate sorts, de-duplicates and drops prefixes covered by another.
func aggregate(ps []netip.Prefix) []netip.Prefix {
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
	var out []netip.Prefix
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Contains(p.Addr()) && out[n-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}

func elements(set string, entries []string) string {
	if len(entries) == 0 {
		return ""
	}
	return "add element inet fwos " + set + " { " + strings.Join(entries, ", ") + " }\n"
}

// Update downloads every enabled feed, then atomically replaces the feed
// sets. A feed that fails keeps its last good copy.
func (m *Manager) Update(ctx context.Context, feeds []config.Feed) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	now := m.Now()

	var all []netip.Prefix
	var errs []string
	active := map[string]bool{}
	for _, f := range feeds {
		if f.Disabled {
			continue
		}
		active[f.Name] = true
		fs := st.Feeds[f.Name]
		if fs == nil {
			fs = &FeedState{}
			st.Feeds[f.Name] = fs
		}
		fs.Checked = now
		cache := m.path("cache/" + f.Name + ".txt")
		ps, err := m.download(ctx, f.URL)
		if err == nil {
			var b strings.Builder
			for _, p := range ps {
				b.WriteString(p.String() + "\n")
			}
			err = writeAtomic(cache, []byte(b.String()))
		}
		if err != nil {
			fs.Error = err.Error()
			errs = append(errs, f.Name+": "+err.Error())
			// Fall back to the last good copy.
			if b, rerr := os.ReadFile(cache); rerr == nil {
				ps, _, _ = ParseFeed(b)
			}
		} else {
			fs.Error, fs.Updated = "", now
		}
		fs.Count = len(ps)
		all = append(all, ps...)
	}
	for name := range st.Feeds {
		if !active[name] {
			delete(st.Feeds, name)
		}
	}

	var v4, v6 []string
	for _, p := range aggregate(all) {
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	body := elements("bl_feed_v4", v4) + elements("bl_feed_v6", v6)
	tx := "flush set inet fwos bl_feed_v4\nflush set inet fwos bl_feed_v6\n" + body
	if _, err := m.Nft([]byte(tx), "-f", "-"); err != nil {
		m.save(st)
		return fmt.Errorf("loading feeds into the firewall failed (has 'fwctl apply' run?): %w", err)
	}
	if err := writeAtomic(m.path("feeds.nft"), []byte(body)); err != nil {
		return err
	}
	st.LastUpdate = now
	if err := m.save(st); err != nil {
		return err
	}
	if len(errs) > 0 {
		return fmt.Errorf("some feeds failed, using last good copy: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (m *Manager) download(ctx context.Context, url string) ([]netip.Prefix, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	body, err := m.Fetch(ctx, url)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxFeedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFeedBytes {
		return nil, fmt.Errorf("feed larger than %d MB", maxFeedBytes>>20)
	}
	ps, _, err := ParseFeed(data)
	return ps, err
}

// Due reports whether the feeds are older than the update interval.
func (m *Manager) Due(hours int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Now().Sub(m.load().LastUpdate) >= time.Duration(hours)*time.Hour
}

type Status struct {
	Feeds      map[string]FeedState
	LastUpdate time.Time
	Manual     []ManualEntry
	Domains    []DomainEntry
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	s := Status{Feeds: map[string]FeedState{}, LastUpdate: st.LastUpdate}
	for k, v := range st.Feeds {
		s.Feeds[k] = *v
	}
	now := m.Now()
	for _, e := range st.Manual {
		if e.Expires.IsZero() || e.Expires.After(now) {
			s.Manual = append(s.Manual, e)
		}
	}
	s.Domains = liveDomains(st.Domains, now)
	return s
}

// Add blocks addr in both directions, optionally for a limited time.
// protected lists networks that must never be blocked (management, the
// firewall's own addresses, gateways).
func (m *Manager) Add(addr, comment string, d time.Duration, protected []netip.Prefix) error {
	p, err := config.ParsePrefix(addr)
	if err != nil {
		return fmt.Errorf("%q bukan IP/CIDR yang valid", addr)
	}
	if p.Bits() < 8 {
		return fmt.Errorf("prefix /%d terlalu luas untuk diblokir", p.Bits())
	}
	for _, q := range protected {
		if p.Overlaps(q) {
			return fmt.Errorf("%s bertabrakan dengan %s yang dilindungi (manajemen, alamat firewall atau gateway)", p, q)
		}
	}
	if strings.ContainsAny(comment, "\"\\\n\r") || len(comment) > 120 {
		return errors.New("keterangan mengandung karakter terlarang")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	now := m.Now()
	st.Manual = live(st.Manual, now)
	for _, e := range st.Manual {
		q, _ := netip.ParsePrefix(e.Addr)
		if q.Overlaps(p) {
			return fmt.Errorf("%s sudah tercakup oleh blokir %s", p, q)
		}
	}
	e := ManualEntry{Addr: p.String(), Comment: comment, Added: now}
	if d > 0 {
		e.Expires = now.Add(d)
	}
	st.Manual = append(st.Manual, e)
	return m.syncLocked(st, now)
}

func (m *Manager) Remove(addr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	now := m.Now()
	i := slices.IndexFunc(st.Manual, func(e ManualEntry) bool { return e.Addr == addr })
	if i < 0 {
		return fmt.Errorf("%s tidak ada di daftar blokir manual", addr)
	}
	// Reload rather than delete the element: a blocked domain may resolve
	// into the prefix and must stay blocked.
	st.Manual = slices.Delete(st.Manual, i, i+1)
	return m.syncLocked(st, now)
}

// Sync reloads the manual sets from state with the remaining timeouts.
// Run at start-up and after an apply, which recreates the sets from the
// (possibly stale) element file.
func (m *Manager) Sync() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.syncLocked(m.load(), m.Now())
}

// syncLocked replaces the manual sets with the manual and domain blocks
// in st in one transaction and saves st.
func (m *Manager) syncLocked(st *state, now time.Time) error {
	st.Manual = live(st.Manual, now)
	st.Domains = liveDomains(st.Domains, now)
	body := m.manualBody(st, now)
	tx := "flush set inet fwos bl_manual_v4\nflush set inet fwos bl_manual_v6\n" + body
	if _, err := m.Nft([]byte(tx), "-f", "-"); err != nil {
		return err
	}
	return m.persistManual(st, now)
}

func (m *Manager) persistManual(st *state, now time.Time) error {
	if err := writeAtomic(m.path("manual.nft"), []byte(m.manualBody(st, now))); err != nil {
		return err
	}
	return m.save(st)
}

func (m *Manager) manualBody(st *state, now time.Time) string {
	var v4, v6 []string
	add := func(p netip.Prefix, elem string) {
		if p.Addr().Is4() {
			v4 = append(v4, elem)
		} else {
			v6 = append(v6, elem)
		}
	}
	var manual []netip.Prefix
	for _, e := range st.Manual {
		p, err := netip.ParsePrefix(e.Addr)
		if err != nil {
			continue
		}
		manual = append(manual, p)
		add(p, manualElem(e, now))
	}
	// Domain addresses, each once with the longest lifetime among the
	// domains resolving to it, unless a manual block covers it already.
	expires := map[netip.Addr]time.Time{}
	var order []netip.Addr
	for _, d := range st.Domains {
		for _, s := range d.Addrs {
			a, err := netip.ParseAddr(s)
			if err != nil || slices.ContainsFunc(manual, func(p netip.Prefix) bool { return p.Contains(a) }) {
				continue
			}
			cur, seen := expires[a]
			switch {
			case !seen:
				order = append(order, a)
				expires[a] = d.Expires
			case !cur.IsZero() && (d.Expires.IsZero() || d.Expires.After(cur)):
				expires[a] = d.Expires
			}
		}
	}
	for _, a := range order {
		p := netip.PrefixFrom(a, a.BitLen())
		add(p, manualElem(ManualEntry{Addr: p.String(), Expires: expires[a]}, now))
	}
	return elements("bl_manual_v4", v4) + elements("bl_manual_v6", v6)
}

func manualElem(e ManualEntry, now time.Time) string {
	if e.Expires.IsZero() {
		return e.Addr
	}
	return fmt.Sprintf("%s timeout %ds", e.Addr, max(1, int(e.Expires.Sub(now).Seconds())))
}

func live(es []ManualEntry, now time.Time) []ManualEntry {
	return slices.DeleteFunc(es, func(e ManualEntry) bool { return !e.Expires.IsZero() && !e.Expires.After(now) })
}

// AutoBan is an address the kernel banned for scanning.
type AutoBan struct {
	Addr    string
	Expires int // seconds left
}

// AutoBans lists the current auto-bans, longest remaining first.
func (m *Manager) AutoBans() []AutoBan {
	var res []AutoBan
	for _, set := range []string{"bl_auto_v4", "bl_auto_v6"} {
		out, err := m.Nft(nil, "-j", "list", "set", "inet", "fwos", set)
		if err != nil {
			continue
		}
		var doc struct {
			Nftables []struct {
				Set *struct {
					Elem []json.RawMessage `json:"elem"`
				} `json:"set"`
			} `json:"nftables"`
		}
		if json.Unmarshal(out, &doc) != nil {
			continue
		}
		for _, it := range doc.Nftables {
			if it.Set == nil {
				continue
			}
			for _, raw := range it.Set.Elem {
				var plain string
				if json.Unmarshal(raw, &plain) == nil {
					res = append(res, AutoBan{Addr: plain})
					continue
				}
				var e struct {
					Elem struct {
						Val     string `json:"val"`
						Expires int    `json:"expires"`
					} `json:"elem"`
				}
				if json.Unmarshal(raw, &e) == nil && e.Elem.Val != "" {
					res = append(res, AutoBan{Addr: e.Elem.Val, Expires: e.Elem.Expires})
				}
			}
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Expires > res[j].Expires })
	return res
}

// Unban lifts an auto-ban early.
func (m *Manager) Unban(addr string) error {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return fmt.Errorf("%q bukan alamat IP", addr)
	}
	set := "bl_auto_v4"
	if a.Is6() {
		set = "bl_auto_v6"
	}
	_, err = m.Nft(nil, "delete", "element", "inet", "fwos", set, "{ "+a.String()+" }")
	return err
}

// RestoreAutoBans re-adds bans with their remaining time; used after an
// apply, which recreates the (kernel-only) auto-ban sets empty.
func (m *Manager) RestoreAutoBans(bans []AutoBan) {
	var v4, v6 []string
	for _, b := range bans {
		a, err := netip.ParseAddr(b.Addr)
		if err != nil || b.Expires <= 0 {
			continue
		}
		e := fmt.Sprintf("%s timeout %ds", a, b.Expires)
		if a.Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	if tx := elements("bl_auto_v4", v4) + elements("bl_auto_v6", v6); tx != "" {
		m.Nft([]byte(tx), "-f", "-")
	}
}

// Protected returns the networks a manual block must never touch.
func Protected(c *config.Config) []netip.Prefix {
	out, _ := c.ResolveAddrs(c.Management.Allow)
	for _, i := range c.Interfaces {
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
			}
		}
	}
	for _, r := range c.Routes {
		if a, err := netip.ParseAddr(r.Via); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, d := range c.System.DNS {
		if a, err := netip.ParseAddr(d); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if c.WireGuard.Enabled {
		for _, a := range c.WireGuard.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
			}
		}
	}
	return out
}

// Preserve runs fn (an apply or rollback, which recreates the blocklist
// sets) and then restores the kernel-only auto-bans and re-syncs manual
// blocks with their remaining timeouts.
func (m *Manager) Preserve(fn func() error) error {
	bans := m.AutoBans()
	err := fn()
	m.RestoreAutoBans(bans)
	m.Sync()
	return err
}
