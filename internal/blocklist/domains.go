package blocklist

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// DomainEntry is a manual block by name: the firewall resolves it (A and
// AAAA) and blocks the addresses it gets, refreshed every few minutes
// because the addresses behind a name change. Like any IP-based block it
// also hits other sites sharing those addresses (CDNs, shared hosting).
type DomainEntry struct {
	Name     string    `json:"name"`
	Comment  string    `json:"comment,omitempty"`
	Added    time.Time `json:"added"`
	Expires  time.Time `json:"expires,omitzero"`
	Addrs    []string  `json:"addrs,omitempty"`   // last resolved, blocked
	Skipped  []string  `json:"skipped,omitempty"` // resolved but protected
	Resolved time.Time `json:"resolved,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// ResolveEvery is how often the domains are looked up again.
const ResolveEvery = 5 * time.Minute

const maxDomainAddrs = 64

func lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// NormalizeDomain accepts "Example.com", "*.example.com" is refused,
// "https://example.com/path" is reduced to the host name.
func NormalizeDomain(s string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if h, _, err := net.SplitHostPort(d); err == nil {
		d = h
	}
	d = strings.TrimSuffix(d, ".")
	if strings.HasPrefix(d, "*.") {
		return "", errors.New("wildcard (*.domain) tidak bisa diblokir lewat IP; masukkan nama lengkapnya, mis. www.example.com")
	}
	if len(d) == 0 || len(d) > 253 || !strings.Contains(d, ".") {
		return "", fmt.Errorf("%q bukan IP, CIDR atau nama domain yang valid", s)
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("%q adalah alamat IP", s)
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("%q bukan nama domain yang valid", s)
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("%q bukan nama domain yang valid", s)
			}
		}
	}
	return d, nil
}

// IsAddr reports whether s is an IP or CIDR rather than a domain name.
func IsAddr(s string) bool {
	s = strings.TrimSpace(s)
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// AddDomain resolves name and blocks its addresses in both directions.
func (m *Manager) AddDomain(ctx context.Context, name, comment string, d time.Duration, protected []netip.Prefix) (DomainEntry, error) {
	name, err := NormalizeDomain(name)
	if err != nil {
		return DomainEntry{}, err
	}
	if strings.ContainsAny(comment, "\"\\\n\r") || len(comment) > 120 {
		return DomainEntry{}, errors.New("keterangan mengandung karakter terlarang")
	}
	e := DomainEntry{Name: name, Comment: comment}
	m.resolve(ctx, &e, protected)
	if e.Error != "" {
		return e, fmt.Errorf("%s: %s", name, e.Error)
	}
	if len(e.Addrs) == 0 {
		return e, fmt.Errorf("%s hanya mengarah ke alamat yang dilindungi (%s); tidak diblokir", name, strings.Join(e.Skipped, ", "))
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	now := m.Now()
	st.Domains = liveDomains(st.Domains, now)
	if slices.ContainsFunc(st.Domains, func(x DomainEntry) bool { return x.Name == name }) {
		return e, fmt.Errorf("%s sudah diblokir", name)
	}
	e.Added = now
	if d > 0 {
		e.Expires = now.Add(d)
	}
	st.Domains = append(st.Domains, e)
	return e, m.syncLocked(st, now)
}

func (m *Manager) RemoveDomain(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	i := slices.IndexFunc(st.Domains, func(e DomainEntry) bool { return e.Name == name })
	if i < 0 {
		return fmt.Errorf("%s tidak ada di daftar blokir", name)
	}
	st.Domains = slices.Delete(st.Domains, i, i+1)
	return m.syncLocked(st, m.Now())
}

// RefreshDomains looks every blocked domain up again and reloads the
// sets. A failed lookup keeps the previous addresses.
func (m *Manager) RefreshDomains(ctx context.Context, protected []netip.Prefix) error {
	m.mu.Lock()
	names := m.load().Domains
	m.mu.Unlock()
	if len(names) == 0 {
		return nil
	}
	fresh := map[string]DomainEntry{}
	for _, e := range names {
		m.resolve(ctx, &e, protected)
		fresh[e.Name] = e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.load()
	now := m.Now()
	st.Domains = liveDomains(st.Domains, now)
	for i, e := range st.Domains {
		if f, ok := fresh[e.Name]; ok {
			st.Domains[i].Addrs, st.Domains[i].Skipped = f.Addrs, f.Skipped
			st.Domains[i].Resolved, st.Domains[i].Error = f.Resolved, f.Error
		}
	}
	return m.syncLocked(st, now)
}

func (m *Manager) resolve(ctx context.Context, e *DomainEntry, protected []netip.Prefix) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := m.Resolve(ctx, e.Name)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			e.Error = "domain tidak ditemukan di DNS"
		} else {
			e.Error = "gagal resolve: " + err.Error()
		}
		return
	}
	var ok, skipped []string
	for _, a := range addrs {
		a = a.Unmap()
		p := netip.PrefixFrom(a, a.BitLen())
		s := p.Addr().String()
		switch {
		case slices.Contains(ok, s) || slices.Contains(skipped, s):
		case a.IsLoopback() || a.IsUnspecified() || slices.ContainsFunc(protected, func(q netip.Prefix) bool { return q.Overlaps(p) }):
			skipped = append(skipped, s)
		case len(ok) < maxDomainAddrs:
			ok = append(ok, s)
		}
	}
	slices.Sort(ok)
	e.Addrs, e.Skipped, e.Error, e.Resolved = ok, skipped, "", m.Now()
}

func liveDomains(es []DomainEntry, now time.Time) []DomainEntry {
	return slices.DeleteFunc(es, func(e DomainEntry) bool { return !e.Expires.IsZero() && !e.Expires.After(now) })
}
