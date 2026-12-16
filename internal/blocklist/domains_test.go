package blocklist

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeDNS(answers map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		as, ok := answers[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		var out []netip.Addr
		for _, a := range as {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM": "example.com", "https://www.example.com/path?q=1": "www.example.com",
		"example.com.": "example.com", "example.com:443": "example.com", " ads.example.net ": "ads.example.net",
	} {
		if got, err := NormalizeDomain(in); err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "localhost", "*.example.com", "exa mple.com", "-bad.com", "1.2.3.4", "a..b", `x".com`} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Errorf("NormalizeDomain(%q) accepted", bad)
		}
	}
	if !IsAddr("203.0.113.0/24") || !IsAddr("2001:db8::1") || IsAddr("example.com") {
		t.Error("IsAddr")
	}
}

func TestDomainBlocks(t *testing.T) {
	m, fn, now := newTest(t, nil)
	dns := map[string][]string{
		"bad.example":   {"198.51.100.20", "198.51.100.21", "2001:db8::20"},
		"same.example":  {"198.51.100.21"},
		"gw.example":    {"10.255.0.1"},
		"mixed.example": {"10.255.0.1", "198.51.100.30", "127.0.0.1"},
	}
	m.Resolve = fakeDNS(dns)
	protected := []netip.Prefix{netip.MustParsePrefix("10.255.0.1/32")}
	ctx := context.Background()

	e, err := m.AddDomain(ctx, "https://Bad.Example/x", "iklan", time.Hour, protected)
	if err != nil || e.Name != "bad.example" || len(e.Addrs) != 3 {
		t.Fatalf("add: %+v %v", e, err)
	}
	last := fn.calls[len(fn.calls)-1]
	for _, want := range []string{"flush set inet fwos bl_manual_v4", "198.51.100.20/32 timeout 3600s", "bl_manual_v6 { 2001:db8::20/128 timeout 3600s }"} {
		if !strings.Contains(last, want) {
			t.Errorf("nft lacks %q:\n%s", want, last)
		}
	}
	if _, err := m.AddDomain(ctx, "bad.example", "", 0, protected); err == nil {
		t.Error("duplicate domain accepted")
	}
	if _, err := m.AddDomain(ctx, "nx.example", "", 0, protected); err == nil || !strings.Contains(err.Error(), "tidak ditemukan") {
		t.Errorf("unknown domain: %v", err)
	}
	if _, err := m.AddDomain(ctx, "gw.example", "", 0, protected); err == nil || !strings.Contains(err.Error(), "dilindungi") {
		t.Errorf("domain pointing at the gateway: %v", err)
	}
	e, err = m.AddDomain(ctx, "mixed.example", "", 0, protected)
	if err != nil || len(e.Addrs) != 1 || len(e.Skipped) != 2 {
		t.Errorf("protected addresses must be skipped: %+v %v", e, err)
	}
	// Shared address: listed once, with the longer (permanent) lifetime;
	// a manual block covering an address takes it over.
	if _, err := m.AddDomain(ctx, "same.example", "", 0, protected); err != nil {
		t.Fatal(err)
	}
	if err := m.Add("198.51.100.20", "", 0, protected); err != nil {
		t.Fatal(err)
	}
	file, _ := os.ReadFile(filepath.Join(m.Dir, "manual.nft"))
	if n := strings.Count(string(file), "198.51.100.21/32"); n != 1 {
		t.Errorf("shared address listed %d times: %s", n, file)
	}
	if strings.Contains(string(file), "198.51.100.21/32 timeout") || strings.Count(string(file), "198.51.100.20/32") != 1 {
		t.Errorf("wrong dedup: %s", file)
	}

	// Addresses move: refresh follows; a failing lookup keeps the old ones.
	dns["bad.example"] = []string{"198.51.100.99"}
	delete(dns, "same.example")
	*now = now.Add(10 * time.Minute)
	if err := m.RefreshDomains(ctx, protected); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	for _, d := range st.Domains {
		switch d.Name {
		case "bad.example":
			if len(d.Addrs) != 1 || d.Addrs[0] != "198.51.100.99" {
				t.Errorf("bad.example not refreshed: %+v", d)
			}
		case "same.example":
			if d.Error == "" || len(d.Addrs) != 1 {
				t.Errorf("failed lookup should keep addresses and report: %+v", d)
			}
		}
	}
	file, _ = os.ReadFile(filepath.Join(m.Dir, "manual.nft"))
	if !strings.Contains(string(file), "198.51.100.99/32 timeout 3000s") || strings.Contains(string(file), "2001:db8::20") {
		t.Errorf("after refresh: %s", file)
	}

	*now = now.Add(time.Hour)
	if len(m.Status().Domains) != 2 {
		t.Errorf("expired domain still listed: %+v", m.Status().Domains)
	}
	if err := m.RemoveDomain("same.example"); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveDomain("same.example"); err == nil {
		t.Error("removing twice")
	}
}
