package geoip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
)

func TestSyncAndLookup(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case fail:
			http.Error(w, "down", 503)
		case r.URL.Path == "/v4/cn":
			w.Write([]byte("# CN\n45.0.0.0/25\n1.0.1.0/24\n"))
		case r.URL.Path == "/v6/cn":
			w.Write([]byte("2400:da00::/32\n"))
		case r.URL.Path == "/v4/kp":
			w.Write([]byte("175.45.176.0/22\n"))
		default:
			http.NotFound(w, r) // no IPv6 for KP
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	var loaded []string
	m := New(filepath.Join(dir, "cache"), filepath.Join(dir, "bl"))
	m.Client = srv.Client()
	m.Nft = func(stdin []byte, args ...string) ([]byte, error) {
		loaded = append(loaded, string(stdin))
		return nil, nil
	}
	c := &config.Config{GeoIP: config.GeoIP{Zones: []string{"wan"}, Mode: "block", Countries: []string{"CN", "KP"}, UpdateHours: 24,
		Source: srv.URL + "/v4/%s", Source6: srv.URL + "/v6/%s"}}
	if err := m.Sync(context.Background(), c, false); err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || !strings.Contains(loaded[0], "flush set inet fwos geo_v4") ||
		!strings.Contains(loaded[0], "add element inet fwos geo_v4 { 45.0.0.0/25, 1.0.1.0/24, 175.45.176.0/22 }") ||
		!strings.Contains(loaded[0], "add element inet fwos geo_v6 { 2400:da00::/32 }") {
		t.Fatalf("loaded: %q", loaded)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "bl", "geo.nft")); !strings.Contains(string(b), "175.45.176.0/22") || strings.Contains(string(b), "flush") {
		t.Errorf("geo.nft: %s", b)
	}
	if cc, ok := m.Lookup(netip.MustParseAddr("45.0.0.3")); !ok || cc != "CN" {
		t.Errorf("lookup = %q %v", cc, ok)
	}
	if _, ok := m.Lookup(netip.MustParseAddr("45.0.0.200")); ok {
		t.Error("address outside every range matched")
	}
	st := m.Status()
	if st.Countries["CN"].V4 != 2 || st.Countries["CN"].V6 != 1 || st.Countries["KP"].V6 != 0 || st.Ranges != 4 {
		t.Errorf("status %+v", st)
	}
	// Nothing due, nothing changed: no reload.
	if err := m.Sync(context.Background(), c, false); err != nil || len(loaded) != 1 {
		t.Errorf("idle sync: %v, loads %d", err, len(loaded))
	}
	// A failed refresh keeps the cached ranges.
	fail = true
	if err := m.Sync(context.Background(), c, true); err == nil {
		t.Error("failure not reported")
	}
	if st := m.Status(); st.Countries["CN"].Error == "" || st.Ranges != 4 {
		t.Errorf("after failure %+v", st)
	}
	// Turning it off empties the sets.
	c.GeoIP.Zones = nil
	m.Now = func() time.Time { return time.Now().Add(time.Hour) }
	m.Sync(context.Background(), c, false)
	if last := loaded[len(loaded)-1]; strings.Contains(last, "add element") {
		t.Errorf("sets not emptied: %q", last)
	}
	if len(m.Status().Countries) != 0 {
		t.Error("countries kept after turning off")
	}
}
