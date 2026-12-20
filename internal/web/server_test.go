package web

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"fwos/internal/apply"
	"fwos/internal/config"
)

func newTestServer(t *testing.T) (*httptest.Server, *http.Client, *apply.Applier) {
	t.Helper()
	return newTestServerWith(t, nil)
}

func newTestServerWith(t *testing.T, tweak func(*Server)) (*httptest.Server, *http.Client, *apply.Applier) {
	t.Helper()
	a := &apply.Applier{Root: t.TempDir(), Self: "fwctl", Run: func(string, ...string) error { return nil }}
	os.MkdirAll(a.StateDir(), 0o700)
	c, err := config.Load("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	c.Save(a.CandidatePath())
	h, _ := HashPassword("correct-horse-battery")
	os.WriteFile(filepath.Join(a.StateDir(), "admin.pass"), []byte(h), 0o600)

	s, err := New(a)
	if err != nil {
		t.Fatal(err)
	}
	// Never touch the host's real nftables from tests.
	s.bl.Nft = func(stdin []byte, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-j" {
			return []byte(`{"nftables":[{"set":{"name":"bl_auto_v4","elem":[{"elem":{"val":"192.0.2.7","expires":120}}]}}]}`), nil
		}
		return nil, nil
	}
	s.ids.Exec = func(_ context.Context, name string, args ...string) ([]byte, error) { return nil, nil }
	s.ids.RulesPath = filepath.Join(a.Root, "suricata.rules")
	s.ids.EvePath = filepath.Join(a.Root, "eve.json")
	if tweak != nil {
		tweak(s)
	}
	ts := httptest.NewTLSServer(s.Handler())
	t.Cleanup(ts.Close)
	// Before the temp dir goes: background jobs still write into it.
	t.Cleanup(s.bg.Wait)
	cl := ts.Client()
	cl.Jar, _ = cookiejar.New(nil)
	return ts, cl, a
}

func body(t *testing.T) func(*http.Response, error) string {
	return func(r *http.Response, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

func TestLoginEditApplyFlow(t *testing.T) {
	ts, cl, a := newTestServer(t)

	if page := body(t)(cl.Get(ts.URL + "/rules")); !strings.Contains(page, "password") {
		t.Fatal("unauthenticated request should land on login")
	}
	if page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"wrong-password"}})); !strings.Contains(page, "password salah") {
		t.Fatal("wrong password accepted")
	}
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	if !strings.Contains(page, "Dashboard") {
		t.Fatalf("login failed: %s", page)
	}
	csrf := csrfRe.FindStringSubmatch(page)[1]

	form := url.Values{"chain": {"forward"}, "from": {"dist"}, "to": {"core"}, "src": {"admin"},
		"proto": {"tcp"}, "ports": {"443"}, "action": {"accept"}, "comment": {"web test"}, "position": {"top"}}
	r, _ := cl.PostForm(ts.URL+"/rules/save", form)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF should be forbidden, got %d", r.StatusCode)
	}

	form.Set("csrf", csrf)
	page = body(t)(cl.PostForm(ts.URL+"/rules/save", form))
	if !strings.Contains(page, "Tersimpan") || !strings.Contains(page, "web test") {
		t.Fatalf("rule not saved: %s", page)
	}
	cand, _ := config.Load(a.CandidatePath())
	if cand.Rules[0].Comment != "web test" {
		t.Fatal("new rule should be on top")
	}

	page = body(t)(cl.Get(ts.URL + "/apply"))
	if !strings.Contains(page, `comment: web test</span>`) {
		t.Fatalf("diff missing new rule: %s", page)
	}

	page = body(t)(cl.PostForm(ts.URL+"/apply", url.Values{"csrf": {csrf}, "confirm": {"120"}}))
	if !strings.Contains(page, "Rollback otomatis") {
		t.Fatalf("apply should be pending: %s", page)
	}
	page = body(t)(cl.PostForm(ts.URL+"/confirm", url.Values{"csrf": {csrf}}))
	if !strings.Contains(page, "dikonfirmasi") {
		t.Fatalf("confirm failed: %s", page)
	}
}

func TestInvalidEditRejected(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]

	page = body(t)(cl.PostForm(ts.URL+"/objects/admin/delete", url.Values{"csrf": {csrf}}))
	if !strings.Contains(page, "masih dipakai") {
		t.Fatalf("deleting a referenced object should fail: %s", page)
	}
	page = body(t)(cl.PostForm(ts.URL+"/config", url.Values{"csrf": {csrf}, "yaml": {"system:\n  hostname: x\nmanagement:\n  allow: []\n"}}))
	if !strings.Contains(page, "lock yourself out") {
		t.Fatalf("invalid yaml config should be rejected: %s", page)
	}
	if c, _ := config.Load(a.CandidatePath()); c.Object("admin") == nil || len(c.Interfaces) == 0 {
		t.Fatal("candidate changed despite rejected edits")
	}
}

func TestHumanUptime(t *testing.T) {
	for d, want := range map[time.Duration]string{
		968*time.Hour + 32*time.Minute: "40 hari 8 jam", 3*time.Hour + 5*time.Minute: "3 jam 5 menit", 42 * time.Second: "0 menit",
	} {
		if got := humanUptime(d); got != want {
			t.Errorf("%v = %q, want %q", d, got, want)
		}
	}
}

func TestDashboardShowsSystemAndSecurity(t *testing.T) {
	ts, cl, _ := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	for _, want := range []string{"Beban CPU", "Memori", "Interface up", "Rule aktif", "Blocklist", "IDS / IPS", "Konfigurasi aktif tersinkron"} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard lacks %q", want)
		}
	}
	if si := readSysInfo(); si.CPUs == 0 || si.MemTotMB == 0 || si.MemPct < 0 || si.MemPct > 100 {
		t.Errorf("sysinfo = %+v", si)
	}
}

// After an update the installed rules can come from the old version: the
// panel offers to apply the running config again, with the usual confirm.
func TestReapplyAfterUpdate(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	if strings.Contains(page, `action="/reapply"`) {
		t.Fatal("fresh apply reported as outdated")
	}
	nft := filepath.Join(a.Root, "etc/fwos/nftables.nft")
	b, _ := os.ReadFile(nft)
	os.WriteFile(nft, append(b, "# ruleset of the previous version\n"...), 0o644)
	page = body(t)(cl.Get(ts.URL + "/rules"))
	if !strings.Contains(page, "aturan firewall versi ini belum diterapkan") || !strings.Contains(page, `action="/reapply"`) {
		t.Fatalf("no reapply banner: %s", page)
	}
	page = body(t)(cl.PostForm(ts.URL+"/reapply", url.Values{"csrf": {csrf}, "confirm": {"120"}, "back": {"/rules"}}))
	if !strings.Contains(page, "Rollback otomatis") || strings.Contains(page, `action="/reapply"`) {
		t.Fatalf("reapply should be pending: %s", page)
	}
	if v := a.Versions(); len(v) == 0 || !strings.Contains(v[0].Note, "terapkan ulang") {
		t.Errorf("history: %+v", v)
	}
	page = body(t)(cl.PostForm(ts.URL+"/confirm", url.Values{"csrf": {csrf}}))
	if !strings.Contains(page, "dikonfirmasi") || strings.Contains(page, `action="/reapply"`) {
		t.Fatalf("after confirm: %s", page)
	}
}
