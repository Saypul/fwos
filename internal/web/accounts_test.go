package web

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/users"
)

var codeRe = regexp.MustCompile(`<code>([a-z2-7]{4}-[a-z2-7]{4})</code>`)
var secretRe = regexp.MustCompile(`<p><code>([A-Z2-7]{32})</code></p>`)

func TestAccountsRolesAnd2FA(t *testing.T) {
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"user": {"admin"}, "password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	post := func(c *http.Client, csrf, path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		return body(t)(c.PostForm(ts.URL+path, v))
	}
	// The legacy admin.pass became the account "admin".
	if !strings.Contains(page, `class="user-chip"`) || !strings.Contains(page, ">admin<") {
		t.Error("signed-in account not shown")
	}
	if page := post(cl, csrf, "/users/add", url.Values{"name": {"budi"}, "role": {"viewer"}, "password": {"password-budi-1"}}); !strings.Contains(page, "Akun budi dibuat") {
		t.Fatalf("add: %s", page)
	}
	post(cl, csrf, "/users/add", url.Values{"name": {"sari"}, "role": {"operator"}, "password": {"password-sari-1"}})

	newClient := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Transport: ts.Client().Transport, Jar: jar}
	}
	login := func(name, pw string) (*http.Client, string) {
		c := newClient()
		page := body(t)(c.PostForm(ts.URL+"/login", url.Values{"user": {name}, "password": {pw}}))
		m := csrfRe.FindStringSubmatch(page)
		if m == nil {
			return c, page
		}
		return c, m[1]
	}

	// Viewer: reads, cannot change, no admin menus.
	vc, vcsrf := login("budi", "password-budi-1")
	if page := body(t)(vc.Get(ts.URL + "/rules")); !strings.Contains(page, "Firewall rules") || strings.Contains(page, `href="/users"`) {
		t.Error("viewer: rules page / admin menu")
	}
	if page := post(vc, vcsrf, "/rules/save", url.Values{"chain": {"input"}, "action": {"accept"}, "proto": {"any"}}); !strings.Contains(page, "hanya boleh melihat") {
		t.Error("viewer changed a rule")
	}
	if resp, _ := vc.Get(ts.URL + "/users"); resp.StatusCode != 403 {
		t.Errorf("viewer opened /users: %d", resp.StatusCode)
	}
	// Operator: changes the config, not users or backups.
	oc, ocsrf := login("sari", "password-sari-1")
	if page := post(oc, ocsrf, "/dns/domains/block", url.Values{"names": {"judi.example"}}); strings.Contains(page, "flash err") {
		t.Errorf("operator change: %s", page)
	}
	if resp, _ := oc.PostForm(ts.URL+"/backup/download", url.Values{"csrf": {ocsrf}, "what": {"full"}}); resp.StatusCode == 200 && strings.Contains(resp.Header.Get("Content-Disposition"), "backup") {
		t.Error("operator downloaded a full backup")
	}
	if page := post(oc, ocsrf, "/users/add", url.Values{"name": {"x"}, "role": {"admin"}, "password": {"password-xxxx-1"}}); !strings.Contains(page, "hanya boleh melihat") {
		t.Error("operator created an account")
	}
	// Everyone may change their own password.
	if page := post(vc, vcsrf, "/account/password", url.Values{"current": {"password-budi-1"}, "new": {"password-budi-2"}, "again": {"password-budi-2"}}); !strings.Contains(page, "Password diganti") {
		t.Errorf("own password: %s", page)
	}

	// 2FA enrolment for budi.
	post(vc, vcsrf, "/account/2fa/start", url.Values{})
	page = body(t)(vc.Get(ts.URL + "/account"))
	m := secretRe.FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, `<svg class="qr"`) {
		t.Fatalf("no enrolment secret/QR:\n%s", page)
	}
	secret := m[1]
	if page := post(vc, vcsrf, "/account/2fa/confirm", url.Values{"code": {"000000"}}); !strings.Contains(page, "tidak cocok") {
		t.Error("wrong enrolment code accepted")
	}
	page = post(vc, vcsrf, "/account/2fa/confirm", url.Values{"code": {users.Code(secret, users.Step(time.Now()))}})
	codes := codeRe.FindAllStringSubmatch(page, -1)
	if len(codes) != 8 || !strings.Contains(page, "2FA aktif") {
		t.Fatalf("recovery codes: %d\n%s", len(codes), page)
	}

	// Login now takes two steps; the code of the step just used cannot be replayed.
	c2 := newClient()
	page = body(t)(c2.PostForm(ts.URL+"/login", url.Values{"user": {"budi"}, "password": {"password-budi-2"}}))
	if !strings.Contains(page, "Verifikasi dua langkah") || csrfRe.MatchString(page) {
		t.Fatalf("second step missing:\n%s", page)
	}
	if page := body(t)(c2.PostForm(ts.URL+"/login/2fa", url.Values{"code": {users.Code(secret, users.Step(time.Now()))}})); csrfRe.MatchString(page) {
		t.Error("replayed TOTP code accepted")
	}
	page = body(t)(c2.PostForm(ts.URL+"/login/2fa", url.Values{"code": {codes[0][1]}}))
	if !csrfRe.MatchString(page) || !strings.Contains(page, "kode pemulihan") {
		t.Fatalf("recovery login:\n%s", page)
	}
	c3 := newClient()
	body(t)(c3.PostForm(ts.URL+"/login", url.Values{"user": {"budi"}, "password": {"password-budi-2"}}))
	if page := body(t)(c3.PostForm(ts.URL+"/login/2fa", url.Values{"code": {codes[0][1]}})); csrfRe.MatchString(page) {
		t.Error("recovery code used twice")
	}

	// Admin: reset budi's 2FA, demote/promote, last admin protected.
	post(cl, csrf, "/users/budi/reset-2fa", url.Values{})
	if u, _ := users.New(a.StateDir()).Get("budi"); u.Has2FA() {
		t.Error("2FA not reset")
	}
	if page := post(cl, csrf, "/users/admin/role", url.Values{"role": {"viewer"}}); !strings.Contains(page, "minimal satu admin") {
		t.Error("last admin demoted")
	}
	if page := post(cl, csrf, "/users/admin/delete", url.Values{}); !strings.Contains(page, "akun sendiri") {
		t.Error("deleted own account")
	}
	post(cl, csrf, "/users/sari/delete", url.Values{})
	if page := body(t)(oc.Get(ts.URL + "/")); csrfRe.MatchString(page) {
		t.Error("deleted account kept its session")
	}

	// Required 2FA: an account without it only reaches its account page.
	c, _ := config.Load(a.CandidatePath())
	c.Management.Require2FA = true
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	rc, _ := login("budi", "password-budi-2")
	if page := body(t)(rc.Get(ts.URL + "/rules")); !strings.Contains(page, "Aktifkan verifikasi dua langkah") {
		t.Error("required 2FA not enforced")
	}
	// Lockout by account after repeated failures.
	for range 5 {
		newClient().PostForm(ts.URL+"/login", url.Values{"user": {"budi"}, "password": {"salah-salah"}})
	}
	if _, page := login("budi", "password-budi-2"); !strings.Contains(page, "terlalu banyak percobaan") {
		t.Error("account not locked after failures")
	}
}
