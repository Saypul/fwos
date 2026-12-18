package web

import (
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"fwos/internal/config"
	"fwos/internal/ldapauth"
)

func TestDirectoryLogin(t *testing.T) {
	old := ldapAuthenticate
	defer func() { ldapAuthenticate = old }()
	ldapAuthenticate = func(cfg config.LDAP, bindPW, user, pw string) (ldapauth.Result, error) {
		if bindPW != "svc-rahasia" {
			return ldapauth.Result{}, errors.New("bind")
		}
		switch {
		case user == "andi" && pw == "pass-andi":
			return ldapauth.Result{Role: "viewer"}, nil
		case user == "admin":
			return ldapauth.Result{Role: "admin"}, nil // never reached: admin is local
		}
		return ldapauth.Result{}, ldapauth.ErrNoUser
	}
	ts, cl, a := newTestServer(t)
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	if page := body(t)(cl.PostForm(ts.URL+"/users/ldap", url.Values{"csrf": {csrf}, "enabled": {"on"}, "url": {"ldap://dc1"}, "base_dn": {"dc=kantor,dc=local"},
		"viewer_group": {"FW-Viewers"}})); !strings.Contains(page, "starttls") {
		t.Error("plain ldap:// without StartTLS accepted")
	}
	body(t)(cl.PostForm(ts.URL+"/users/ldap", url.Values{"csrf": {csrf}, "enabled": {"on"}, "url": {"ldaps://dc1.kantor.local"}, "base_dn": {"dc=kantor,dc=local"},
		"bind_dn": {"cn=svc"}, "bind_password": {"svc-rahasia"}, "viewer_group": {"FW-Viewers"}}))
	c, _ := config.Load(a.CandidatePath())
	if !c.Management.LDAP.Enabled || strings.Contains(string(mustRead(t, a.CandidatePath())), "svc-rahasia") {
		t.Fatal("ldap settings / bind password in config.yaml")
	}
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	dc := &http.Client{Transport: ts.Client().Transport, Jar: jar}
	page = body(t)(dc.PostForm(ts.URL+"/login", url.Values{"user": {"andi"}, "password": {"pass-andi"}}))
	if !csrfRe.MatchString(page) || !strings.Contains(page, ">andi<") || !strings.Contains(page, `class="role">viewer`) {
		t.Fatalf("directory login:\n%s", page)
	}
	if page := body(t)(dc.Get(ts.URL + "/account")); !strings.Contains(page, "masuk lewat direktori") {
		t.Error("account page for a directory account")
	}
	if page := body(t)(dc.PostForm(ts.URL+"/login", url.Values{"user": {"andi"}, "password": {"salah"}})); csrfRe.MatchString(page) {
		t.Error("wrong directory password accepted")
	}
	// Local accounts win over the directory.
	if page := body(t)(dc.PostForm(ts.URL+"/login", url.Values{"user": {"admin"}, "password": {"anything"}})); csrfRe.MatchString(page) {
		t.Error("directory overrode a local account")
	}
}
