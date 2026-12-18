package web

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"fwos/internal/config"
	"fwos/internal/radius"
)

func TestRADIUSLogin(t *testing.T) {
	old := radiusAuthenticate
	defer func() { radiusAuthenticate = old }()
	var lastSecret, lastStation string
	radiusAuthenticate = func(_ context.Context, cfg radius.Config, req radius.Request) (radius.Reply, error) {
		lastSecret, lastStation = cfg.Secret, req.CallingStation
		switch {
		case req.User == "andi" && req.Password == "pass-andi":
			return radius.Reply{FilterIDs: []string{"operator"}, Server: cfg.Servers[0]}, nil
		case req.User == "tanpa" && req.Password == "pass-tanpa":
			return radius.Reply{Server: cfg.Servers[0]}, nil
		case req.User == "tamu" && req.Password == "pass-tamu":
			return radius.Reply{SessionTimeout: 10 * time.Minute}, nil
		}
		return radius.Reply{Message: "Akun habis masa berlaku"}, radius.ErrRejected
	}
	var srv *Server
	ts, cl, a := newTestServerWith(t, func(s *Server) { srv = s })
	srv.captive.Nft = func(string) error { return nil }
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	if page := body(t)(cl.PostForm(ts.URL+"/users/radius", url.Values{"csrf": {csrf}, "panel": {"on"}})); !strings.Contains(page, "set radius.servers") {
		t.Error("panel RADIUS without servers accepted")
	}
	body(t)(cl.PostForm(ts.URL+"/users/radius", url.Values{"csrf": {csrf}, "panel": {"on"}, "servers": {"10.10.0.5, 10.10.0.6:1645"}, "secret": {"rahasia-radius"}}))
	if page := body(t)(cl.PostForm(ts.URL+"/users/radius", url.Values{"csrf": {csrf}, "servers": {"10.10.0.5"}, "test": {"1"}, "test_user": {"andi"}, "test_password": {"pass-andi"}})); !strings.Contains(page, "role: operator") {
		t.Error("test button")
	}
	if strings.Contains(string(mustRead(t, a.CandidatePath())), "rahasia-radius") || lastSecret != "rahasia-radius" {
		t.Fatal("secret in config.yaml or not used")
	}
	if st, _ := os.Stat(a.Root + "/etc/fwos/radius-secret"); st == nil || st.Mode().Perm() != 0o600 {
		t.Error("secret file mode")
	}
	body(t)(cl.PostForm(ts.URL+"/captive/settings", url.Values{"csrf": {csrf}, "zones": {"dist"}, "mode": {"radius"}, "minutes": {"60"}, "title": {"Hotspot"}}))
	c, _ := config.Load(a.CandidatePath())
	if err := a.Apply(c, 0); err != nil {
		t.Fatal(err)
	}
	login := func(user, pw string) (*http.Client, string) {
		jar, _ := cookiejar.New(nil)
		hc := &http.Client{Transport: ts.Client().Transport, Jar: jar}
		return hc, body(t)(hc.PostForm(ts.URL+"/login", url.Values{"user": {user}, "password": {pw}}))
	}
	if _, page := login("andi", "pass-andi"); !strings.Contains(page, `class="role">operator`) {
		t.Errorf("RADIUS operator login failed")
	}
	if _, page := login("tanpa", "pass-tanpa"); csrfRe.MatchString(page) || !strings.Contains(page, "tidak punya role panel") {
		t.Error("RADIUS user without a role signed in")
	}
	if _, page := login("andi", "salah"); csrfRe.MatchString(page) {
		t.Error("wrong password signed in")
	}
	// Captive portal, mode radius.
	portal := httptest.NewServer(srv.CaptiveHandler())
	defer portal.Close()
	if p := body(t)(http.Get(portal.URL + "/")); !strings.Contains(p, `name="user"`) {
		t.Error("portal lacks the user field")
	}
	if p := body(t)(http.PostForm(portal.URL+"/.bentara-portal/login", url.Values{"user": {"tamu"}, "password": {"salah"}})); !strings.Contains(p, "Akun habis masa berlaku") {
		t.Error("reply message not shown")
	}
	body(t)(http.PostForm(portal.URL+"/.bentara-portal/login", url.Values{"user": {"tamu"}, "password": {"pass-tamu"}}))
	se := srv.captive.Sessions()
	if len(se) != 1 || se[0].Method != "radius:tamu" || se[0].Expires.Sub(se[0].Start) > 11*time.Minute || lastStation == "" {
		t.Errorf("captive session %+v (station %q)", se, lastStation)
	}
}

func TestRADIUSRole(t *testing.T) {
	for _, c := range []struct {
		rep       radius.Reply
		def, want string
	}{
		{radius.Reply{FilterIDs: []string{"viewer"}, Classes: []string{"fwos:ADMIN"}}, "", "admin"},
		{radius.Reply{Classes: []string{"lain"}}, "viewer", "viewer"},
		{radius.Reply{}, "", ""},
	} {
		if got := c.rep.Role(c.def); got != c.want {
			t.Errorf("%+v: %q", c.rep, got)
		}
	}
}
