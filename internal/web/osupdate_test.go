package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOSUpdatePanel(t *testing.T) {
	var srv *Server
	installed := make(chan string, 2)
	ts, cl, a := newTestServerWith(t, func(s *Server) {
		srv = s
		s.osRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			switch {
			case strings.Contains(cmd, "-s -q dist-upgrade"):
				return []byte("Inst openssl [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])\n"), nil
			case name == "unattended-upgrade":
				installed <- cmd
				return []byte("All upgrades installed"), nil
			}
			return nil, nil
		}
	})
	page := body(t)(cl.PostForm(ts.URL+"/login", url.Values{"password": {"correct-horse-battery"}}))
	csrf := csrfRe.FindStringSubmatch(page)[1]
	body(t)(cl.PostForm(ts.URL+"/system/os/check", url.Values{"csrf": {csrf}}))
	page = body(t)(cl.Get(ts.URL + "/system"))
	if !strings.Contains(page, "openssl") || !strings.Contains(page, "keamanan") {
		t.Errorf("update list missing")
	}
	body(t)(cl.PostForm(ts.URL+"/system/os/install", url.Values{"csrf": {csrf}, "what": {"security"}}))
	select {
	case <-installed:
	case <-time.After(5 * time.Second):
		t.Fatal("install did not run")
	}
	body(t)(cl.PostForm(ts.URL+"/system/os/auto", url.Values{"csrf": {csrf}, "auto": {"on"}}))
	if !strings.Contains(string(mustRead(t, a.CandidatePath())), "auto_security_updates: true") {
		t.Error("auto updates not saved")
	}
	_ = srv
}
